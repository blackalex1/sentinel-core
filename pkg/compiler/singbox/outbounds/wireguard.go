package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// NormalizeWireGuardPeers normalizes a raw peers list into Sing-box WireGuard peer objects.
func NormalizeWireGuardPeers(peersRaw interface{}) []map[string]interface{} {
	rawList := common.UnmarshalAnyMapSlice(peersRaw)
	if len(rawList) == 0 {
		return nil
	}
	normalizedPeers := make([]map[string]interface{}, 0, len(rawList))
	for _, pm := range rawList {
		np := map[string]interface{}{}
		if pub := common.FirstMapStr(pm, "public_key", "publicKey"); pub != "" {
			np["public_key"] = pub
		}
		if psk := common.FirstMapStr(pm, "pre_shared_key", "preSharedKey"); psk != "" {
			np["pre_shared_key"] = psk
		}
		if allowed := common.ExtractStringList(common.FirstMapVal(pm, "allowed_ips", "allowedIPs")); len(allowed) > 0 {
			np["allowed_ips"] = allowed
		} else {
			np["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
		}
		if ka := common.ParseIntValue(common.FirstMapVal(pm, "persistent_keepalive_interval", "keepAlive")); ka > 0 {
			np["persistent_keepalive_interval"] = ka
		}
		if res := pm["reserved"]; res != nil {
			np["reserved"] = res
		}
		addr := common.FirstMapStr(pm, "address")
		pPort := common.ParseIntValue(common.FirstMapVal(pm, "port", "server_port"))
		if ep := common.FirstMapStr(pm, "endpoint"); ep != "" {
			h, hp := common.ParseHostPortValue(ep, 51820)
			if addr == "" {
				addr = h
			}
			if pPort <= 0 {
				pPort = hp
			}
		}
		if addr != "" {
			np["address"] = addr
		}
		if pPort > 0 {
			np["port"] = pPort
		}
		normalizedPeers = append(normalizedPeers, np)
	}
	return normalizedPeers
}

// buildWireGuardOutbound compiles an ast.ServerProfile into a Sing-box WireGuard outbound/endpoint object.
func buildWireGuardOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	pubKey := node.PeerPublicKey
	if pubKey == "" {
		pubKey = node.PublicKey
	}

	out := map[string]interface{}{
		"type":        "wireguard",
		"tag":         tag,
		"private_key": node.PrivateKey,
	}

	if node.Extra != nil && node.Extra["peers"] != nil {
		if peers := NormalizeWireGuardPeers(node.Extra["peers"]); len(peers) > 0 {
			out["peers"] = peers
		}
	}
	if _, hasPeers := out["peers"]; !hasPeers {
		allowed := []string{"0.0.0.0/0", "::/0"}
		if node.Extra != nil {
			if a := common.ExtractStringList(common.FirstMapVal(node.Extra, "allowed_ips", "allowedIPs")); len(a) > 0 {
				allowed = a
			}
		}
		peer := map[string]interface{}{
			"address":     node.Address,
			"port":        node.Port,
			"public_key":  pubKey,
			"allowed_ips": allowed,
		}
		if node.PreSharedKey != "" {
			peer["pre_shared_key"] = node.PreSharedKey
		}
		if len(node.ReservedBytes) > 0 {
			peer["reserved"] = node.ReservedBytes
		}
		if node.Extra != nil {
			if ka := common.ParseIntValue(common.FirstMapVal(node.Extra, "persistent_keepalive_interval", "keepAlive")); ka > 0 {
				peer["persistent_keepalive_interval"] = ka
			}
		}
		out["peers"] = []map[string]interface{}{peer}
	}

	if len(node.LocalAddress) > 0 {
		out["address"] = node.LocalAddress
	} else if node.Extra != nil {
		if addr := common.ExtractStringList(common.FirstMapVal(node.Extra, "address", "local_address", "localAddress")); len(addr) > 0 {
			out["address"] = addr
		}
	}

	mtu := node.MTU
	if mtu <= 0 && node.Extra != nil {
		mtu = common.ParseIntValue(node.Extra["mtu"])
	}
	if mtu > 0 {
		out["mtu"] = mtu
	}

	workers := node.Workers
	if workers <= 0 && node.Extra != nil {
		workers = common.ParseIntValue(node.Extra["workers"])
	}
	if workers > 0 {
		out["workers"] = workers
	}

	sys := node.SystemInterface
	if !sys && node.Extra != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "system", "systemInterface")); ok && b {
			sys = true
		}
	}
	if sys {
		out["system"] = true
	}

	applyDialerOptions(out, node)
	return out, nil
}

// compileRawWireguardOutbound compiles raw dictionaries into a Sing-box WireGuard endpoint/outbound object.
func compileRawWireguardOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	wgOb := map[string]interface{}{
		"type": "wireguard",
		"tag":  tag,
	}

	var server string
	var portRaw interface{}
	var peer map[string]interface{}

	if sMap != nil {
		if s, ok := sMap["server"].(string); ok && s != "" {
			server = s
		} else if a, ok := sMap["address"].(string); ok && a != "" {
			server = a
		} else if h, ok := sMap["host"].(string); ok && h != "" {
			server = h
		}

		if p, ok := sMap["port"]; ok {
			portRaw = p
		} else if p, ok := sMap["server_port"]; ok {
			portRaw = p
		}

		if pk := common.FirstMapStr(sMap, "secret_key", "secretKey", "private_key", "privateKey"); pk != "" {
			wgOb["private_key"] = pk
		}

		peer = map[string]interface{}{
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
		if pub := common.FirstMapStr(sMap, "public_key", "publicKey", "peer_public_key", "peerPublicKey"); pub != "" {
			peer["public_key"] = pub
		}

		if psk := common.FirstMapStr(sMap, "pre_shared_key", "preshared_key", "preSharedKey"); psk != "" {
			peer["pre_shared_key"] = psk
		}

		if la, ok := sMap["address"].([]interface{}); ok {
			wgOb["address"] = la
		} else if la, ok := sMap["address"].([]string); ok {
			wgOb["address"] = la
		} else if la := common.ExtractStringList(common.FirstMapVal(sMap, "local_address", "localAddress")); len(la) > 0 {
			wgOb["address"] = la
		}

		if res, ok := sMap["reserved"]; ok {
			peer["reserved"] = res
		}
		if workers := common.ParseIntValue(sMap["workers"]); workers > 0 {
			wgOb["workers"] = workers
		}
		if sys, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "system", "systemInterface")); ok && sys {
			wgOb["system"] = true
		}

		if mtu, ok := sMap["mtu"]; ok {
			if m := common.ParseIntValue(mtu); m > 0 {
				wgOb["mtu"] = m
			}
		}

		if peersRaw, ok := sMap["peers"]; ok && peersRaw != nil {
			if normalizedPeers := NormalizeWireGuardPeers(peersRaw); len(normalizedPeers) > 0 {
				wgOb["peers"] = normalizedPeers
			} else {
				wgOb["peers"] = peersRaw
			}
			applyRawDialer(wgOb, sMap, tsMap)
			return wgOb
		}
	}

	if peer == nil {
		peer = map[string]interface{}{
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
	}
	if server != "" {
		peer["address"] = server
	}
	if p := common.ParseIntValue(portRaw); p > 0 {
		peer["port"] = p
	}

	wgOb["peers"] = []map[string]interface{}{peer}
	applyRawDialer(wgOb, sMap, tsMap)
	return wgOb
}
