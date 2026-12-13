package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildServerTunInbound compiles a server-side TUN virtual interface inbound for Sing-box 1.14.7.
func buildServerTunInbound(sb *ast.ServerInboundSpec) map[string]interface{} {
	inbound := map[string]interface{}{
		"type": "tun",
		"tag":  sb.Tag,
	}
	rs := sb.RawSettings
	if rs != nil {
		if iface := common.FirstMapStr(rs, "interface_name", "interfaceName", "name"); iface != "" {
			inbound["interface_name"] = iface
		}
		if addr := common.ExtractStringList(common.FirstMapVal(rs, "address", "gateway")); len(addr) > 0 {
			inbound["address"] = addr
		}
		if mtu := common.ParseIntValue(common.FirstMapVal(rs, "mtu", "MTU")); mtu > 0 {
			inbound["mtu"] = mtu
		}
		if stack := common.FirstMapStr(rs, "stack"); stack != "" {
			inbound["stack"] = stack
		}
		if dm := common.FirstMapStr(rs, "dns_mode", "dnsMode"); dm != "" {
			inbound["dns_mode"] = dm
		}
		if da := common.ExtractStringList(common.FirstMapVal(rs, "dns_address", "dnsAddress", "DNS")); len(da) > 0 {
			inbound["dns_address"] = da
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(rs, "auto_route", "autoRoute", "autoSystemRoutingTable")); ok && b {
			inbound["auto_route"] = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(rs, "auto_redirect", "autoRedirect")); ok && b {
			inbound["auto_redirect"] = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(rs, "strict_route", "strictRoute")); ok && b {
			inbound["strict_route"] = true
		}
		if ra := common.ExtractStringList(common.FirstMapVal(rs, "route_address", "routeAddress")); len(ra) > 0 {
			inbound["route_address"] = ra
		}
		if rea := common.ExtractStringList(common.FirstMapVal(rs, "route_exclude_address", "routeExcludeAddress")); len(rea) > 0 {
			inbound["route_exclude_address"] = rea
		}
		if um := common.FirstMapStr(rs, "udp_mapping", "udpMapping"); um != "" {
			inbound["udp_mapping"] = um
		}
		if uf := common.FirstMapStr(rs, "udp_filtering", "udpFiltering"); uf != "" {
			inbound["udp_filtering"] = uf
		}
		if umx := common.ParseIntValue(common.FirstMapVal(rs, "udp_nat_max", "udpNatMax")); umx > 0 {
			inbound["udp_nat_max"] = umx
		}
		if ut := common.ParseDurationField(common.FirstMapVal(rs, "udp_timeout", "udpTimeout")); ut != "" {
			inbound["udp_timeout"] = ut
		}
	}
	if _, hasAddr := inbound["address"]; !hasAddr {
		inbound["address"] = []string{"10.0.0.1/24"}
	}
	return inbound
}

// buildWireGuardEndpointFromInbound compiles a WireGuard server inbound spec into a Sing-box 1.12+/1.14 endpoint.
func buildWireGuardEndpointFromInbound(sb *ast.ServerInboundSpec) map[string]interface{} {
	endpoint := map[string]interface{}{
		"type": "wireguard",
		"tag":  sb.Tag,
	}
	if sb.Port > 0 {
		endpoint["listen_port"] = sb.Port
	}
	rs := sb.RawSettings

	privKey := strings.TrimSpace(sb.PrivateKey)
	if privKey == "" && rs != nil {
		privKey = common.FirstMapStr(rs, "private_key", "privateKey", "secretKey")
	}
	if privKey != "" {
		endpoint["private_key"] = privKey
	}

	var addrList []string
	if rs != nil {
		addrList = common.ExtractStringList(common.FirstMapVal(rs, "address", "localAddress", "local_address"))
		if mtu := common.ParseIntValue(common.FirstMapVal(rs, "mtu", "MTU")); mtu > 0 {
			endpoint["mtu"] = mtu
		}
		if workers := common.ParseIntValue(rs["workers"]); workers > 0 {
			endpoint["workers"] = workers
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(rs, "system", "systemInterface")); ok && b {
			endpoint["system"] = true
		}
		if name := common.FirstMapStr(rs, "name", "interfaceName", "interface_name"); name != "" {
			endpoint["name"] = name
		}
		if ut := common.ParseDurationField(common.FirstMapVal(rs, "udp_timeout", "udpTimeout")); ut != "" {
			endpoint["udp_timeout"] = ut
		}
	}
	if len(addrList) == 0 {
		addrList = []string{"10.0.0.1/24"}
	}
	endpoint["address"] = addrList

	var peers []map[string]interface{}
	if rs != nil {
		for _, pm := range common.UnmarshalAnyMapSlice(rs["peers"]) {
			pub := common.FirstMapStr(pm, "public_key", "publicKey")
			if pub == "" {
				continue
			}
			peer := map[string]interface{}{"public_key": pub}
			if psk := common.FirstMapStr(pm, "pre_shared_key", "preSharedKey"); psk != "" {
				peer["pre_shared_key"] = psk
			}
			if allowed := common.ExtractStringList(common.FirstMapVal(pm, "allowed_ips", "allowedIPs")); len(allowed) > 0 {
				peer["allowed_ips"] = allowed
			}
			if ka := common.ParseIntValue(common.FirstMapVal(pm, "persistent_keepalive_interval", "keepAlive")); ka > 0 {
				peer["persistent_keepalive_interval"] = ka
			}
			if res := pm["reserved"]; res != nil {
				peer["reserved"] = res
			}
			if ep := common.FirstMapStr(pm, "address"); ep != "" {
				peer["address"] = ep
			}
			if epPort := common.ParseIntValue(pm["port"]); epPort > 0 {
				peer["port"] = epPort
			}
			peers = append(peers, peer)
		}
	}
	for idx, c := range sb.Clients {
		pub := strings.TrimSpace(clientSecretFromSpec(c))
		if pub == "" {
			continue
		}
		peer := map[string]interface{}{"public_key": pub}
		if c.PreSharedKey != "" {
			peer["pre_shared_key"] = c.PreSharedKey
		}
		if len(c.AllowedIPs) > 0 {
			peer["allowed_ips"] = c.AllowedIPs
		} else {
			peer["allowed_ips"] = []string{fmt.Sprintf("10.0.0.%d/32", idx+2)}
		}
		if c.KeepAlive > 0 {
			peer["persistent_keepalive_interval"] = c.KeepAlive
		}
		peers = append(peers, peer)
	}
	if len(peers) > 0 {
		endpoint["peers"] = peers
	}
	return endpoint
}
