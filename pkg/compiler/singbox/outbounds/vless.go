package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildVLESSOutbound compiles an ast.ServerProfile into a Sing-box VLESS outbound object.
func buildVLESSOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	out := map[string]interface{}{
		"type":        "vless",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
		"uuid":        node.UUID,
	}

	if node.Flow != "" {
		out["flow"] = node.Flow
	}
	pe := node.PacketEncoding
	if pe == "" && node.Extra != nil {
		pe = common.FirstMapStr(node.Extra, "packet_encoding", "packetEncoding")
	}
	if pe != "" {
		out["packet_encoding"] = pe
	}
	if netMode := normalizeOutboundNetwork(node.Transport); netMode != "" {
		out["network"] = netMode
	}

	// TLS / Reality Settings
	tlsMap := buildTLS(node)
	if tlsMap != nil {
		out["tls"] = tlsMap
	}

	// Transport Layer
	transportMap := buildTransport(node)
	if transportMap != nil {
		out["transport"] = transportMap
	}

	if muxMap := buildMultiplex(node); muxMap != nil {
		out["multiplex"] = muxMap
	}
	applyDialerOptions(out, node)

	return out, nil
}

// compileRawVLESSOutbound compiles a raw settings/streamSettings dictionary into a Sing-box VLESS outbound object.
func compileRawVLESSOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	vlOb := map[string]interface{}{
		"type": "vless",
		"tag":  tag,
	}

	var server string
	var portRaw interface{}
	var uuid string
	var flow string

	if addr, ok := sMap["address"].(string); ok && addr != "" {
		server = addr
	} else if srv, ok := sMap["server"].(string); ok && srv != "" {
		server = srv
	} else if h, ok := sMap["host"].(string); ok && h != "" {
		server = h
	}

	if p, ok := sMap["port"]; ok {
		portRaw = p
	} else if p, ok := sMap["server_port"]; ok {
		portRaw = p
	}

	if u, ok := sMap["uuid"].(string); ok && u != "" {
		uuid = u
	} else if id, ok := sMap["id"].(string); ok && id != "" {
		uuid = id
	}

	if f, ok := sMap["flow"].(string); ok && f != "" {
		flow = f
	}

	if vnextRaw, ok := sMap["vnext"].([]interface{}); ok && len(vnextRaw) > 0 {
		if firstVnext, ok := vnextRaw[0].(map[string]interface{}); ok {
			if server == "" {
				if addr, ok := firstVnext["address"].(string); ok {
					server = addr
				}
			}
			if portRaw == nil {
				if p, ok := firstVnext["port"]; ok {
					portRaw = p
				}
			}
			if usersRaw, ok := firstVnext["users"].([]interface{}); ok && len(usersRaw) > 0 {
				if firstUser, ok := usersRaw[0].(map[string]interface{}); ok {
					if uuid == "" {
						if id, ok := firstUser["id"].(string); ok {
							uuid = id
						}
					}
					if flow == "" {
						if fl, ok := firstUser["flow"].(string); ok {
							flow = fl
						}
					}
				}
			}
		}
	}

	vlOb["server"] = server
	vlOb["uuid"] = uuid
	if flow != "" {
		vlOb["flow"] = flow
	}
	if sMap != nil {
		if pe := common.FirstMapStr(sMap, "packet_encoding", "packetEncoding"); pe != "" {
			vlOb["packet_encoding"] = pe
		}
	}

	if p := common.ParseIntValue(portRaw); p > 0 {
		vlOb["server_port"] = p
	}

	applyRawTLSAndTransport(vlOb, sMap, tsMap, server)
	return vlOb
}
