package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildVMessOutbound compiles an ast.ServerProfile into a Sing-box VMess outbound object.
func buildVMessOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	out := map[string]interface{}{
		"type":        "vmess",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
		"uuid":        node.UUID,
		"security":    "auto",
	}

	if node.Cipher != "" {
		out["security"] = node.Cipher
	}
	if node.AlterID > 0 {
		out["alter_id"] = node.AlterID
	}
	if node.GlobalPadding {
		out["global_padding"] = true
	}
	if node.AuthenticatedLength {
		out["authenticated_length"] = true
	}
	pe := node.PacketEncoding
	if pe == "" && node.Extra != nil {
		pe = common.FirstMapStr(node.Extra, "packet_encoding", "packetEncoding")
	}
	if pe != "" {
		out["packet_encoding"] = pe
	}
	if node.Extra != nil {
		if gp, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "global_padding", "globalPadding")); ok && gp {
			out["global_padding"] = true
		}
		if al, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "authenticated_length", "authenticatedLength")); ok && al {
			out["authenticated_length"] = true
		}
	}

	// TLS Settings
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

// compileRawVMessOutbound compiles raw dictionaries into a Sing-box VMess outbound object.
func compileRawVMessOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	vmOb := map[string]interface{}{
		"type":     "vmess",
		"tag":      tag,
		"security": "auto",
	}

	var server string
	var portRaw interface{}
	var uuid string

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

		if u, ok := sMap["uuid"].(string); ok && u != "" {
			uuid = u
		} else if id, ok := sMap["id"].(string); ok && id != "" {
			uuid = id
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
						if sec, ok := firstUser["security"].(string); ok && sec != "" {
							vmOb["security"] = sec
						}
					}
				}
			}
		}
	}

	vmOb["server"] = server
	vmOb["uuid"] = uuid
	if sMap != nil {
		if sec := common.FirstMapStr(sMap, "vmessSecurity", "security"); sec != "" {
			vmOb["security"] = sec
		}
		if aid := common.ParseIntValue(sMap["alterId"]); aid > 0 {
			vmOb["alter_id"] = aid
		}
		if gp, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "global_padding", "globalPadding")); ok && gp {
			vmOb["global_padding"] = true
		}
		if al, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "authenticated_length", "authenticatedLength")); ok && al {
			vmOb["authenticated_length"] = true
		}
		if pe := common.FirstMapStr(sMap, "packet_encoding", "packetEncoding"); pe != "" {
			vmOb["packet_encoding"] = pe
		}
	}

	if p := common.ParseIntValue(portRaw); p > 0 {
		vmOb["server_port"] = p
	}

	applyRawTLSAndTransport(vmOb, sMap, tsMap, server)
	return vmOb
}
