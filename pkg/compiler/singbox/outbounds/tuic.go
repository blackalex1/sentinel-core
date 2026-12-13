package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildTUICOutbound compiles an ast.ServerProfile into a Sing-box TUIC outbound object.
func buildTUICOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	return buildTUICOutboundMap(tag, node), nil
}

func buildTUICOutboundMap(tag string, node *ast.ServerProfile) map[string]interface{} {
	out := map[string]interface{}{
		"type":        "tuic",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
		"uuid":        node.UUID,
		"password":    node.Password,
	}

	if node.CongestionControl != "" {
		out["congestion_control"] = node.CongestionControl
	}
	if node.UDPRelayMode != "" {
		out["udp_relay_mode"] = node.UDPRelayMode
	}
	if node.UDPOverStream {
		out["udp_over_stream"] = true
	}
	if node.ZeroRTTHandshake {
		out["zero_rtt_handshake"] = true
	}
	if node.Heartbeat != "" {
		out["heartbeat"] = node.Heartbeat
	}
	if node.QUICMaxIdleTimeout != "" {
		out["idle_timeout"] = node.QUICMaxIdleTimeout
	}
	if node.QUICKeepAlivePeriod != "" {
		out["keep_alive_period"] = node.QUICKeepAlivePeriod
	}
	if node.QUICInitStreamReceiveWindow > 0 {
		out["stream_receive_window"] = node.QUICInitStreamReceiveWindow
	}
	if node.QUICInitConnReceiveWindow > 0 {
		out["connection_receive_window"] = node.QUICInitConnReceiveWindow
	}
	if node.DisablePathMTUDiscovery {
		out["disable_path_mtu_discovery"] = true
	}
	if node.Extra != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "udp_over_stream", "udpOverStream")); ok && b {
			out["udp_over_stream"] = true
		}
		if hb := common.ParseDurationField(node.Extra["heartbeat"]); hb != "" {
			out["heartbeat"] = hb
		}
		if it := common.ParseDurationField(common.FirstMapVal(node.Extra, "idle_timeout", "idleTimeout")); it != "" {
			out["idle_timeout"] = it
		}
		if kp := common.ParseDurationField(common.FirstMapVal(node.Extra, "keep_alive_period", "keepAlivePeriod")); kp != "" {
			out["keep_alive_period"] = kp
		}
		if mcs := common.ParseIntValue(common.FirstMapVal(node.Extra, "max_concurrent_streams", "maxConcurrentStreams")); mcs > 0 {
			out["max_concurrent_streams"] = mcs
		}
		if ips := common.ParseIntValue(common.FirstMapVal(node.Extra, "initial_packet_size", "initialPacketSize")); ips > 0 {
			out["initial_packet_size"] = ips
		}
	}

	if uos, _ := out["udp_over_stream"].(bool); uos {
		delete(out, "udp_relay_mode")
	}

	// TLS Settings (QUIC/UDP protocols like TUIC do NOT support uTLS in sing-box)
	tlsMap := buildTLS(node)
	if tlsMap != nil {
		delete(tlsMap, "utls")
		out["tls"] = tlsMap
	} else {
		tlsMap = map[string]interface{}{
			"enabled": true,
		}
		if node.SNI != "" {
			tlsMap["server_name"] = node.SNI
		}
		out["tls"] = tlsMap
	}

	applyDialerOptions(out, node)
	return out
}

func compileRawTUICOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoTUIC,
		Port:     8443,
	}
	if sMap != nil {
		if s, ok := sMap["host"].(string); ok && s != "" {
			node.Address = s
		} else if s, ok := sMap["address"].(string); ok && s != "" {
			node.Address = s
		} else if s, ok := sMap["server"].(string); ok && s != "" {
			node.Address = s
		}
		if p, ok := sMap["port"].(float64); ok && p > 0 {
			node.Port = int(p)
		} else if p, ok := sMap["server_port"].(float64); ok && p > 0 {
			node.Port = int(p)
		}
		if u, ok := sMap["uuid"].(string); ok {
			node.UUID = u
		}
		if pwd, ok := sMap["password"].(string); ok {
			node.Password = pwd
		}
		if cc, ok := sMap["congestionControl"].(string); ok && cc != "" {
			node.CongestionControl = cc
		} else if cc, ok := sMap["congestion_control"].(string); ok && cc != "" {
			node.CongestionControl = cc
		}
		if urm, ok := sMap["udpRelayMode"].(string); ok && urm != "" {
			node.UDPRelayMode = urm
		} else if urm, ok := sMap["udp_relay_mode"].(string); ok && urm != "" {
			node.UDPRelayMode = urm
		}
		if zr, ok := sMap["zeroRttHandshake"].(bool); ok {
			node.ZeroRTTHandshake = zr
		} else if zr, ok := sMap["zero_rtt_handshake"].(bool); ok {
			node.ZeroRTTHandshake = zr
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "udpOverStream", "udp_over_stream")); ok && b {
			node.UDPOverStream = true
		}
		if hb := common.ParseDurationField(sMap["heartbeat"]); hb != "" {
			node.Heartbeat = hb
		}
		if sni, ok := sMap["sni"].(string); ok && sni != "" {
			node.SNI = sni
		}
		if ins, ok := sMap["allowInsecure"].(bool); ok {
			node.Insecure = ins
		}
	}
	hydrateRawServerProfileTLS(node, sMap, tsMap)
	if tsMap != nil {
		if tlsSet, ok := tsMap["tlsSettings"].(map[string]interface{}); ok {
			if sn, ok := tlsSet["serverName"].(string); ok && sn != "" {
				node.SNI = sn
			}
			if ins, ok := tlsSet["allowInsecure"].(bool); ok {
				node.Insecure = ins
			}
			if alpnRaw, ok := tlsSet["alpn"].([]interface{}); ok {
				for _, item := range alpnRaw {
					if a, ok := item.(string); ok && a != "" {
						node.ALPN = append(node.ALPN, a)
					}
				}
			}
		}
	}
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	return buildTUICOutboundMap(tag, node)
}
