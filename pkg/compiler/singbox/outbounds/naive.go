package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildNaiveOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	out := map[string]interface{}{
		"type":        "naive",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
	}
	if node.Username != "" {
		out["username"] = node.Username
	}
	if node.Password != "" {
		out["password"] = node.Password
	}

	insConc := node.InsecureConcurrency
	if insConc <= 0 && node.Extra != nil {
		insConc = common.ParseIntValue(common.FirstMapVal(node.Extra, "insecure_concurrency", "insecureConcurrency"))
	}
	if insConc > 0 {
		out["insecure_concurrency"] = insConc
	}

	useQUIC := node.QUIC
	if !useQUIC && node.Extra != nil {
		if b, ok := common.ParseBoolValue(node.Extra["quic"]); ok {
			useQUIC = b
		}
	}
	if useQUIC {
		out["quic"] = true
	}

	qcc := node.QUICCongestionControl
	if qcc == "" && node.Extra != nil {
		qcc = common.FirstMapStr(node.Extra, "quic_congestion_control", "quicCongestionControl")
	}
	if qcc != "" {
		out["quic_congestion_control"] = qcc
	}

	if node.UDPOverTCP {
		out["udp_over_tcp"] = true
	} else if node.Extra != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "udp_over_tcp", "udpOverTcp")); ok && b {
			out["udp_over_tcp"] = true
		}
	}

	if len(node.Headers) > 0 {
		out["extra_headers"] = node.Headers
	} else if node.Extra != nil {
		if hdrs := common.ExtractHTTPHeaderMap(common.FirstMapVal(node.Extra, "extra_headers", "extraHeaders", "headers")); len(hdrs) > 0 {
			out["extra_headers"] = hdrs
		}
	}

	tlsMap := buildTLS(node)
	if tlsMap == nil {
		tlsCopy := *node
		tlsCopy.Security = ast.SecurityTLS
		tlsMap = buildTLS(&tlsCopy)
	}
	if tlsMap != nil {
		// Sing-box Naive outbound (Cronet) rejects uTLS, ALPN, TLS versions/ciphers/curves, fragments, insecure, and disable_sni.
		filteredTLS := map[string]interface{}{}
		for _, allowedKey := range []string{
			"enabled",
			"server_name",
			"certificate",
			"certificate_path",
			"certificate_public_key_sha256",
			"ech",
		} {
			if val, exists := tlsMap[allowedKey]; exists {
				filteredTLS[allowedKey] = val
			}
		}
		out["tls"] = filteredTLS
	}

	applyDialerOptions(out, node)
	return out, nil
}

func compileRawNaiveOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoNaive,
		Port:     443,
	}
	if sMap != nil {
		node.Address = common.FirstMapStr(sMap, "server", "address", "host")
		if p := common.ParseIntValue(common.FirstMapVal(sMap, "port", "server_port")); p > 0 {
			node.Port = p
		}
		node.Username = common.FirstMapStr(sMap, "username", "user")
		node.Password = common.FirstMapStr(sMap, "password", "pass")
		node.InsecureConcurrency = common.ParseIntValue(common.FirstMapVal(sMap, "insecure_concurrency", "insecureConcurrency"))
		if b, ok := common.ParseBoolValue(sMap["quic"]); ok {
			node.QUIC = b
		}
		node.QUICCongestionControl = common.FirstMapStr(sMap, "quic_congestion_control", "quicCongestionControl")
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "udp_over_tcp", "udpOverTcp")); ok {
			node.UDPOverTCP = b
		}
	}
	hydrateRawServerProfileTLS(node, sMap, tsMap)
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	out, _ := buildNaiveOutbound(tag, node)
	return out
}
