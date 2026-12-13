package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildShadowTLSInbound compiles a ShadowTLS v1/v2/v3 inbound for Sing-box 1.14.7.
func buildShadowTLSInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "shadowtls",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	version := 3
	var rs, ss, stlsMap map[string]interface{}
	if sb.RawSettings != nil {
		rs = sb.RawSettings
		if v := common.ParseIntValue(common.FirstMapVal(rs, "version", "shadowTlsVersion")); v >= 1 && v <= 3 {
			version = v
		}
	}
	if sb.StreamSettings != nil {
		ss = sb.StreamSettings
		stlsMap = common.ParseMapOrJSON(ss["shadowtls"])
		if len(stlsMap) > 0 {
			if v := common.ParseIntValue(common.FirstMapVal(stlsMap, "version", "shadowTlsVersion")); v >= 1 && v <= 3 {
				version = v
			}
		}
	}
	inbound["version"] = version

	users := extractNamedPasswordUsers(sb)
	singlePassword := common.FirstMapStr(stlsMap, "password")
	if singlePassword == "" && rs != nil {
		singlePassword = common.FirstMapStr(rs, "password", "shadowTlsPassword")
	}

	if version == 3 {
		if len(users) == 0 && singlePassword != "" {
			users = []map[string]interface{}{{"name": "default", "password": singlePassword}}
		}
		if len(users) > 0 {
			inbound["users"] = users
		} else if strict {
			return nil, fmt.Errorf("shadowtls v3 inbound %q requires at least one user password", sb.Tag)
		}
	} else {
		if singlePassword == "" && len(users) > 0 {
			singlePassword, _ = users[0]["password"].(string)
		}
		if singlePassword != "" {
			inbound["password"] = singlePassword
		} else if strict {
			return nil, fmt.Errorf("shadowtls v%d inbound %q requires password", version, sb.Tag)
		}
	}

	// Primary handshake target (required unless handshake_for_server_name is specified for all SNIs)
	var hsRaw interface{}
	if len(stlsMap) > 0 {
		hsRaw = stlsMap["handshake"]
	}
	if hsRaw == nil && rs != nil {
		hsRaw = common.FirstMapVal(rs, "handshake", "handshakeServer")
	}
	handshakeServer, handshakePort := common.ParseHostPortValue(hsRaw, 443)
	if handshakeServer == "" {
		handshakeServer = common.FirstMapStr(stlsMap, "handshakeServer", "sni", "server_name")
	}
	if handshakeServer == "" && rs != nil {
		handshakeServer = common.FirstMapStr(rs, "handshakeServer", "handshake_server", "sni")
	}
	if handshakeServer == "" {
		handshakeServer = strings.TrimSpace(sb.SNI)
	}
	if hsMap := common.ParseMapOrJSON(hsRaw); len(hsMap) > 0 {
		if p := common.ParseIntValue(common.FirstMapVal(hsMap, "server_port", "port")); p > 0 {
			handshakePort = p
		}
	} else if stlsMap != nil {
		if p := common.ParseIntValue(common.FirstMapVal(stlsMap, "handshakePort", "server_port")); p > 0 {
			handshakePort = p
		}
	}
	if handshakeServer != "" {
		hsObj := map[string]interface{}{
			"server":      handshakeServer,
			"server_port": handshakePort,
		}
		if hsMap := common.ParseMapOrJSON(hsRaw); len(hsMap) > 0 {
			if det := common.FirstMapStr(hsMap, "detour"); det != "" {
				hsObj["detour"] = det
			}
			if ct := common.ParseDurationField(common.FirstMapVal(hsMap, "connect_timeout", "connectTimeout")); ct != "" {
				hsObj["connect_timeout"] = ct
			}
		}
		inbound["handshake"] = hsObj
	}

	// Per-SNI handshakes (v2/v3)
	var hsForSNIRaw interface{}
	if len(stlsMap) > 0 {
		hsForSNIRaw = common.FirstMapVal(stlsMap, "handshake_for_server_name", "handshakeForServerName")
	}
	if hsForSNIRaw == nil && rs != nil {
		hsForSNIRaw = common.FirstMapVal(rs, "handshake_for_server_name", "handshakeForServerName")
	}
	hsForSNI := parseTrojanALPNFallbacks(hsForSNIRaw)
	if len(hsForSNI) > 0 {
		for _, v := range hsForSNI {
			if m, ok := v.(map[string]interface{}); ok {
				if _, hasPort := m["server_port"]; !hasPort {
					m["server_port"] = 443
				}
			}
		}
		inbound["handshake_for_server_name"] = hsForSNI
	}

	if _, hasPrimaryHS := inbound["handshake"]; !hasPrimaryHS && len(hsForSNI) == 0 && strict {
		return nil, fmt.Errorf("shadowtls inbound %q requires handshake target server (no fallback SNI)", sb.Tag)
	}

	if v := common.FirstMapVal(stlsMap, "strict_mode", "strictMode"); v != nil {
		if b, ok := common.ParseBoolValue(v); ok && b {
			inbound["strict_mode"] = true
		}
	} else if rs != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(rs, "strict_mode", "strictMode")); ok && b {
			inbound["strict_mode"] = true
		}
	}

	if version == 3 {
		wsni := common.FirstMapStr(stlsMap, "wildcard_sni", "wildcardSni")
		if wsni == "" && rs != nil {
			wsni = common.FirstMapStr(rs, "wildcard_sni", "wildcardSni")
		}
		if wsni != "" {
			inbound["wildcard_sni"] = wsni
		}
	}

	applyCommonOptions(inbound, sb)
	return inbound, nil
}
