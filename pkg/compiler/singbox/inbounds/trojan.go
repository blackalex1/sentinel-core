package inbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildTrojanInboundStrict(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "trojan",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	if users := extractNamedPasswordUsers(sb); len(users) > 0 {
		inbound["users"] = users
	}

	if sb.RawSettings != nil {
		if fb := parseRawFallbackTarget(sb.RawSettings["fallback"]); fb != nil {
			inbound["fallback"] = fb
		}
		if fbALPN := parseTrojanALPNFallbacks(common.FirstMapVal(sb.RawSettings, "fallback_for_alpn", "fallbackForAlpn")); len(fbALPN) > 0 {
			inbound["fallback_for_alpn"] = fbALPN
		}
		if _, hasFB := inbound["fallback"]; !hasFB {
			if fbs := common.UnmarshalAnyMapSlice(sb.RawSettings["fallbacks"]); len(fbs) > 0 {
				alpnMap := map[string]interface{}{}
				for _, f := range fbs {
					alpn := common.FirstMapStr(f, "alpn")
					target := parseRawFallbackTarget(f)
					if target == nil {
						continue
					}
					if alpn != "" {
						alpnMap[alpn] = target
					} else if _, setDefault := inbound["fallback"]; !setDefault {
						inbound["fallback"] = target
					}
				}
				if len(alpnMap) > 0 {
					inbound["fallback_for_alpn"] = alpnMap
				}
			}
		}
	}

	tlsMap, acmeProv, err := buildTLSFull(sb, false, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	} else {
		// Sing-box rejects fallback_for_alpn unless TLS is enabled on the Trojan inbound.
		delete(inbound, "fallback_for_alpn")
	}
	if trMap := buildTransport(sb); trMap != nil {
		inbound["transport"] = trMap
	}
	applyCommonOptions(inbound, sb)
	return inbound, acmeProv, nil
}
