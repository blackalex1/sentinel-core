package inbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildHTTPOrMixedInbound(inboundType string, sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        inboundType,
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	if users := extractUsernamePasswordUsers(sb); len(users) > 0 {
		inbound["users"] = users
	}
	if sb.RawSettings != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sb.RawSettings, "set_system_proxy", "setSystemProxy")); ok && b {
			inbound["set_system_proxy"] = true
		}
		if dr := common.FirstMapStr(sb.RawSettings, "domain_resolver", "domainResolver"); dr != "" {
			inbound["domain_resolver"] = dr
		}
	}

	tlsMap, acmeProv, err := buildTLSFull(sb, false, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}

	applyCommonOptions(inbound, sb)
	return inbound, acmeProv, nil
}

func buildSocksInbound(sb *ast.ServerInboundSpec) map[string]interface{} {
	inbound := map[string]interface{}{
		"type":        "socks",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	if users := extractUsernamePasswordUsers(sb); len(users) > 0 {
		inbound["users"] = users
	}
	if sb.RawSettings != nil {
		if dr := common.FirstMapStr(sb.RawSettings, "domain_resolver", "domainResolver"); dr != "" {
			inbound["domain_resolver"] = dr
		}
	}

	applyCommonOptions(inbound, sb)
	return inbound
}
