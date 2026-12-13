package inbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildMixedInbound compiles a Mixed (HTTP + SOCKS5) inbound for Sing-box 1.14.7.
func buildMixedInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "mixed",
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

// buildDirectInbound compiles a direct port-forwarding inbound for Sing-box 1.14.7.
func buildDirectInbound(sb *ast.ServerInboundSpec) map[string]interface{} {
	inbound := map[string]interface{}{
		"type":        "direct",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}
	if sb.RawSettings != nil {
		if netVal := common.FirstMapStr(sb.RawSettings, "network"); netVal != "" {
			if parsed := parseInboundNetwork(netVal); parsed != "" {
				inbound["network"] = parsed
			}
		}
		if addr := common.FirstMapStr(sb.RawSettings, "override_address", "overrideAddress", "address"); addr != "" {
			inbound["override_address"] = addr
		}
		if p := common.ParseIntValue(common.FirstMapVal(sb.RawSettings, "override_port", "overridePort", "targetPort")); p > 0 {
			inbound["override_port"] = p
		}
	}
	applyCommonOptions(inbound, sb)
	return inbound
}

// buildRedirectInbound compiles a Linux iptables REDIRECT transparent inbound.
func buildRedirectInbound(sb *ast.ServerInboundSpec) map[string]interface{} {
	inbound := map[string]interface{}{
		"type":        "redirect",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}
	applyCommonOptions(inbound, sb)
	return inbound
}

// buildTProxyInbound compiles a Linux TPROXY transparent proxy inbound.
func buildTProxyInbound(sb *ast.ServerInboundSpec) map[string]interface{} {
	inbound := map[string]interface{}{
		"type":        "tproxy",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}
	if sb.RawSettings != nil {
		if netVal := common.FirstMapStr(sb.RawSettings, "network"); netVal != "" {
			if parsed := parseInboundNetwork(netVal); parsed != "" {
				inbound["network"] = parsed
			}
		}
		if um := common.FirstMapStr(sb.RawSettings, "udp_mapping", "udpMapping"); um != "" {
			inbound["udp_mapping"] = um
		}
		if uf := common.FirstMapStr(sb.RawSettings, "udp_filtering", "udpFiltering"); uf != "" {
			inbound["udp_filtering"] = uf
		}
		if umx := common.ParseIntValue(common.FirstMapVal(sb.RawSettings, "udp_nat_max", "udpNatMax")); umx > 0 {
			inbound["udp_nat_max"] = umx
		}
	}
	applyCommonOptions(inbound, sb)
	return inbound
}
