package inbounds

import (
	"fmt"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildAnyTLSInbound compiles an AnyTLS inbound for Sing-box 1.12+/1.14.7.
func buildAnyTLSInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "anytls",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	if users := extractNamedPasswordUsers(sb); len(users) > 0 {
		inbound["users"] = users
	} else if strict {
		return nil, nil, fmt.Errorf("anytls inbound %q requires at least one user", sb.Tag)
	}

	if sb.RawSettings != nil {
		if ps := common.ExtractStringList(common.FirstMapVal(sb.RawSettings, "padding_scheme", "paddingScheme")); len(ps) > 0 {
			inbound["padding_scheme"] = ps
		}
	}

	tlsMap, acmeProv, err := buildTLSFull(sb, true, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}

	applyCommonOptions(inbound, sb)
	return inbound, acmeProv, nil
}
