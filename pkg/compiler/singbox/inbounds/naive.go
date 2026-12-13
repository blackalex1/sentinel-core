package inbounds

import (
	"fmt"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildNaiveInbound compiles a NaiveProxy inbound for Sing-box 1.14.7.
func buildNaiveInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "naive",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	if users := extractUsernamePasswordUsers(sb); len(users) > 0 {
		inbound["users"] = users
	} else if strict {
		return nil, nil, fmt.Errorf("naive inbound %q requires at least one user", sb.Tag)
	}

	if sb.RawSettings != nil {
		if netVal := common.FirstMapStr(sb.RawSettings, "network"); netVal != "" {
			if parsed := parseInboundNetwork(netVal); parsed != "" {
				inbound["network"] = parsed
			}
		}
		if cc := common.FirstMapStr(sb.RawSettings, "quic_congestion_control", "quicCongestionControl", "congestionControl"); cc != "" {
			inbound["quic_congestion_control"] = cc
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
