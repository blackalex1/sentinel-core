package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildHysteria1Inbound compiles a legacy Hysteria v1 inbound (Sing-box "type": "hysteria").
func buildHysteria1Inbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "hysteria",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	var hySection map[string]interface{}
	if sb.StreamSettings != nil {
		hySection = common.ParseMapOrJSON(sb.StreamSettings["hysteria"])
	}

	if len(sb.Clients) > 0 {
		users := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			users = append(users, map[string]interface{}{
				"name":     c.Email,
				"auth_str": clientSecretFromSpec(c),
			})
		}
		inbound["users"] = users
	} else if sb.RawSettings != nil {
		if named := extractNamedPasswordUsers(sb); len(named) > 0 {
			users := make([]map[string]interface{}, 0, len(named))
			for _, u := range named {
				users = append(users, map[string]interface{}{
					"name":     u["name"],
					"auth_str": u["password"],
				})
			}
			inbound["users"] = users
		}
	}

	if sb.BandwidthUp != "" {
		if up := common.ParseBandwidth(sb.BandwidthUp); up > 0 {
			inbound["up_mbps"] = up
		}
	} else if sb.RawSettings != nil {
		if up := common.ParseIntValue(common.FirstMapVal(sb.RawSettings, "up_mbps", "upMbps")); up > 0 {
			inbound["up_mbps"] = up
		} else if uStr := common.FirstMapStr(sb.RawSettings, "up"); uStr != "" {
			inbound["up"] = uStr
		}
	}
	if sb.BandwidthDown != "" {
		if down := common.ParseBandwidth(sb.BandwidthDown); down > 0 {
			inbound["down_mbps"] = down
		}
	} else if sb.RawSettings != nil {
		if down := common.ParseIntValue(common.FirstMapVal(sb.RawSettings, "down_mbps", "downMbps")); down > 0 {
			inbound["down_mbps"] = down
		} else if dStr := common.FirstMapStr(sb.RawSettings, "down"); dStr != "" {
			inbound["down"] = dStr
		}
	}

	obfs := strings.TrimSpace(sb.ObfsPassword)
	if obfs == "" && sb.RawSettings != nil {
		obfs = common.FirstMapStr(sb.RawSettings, "obfs", "obfsPassword")
	}
	if obfs == "" && hySection != nil {
		obfs = common.FirstMapStr(hySection, "obfs", "obfsPassword")
	}
	if obfs != "" {
		inbound["obfs"] = obfs
	}

	tlsMap, acmeProv, err := buildTLSFull(sb, true, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}

	applyQUICTimeoutsAndWindows(inbound, sb, hySection)
	applyCommonOptions(inbound, sb)
	return inbound, acmeProv, nil
}
