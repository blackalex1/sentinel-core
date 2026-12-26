package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

// buildShadowsocksOutboundWithCoreVersion compiles an ast.ServerProfile into an Xray Shadowsocks outbound object.
func buildShadowsocksOutboundWithCoreVersion(tag string, node *ast.ServerProfile, coreVersion string) (map[string]interface{}, error) {
	cipher := node.Cipher
	if cipher == "" {
		cipher = "2022-blake3-aes-128-gcm"
	}

	var settings map[string]interface{}
	if common.SupportsXrayFlatOutbounds(coreVersion) {
		settings = map[string]interface{}{
			"address":  node.Address,
			"port":     node.Port,
			"method":   cipher,
			"password": node.Password,
		}
		if node.UserLevel > 0 {
			settings["level"] = node.UserLevel
		}
	} else {
		srv := map[string]interface{}{
			"address":  node.Address,
			"port":     node.Port,
			"method":   cipher,
			"password": node.Password,
		}
		if node.UserLevel > 0 {
			srv["level"] = node.UserLevel
		}
		if node.Extra != nil {
			if ivCheck, ok := node.Extra["ivCheck"].(bool); ok && ivCheck {
				srv["ivCheck"] = true
			}
		}
		settings = map[string]interface{}{
			"servers": []map[string]interface{}{srv},
		}
	}

	out := map[string]interface{}{
		"protocol": "shadowsocks",
		"tag":      tag,
		"settings": settings,
	}
	if len(node.FinalMask) > 0 {
		out["streamSettings"] = map[string]interface{}{
			"finalmask": common.CloneMap(node.FinalMask),
		}
	}
	return out, nil
}
