package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func buildVMessOutboundWithStrict(tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	cipher := node.Cipher
	if cipher == "" {
		cipher = "auto"
	}

	var settings map[string]interface{}
	if common.SupportsXrayFlatOutbounds(coreVersion) {
		settings = map[string]interface{}{
			"address":  node.Address,
			"port":     node.Port,
			"id":       node.UUID,
			"security": cipher,
		}
		if node.UserLevel > 0 {
			settings["level"] = node.UserLevel
		}
	} else {
		settings = map[string]interface{}{
			"vnext": []map[string]interface{}{
				{
					"address": node.Address,
					"port":    node.Port,
					"users": []map[string]interface{}{
						{
							"id":       node.UUID,
							"alterId":  node.AlterID,
							"security": cipher,
						},
					},
				},
			},
		}
	}

	streamSettings, err := BuildStreamSettingsWithErr(node, strictSNI)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"protocol":       "vmess",
		"tag":            tag,
		"settings":       settings,
		"streamSettings": streamSettings,
	}, nil
}
