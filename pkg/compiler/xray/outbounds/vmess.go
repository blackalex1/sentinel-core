package outbounds

import "github.com/blackalex1/sentinel-core/pkg/ast"

func buildVMessOutboundWithStrict(tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	cipher := node.Cipher
	if cipher == "" {
		cipher = "auto"
	}
	vnext := []map[string]interface{}{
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
	}

	streamSettings, err := BuildStreamSettingsWithErr(node, strictSNI)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"protocol": "vmess",
		"tag":      tag,
		"settings": map[string]interface{}{
			"vnext": vnext,
		},
		"streamSettings": streamSettings,
	}, nil
}
