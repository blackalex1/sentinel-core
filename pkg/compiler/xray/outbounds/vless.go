package outbounds

import "github.com/blackalex1/sentinel-core/pkg/ast"

func buildVLESSOutboundWithStrict(tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	enc := "none"
	if node.Encryption != "" {
		enc = node.Encryption
	}

	vnext := []map[string]interface{}{
		{
			"address": node.Address,
			"port":    node.Port,
			"users": []map[string]interface{}{
				{
					"id":         node.UUID,
					"encryption": enc,
					"flow":       node.Flow,
				},
			},
		},
	}

	streamSettings, err := BuildStreamSettingsWithErr(node, strictSNI)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"protocol": "vless",
		"tag":      tag,
		"settings": map[string]interface{}{
			"vnext": vnext,
		},
		"streamSettings": streamSettings,
	}, nil
}
