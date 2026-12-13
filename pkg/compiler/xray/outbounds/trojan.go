package outbounds

import "github.com/blackalex1/sentinel-core/pkg/ast"

func buildTrojanOutboundWithStrict(tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	servers := []map[string]interface{}{
		{
			"address":  node.Address,
			"port":     node.Port,
			"password": node.Password,
		},
	}

	streamSettings, err := BuildStreamSettingsWithErr(node, strictSNI)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"protocol": "trojan",
		"tag":      tag,
		"settings": map[string]interface{}{
			"servers": servers,
		},
		"streamSettings": streamSettings,
	}, nil
}
