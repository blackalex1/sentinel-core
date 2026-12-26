package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func buildTrojanOutboundWithStrict(tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	var settings map[string]interface{}
	if common.SupportsXrayFlatOutbounds(coreVersion) {
		settings = map[string]interface{}{
			"address":  node.Address,
			"port":     node.Port,
			"password": node.Password,
		}
		if node.UserLevel > 0 {
			settings["level"] = node.UserLevel
		}
	} else {
		settings = map[string]interface{}{
			"servers": []map[string]interface{}{
				{
					"address":  node.Address,
					"port":     node.Port,
					"password": node.Password,
				},
			},
		}
	}

	streamSettings, err := BuildStreamSettingsWithErr(node, strictSNI)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"protocol":       "trojan",
		"tag":            tag,
		"settings":       settings,
		"streamSettings": streamSettings,
	}, nil
}
