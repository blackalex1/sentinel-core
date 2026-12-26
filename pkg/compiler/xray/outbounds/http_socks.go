package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func buildHttpOutboundWithStrict(tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	return buildProxyServerOutbound("http", tag, node, coreVersion, strictSNI)
}

func buildSocksOutboundWithStrict(tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	return buildProxyServerOutbound("socks", tag, node, coreVersion, strictSNI)
}

func buildProxyServerOutbound(protocol string, tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	var settings map[string]interface{}
	if common.SupportsXrayFlatOutbounds(coreVersion) {
		settings = map[string]interface{}{
			"address": node.Address,
			"port":    node.Port,
		}
		if node.Username != "" || node.Password != "" {
			settings["user"] = node.Username
			settings["pass"] = node.Password
		}
		if node.UserLevel > 0 {
			settings["level"] = node.UserLevel
		}
	} else {
		server := map[string]interface{}{
			"address": node.Address,
			"port":    node.Port,
		}

		if node.Username != "" || node.Password != "" {
			server["users"] = []map[string]interface{}{
				{
					"user":  node.Username,
					"pass":  node.Password,
					"level": node.UserLevel,
				},
			}
		}
		settings = map[string]interface{}{
			"servers": []map[string]interface{}{server},
		}
	}

	out := map[string]interface{}{
		"protocol": protocol,
		"tag":      tag,
		"settings": settings,
	}
	if (node.Transport != "" && node.Transport != "tcp") || (node.Security != "" && node.Security != "none") || len(node.FinalMask) > 0 {
		stream, err := BuildStreamSettingsWithErr(node, strictSNI)
		if err != nil {
			return nil, err
		}
		out["streamSettings"] = stream
	}
	return out, nil
}
