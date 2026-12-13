package outbounds

import "github.com/blackalex1/sentinel-core/pkg/ast"

func buildHttpOutboundWithStrict(tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	return buildProxyServerOutbound("http", tag, node, strictSNI)
}

func buildSocksOutboundWithStrict(tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	return buildProxyServerOutbound("socks", tag, node, strictSNI)
}

func buildProxyServerOutbound(protocol string, tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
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

	out := map[string]interface{}{
		"protocol": protocol,
		"tag":      tag,
		"settings": map[string]interface{}{
			"servers": []map[string]interface{}{server},
		},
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
