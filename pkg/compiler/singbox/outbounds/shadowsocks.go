package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildShadowsocksOutbound compiles an ast.ServerProfile into a Sing-box Shadowsocks outbound object.
func buildShadowsocksOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	cipher := node.Cipher
	if cipher == "" {
		cipher = "2022-blake3-aes-128-gcm"
	}

	out := map[string]interface{}{
		"type":        "shadowsocks",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
		"method":      cipher,
		"password":    node.Password,
	}

	if netMode := normalizeOutboundNetwork(node.Transport); netMode != "" {
		out["network"] = netMode
	} else if node.Extra != nil {
		if netMode := normalizeOutboundNetwork(common.FirstMapStr(node.Extra, "network")); netMode != "" {
			out["network"] = netMode
		}
	}

	if node.Extra != nil {
		if plugin := common.FirstMapStr(node.Extra, "plugin"); plugin != "" {
			out["plugin"] = plugin
		}
		if pluginOpts := common.FirstMapStr(node.Extra, "plugin_opts", "pluginOpts"); pluginOpts != "" {
			out["plugin_opts"] = pluginOpts
		}
	}

	if node.UDPOverTCP {
		out["udp_over_tcp"] = true
	} else if node.Extra != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "udp_over_tcp", "udpOverTcp")); ok && b {
			out["udp_over_tcp"] = true
		}
	}

	if muxMap := buildMultiplex(node); muxMap != nil {
		out["multiplex"] = muxMap
	}

	applyDialerOptions(out, node)
	return out, nil
}

// compileRawShadowsocksOutbound compiles raw settings/streamSettings dictionaries into a Sing-box Shadowsocks outbound object.
func compileRawShadowsocksOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	ssOb := map[string]interface{}{
		"type": "shadowsocks",
		"tag":  tag,
	}

	var server string
	var portRaw interface{}
	var password string
	method := "2022-blake3-aes-128-gcm"

	if sMap != nil {
		server = common.FirstMapStr(sMap, "address", "server", "host")
		portRaw = common.FirstMapVal(sMap, "port", "server_port")
		password = common.FirstMapStr(sMap, "password")
		if m := common.FirstMapStr(sMap, "cipher", "method"); m != "" {
			method = m
		}
		if serversRaw, ok := sMap["servers"].([]interface{}); ok && len(serversRaw) > 0 {
			if firstSrv, ok := serversRaw[0].(map[string]interface{}); ok {
				applyShadowsocksServerFallback(firstSrv, &server, &portRaw, &password, &method)
			}
		} else if serversRaw, ok := sMap["servers"].([]map[string]interface{}); ok && len(serversRaw) > 0 {
			applyShadowsocksServerFallback(serversRaw[0], &server, &portRaw, &password, &method)
		}

		if netMode := normalizeOutboundNetwork(common.FirstMapStr(sMap, "network")); netMode != "" {
			ssOb["network"] = netMode
		}
		if plugin := common.FirstMapStr(sMap, "plugin"); plugin != "" {
			ssOb["plugin"] = plugin
		}
		if pluginOpts := common.FirstMapStr(sMap, "plugin_opts", "pluginOpts"); pluginOpts != "" {
			ssOb["plugin_opts"] = pluginOpts
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "udp_over_tcp", "udpOverTcp")); ok && b {
			ssOb["udp_over_tcp"] = true
		}
	}

	ssOb["server"] = server
	ssOb["method"] = method
	ssOb["password"] = password
	if p := common.ParseIntValue(portRaw); p > 0 {
		ssOb["server_port"] = p
	}

	applyRawMultiplex(ssOb, sMap, tsMap)
	applyRawDialer(ssOb, sMap, tsMap)
	return ssOb
}

func applyShadowsocksServerFallback(firstSrv map[string]interface{}, server *string, portRaw *interface{}, password, method *string) {
	if *server == "" {
		if addr := common.FirstMapStr(firstSrv, "address", "server"); addr != "" {
			*server = addr
		}
	}
	if *portRaw == nil {
		if p := common.FirstMapVal(firstSrv, "port", "server_port"); p != nil {
			*portRaw = p
		}
	}
	if *password == "" {
		if pwd, ok := firstSrv["password"].(string); ok {
			*password = pwd
		}
	}
	if *method == "2022-blake3-aes-128-gcm" {
		if m, ok := firstSrv["method"].(string); ok && m != "" {
			*method = m
		}
	}
}
