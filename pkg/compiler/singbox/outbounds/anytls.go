package outbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildAnyTLSOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	out := map[string]interface{}{
		"type":        "anytls",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
		"password":    node.Password,
	}

	idleCheck := node.IdleSessionCheckInterval
	if idleCheck == "" && node.Extra != nil {
		idleCheck = common.FirstMapStr(node.Extra, "idle_session_check_interval", "idleSessionCheckInterval")
	}
	if idleCheck != "" {
		out["idle_session_check_interval"] = idleCheck
	}

	idleTimeout := node.IdleSessionTimeout
	if idleTimeout == "" && node.Extra != nil {
		idleTimeout = common.FirstMapStr(node.Extra, "idle_session_timeout", "idleSessionTimeout")
	}
	if idleTimeout != "" {
		out["idle_session_timeout"] = idleTimeout
	}

	minIdle := node.MinIdleSession
	if minIdle <= 0 && node.Extra != nil {
		minIdle = common.ParseIntValue(common.FirstMapVal(node.Extra, "min_idle_session", "minIdleSession"))
	}
	if minIdle > 0 {
		out["min_idle_session"] = minIdle
	}

	tlsMap := buildTLS(node)
	if tlsMap == nil {
		tlsCopy := *node
		tlsCopy.Security = ast.SecurityTLS
		tlsMap = buildTLS(&tlsCopy)
	}
	if tlsMap != nil {
		out["tls"] = tlsMap
	}

	applyDialerOptions(out, node)
	return out, nil
}

func compileRawAnyTLSOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoAnyTLS,
		Port:     443,
	}
	if sMap != nil {
		node.Address = common.FirstMapStr(sMap, "server", "address", "host")
		if p := common.ParseIntValue(common.FirstMapVal(sMap, "port", "server_port")); p > 0 {
			node.Port = p
		}
		node.Password = common.FirstMapStr(sMap, "password")
		node.IdleSessionCheckInterval = common.FirstMapStr(sMap, "idle_session_check_interval", "idleSessionCheckInterval")
		node.IdleSessionTimeout = common.FirstMapStr(sMap, "idle_session_timeout", "idleSessionTimeout")
		node.MinIdleSession = common.ParseIntValue(common.FirstMapVal(sMap, "min_idle_session", "minIdleSession"))
	}
	hydrateRawServerProfileTLS(node, sMap, tsMap)
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	out, _ := buildAnyTLSOutbound(tag, node)
	return out
}
