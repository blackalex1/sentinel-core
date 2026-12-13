package inbounds

import (
	"fmt"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildTUICInboundStrict(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "tuic",
		"tag":         sb.Tag,
		"listen":      inboundListenAddr(sb),
		"listen_port": sb.Port,
	}

	if len(sb.Clients) > 0 {
		users := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			uid := c.UUID
			if uid == "" {
				uid = c.ID
			}
			pwd := c.Password
			if pwd == "" {
				pwd = uid
			}
			users = append(users, map[string]interface{}{
				"name":     c.Email,
				"uuid":     uid,
				"password": pwd,
			})
		}
		inbound["users"] = users
	} else if sb.RawSettings != nil {
		if rawClients, ok := sb.RawSettings["clients"].([]interface{}); ok && len(rawClients) > 0 {
			users := make([]map[string]interface{}, 0, len(rawClients))
			for _, rc := range rawClients {
				if m, ok := rc.(map[string]interface{}); ok {
					uid := common.FirstMapStr(m, "uuid", "id")
					pwd := common.FirstMapStr(m, "password", "pass")
					if pwd == "" {
						pwd = uid
					}
					users = append(users, map[string]interface{}{
						"name":     common.FirstMapStr(m, "email", "name"),
						"uuid":     uid,
						"password": pwd,
					})
				}
			}
			inbound["users"] = users
		}
	}

	if strict {
		if users, _ := inbound["users"].([]map[string]interface{}); len(users) == 0 {
			return nil, nil, fmt.Errorf("TUIC inbound %q requires at least one user (UUID + password)", sb.Tag)
		}
	}

	var tuicSection map[string]interface{}
	if sb.StreamSettings != nil {
		tuicSection = common.ParseMapOrJSON(sb.StreamSettings["tuic"])
	}

	getTUICOpt := func(keys ...string) interface{} {
		if v := common.FirstMapVal(tuicSection, keys...); v != nil {
			return v
		}
		if sb.RawSettings != nil {
			return common.FirstMapVal(sb.RawSettings, keys...)
		}
		return nil
	}

	if cc := common.FirstMapStr(tuicSection, "congestionControl", "congestion_control"); cc != "" {
		inbound["congestion_control"] = cc
	} else if sb.RawSettings != nil {
		if cc := common.FirstMapStr(sb.RawSettings, "congestionControl", "congestion_control"); cc != "" {
			inbound["congestion_control"] = cc
		}
	}
	if b, ok := common.ParseBoolValue(getTUICOpt("zeroRttHandshake", "zero_rtt_handshake")); ok && b {
		inbound["zero_rtt_handshake"] = true
	}
	if at := common.ParseDurationField(getTUICOpt("authTimeout", "auth_timeout")); at != "" {
		inbound["auth_timeout"] = at
	}
	if hb := common.ParseDurationField(getTUICOpt("heartbeat")); hb != "" {
		inbound["heartbeat"] = hb
	}

	// TUIC always requires TLS enabled in Sing-box 1.14.7
	tlsMap, acmeProv, err := buildTLSFull(sb, true, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}

	applyQUICTimeoutsAndWindows(inbound, sb, tuicSection)
	applyCommonOptions(inbound, sb)
	return inbound, acmeProv, nil
}
