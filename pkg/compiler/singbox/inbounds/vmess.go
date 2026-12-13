package inbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildVMessInboundStrict(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	inbound := map[string]interface{}{
		"type":        "vmess",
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
			if uid == "" {
				uid = c.Password
			}
			u := map[string]interface{}{
				"name": c.Email,
				"uuid": uid,
			}
			if c.AlterID > 0 {
				u["alterId"] = c.AlterID
			}
			users = append(users, u)
		}
		inbound["users"] = users
	} else if sb.RawSettings != nil {
		if rawClients, ok := sb.RawSettings["clients"].([]interface{}); ok && len(rawClients) > 0 {
			users := make([]map[string]interface{}, 0, len(rawClients))
			for _, rc := range rawClients {
				if rcMap, ok := rc.(map[string]interface{}); ok {
					uid := common.FirstMapStr(rcMap, "uuid", "id", "password")
					email := common.FirstMapStr(rcMap, "email", "name")
					u := map[string]interface{}{
						"name": email,
						"uuid": uid,
					}
					if aid := common.ParseIntValue(rcMap["alterId"]); aid > 0 {
						u["alterId"] = aid
					}
					users = append(users, u)
				}
			}
			inbound["users"] = users
		}
	}

	tlsMap, acmeProv, err := buildTLSFull(sb, false, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}
	if trMap := buildTransport(sb); trMap != nil {
		inbound["transport"] = trMap
	}
	applyCommonOptions(inbound, sb)
	return inbound, acmeProv, nil
}
