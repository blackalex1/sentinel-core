package inbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func buildVMessInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
	listenAddr := sb.ListenAddress
	if listenAddr == "" {
		listenAddr = "::"
	}

	settings := map[string]interface{}{}
	if sb.RawSettings != nil {
		for k, v := range sb.RawSettings {
			settings[k] = v
		}
	}

	if len(sb.Clients) > 0 {
		clients := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			uid := c.UUID
			if uid == "" {
				uid = c.ID
			}
			if uid == "" {
				uid = c.Password
			}
			cl := map[string]interface{}{
				"id":    uid,
				"email": c.Email,
			}
			alt := c.AlterID
			if alt <= 0 && sb.RawSettings != nil {
				alt = common.ParseIntValue(sb.RawSettings["alterId"])
			}
			if alt > 0 {
				cl["alterId"] = alt
			}
			if c.Security != "" {
				cl["security"] = c.Security
			}
			clients = append(clients, cl)
		}
		settings["clients"] = clients
	} else if rawClients, ok := settings["clients"].([]interface{}); ok && len(rawClients) > 0 {
		clients := make([]map[string]interface{}, 0, len(rawClients))
		for _, rc := range rawClients {
			if rcMap, ok := rc.(map[string]interface{}); ok {
				uid, _ := rcMap["id"].(string)
				if uid == "" {
					uid, _ = rcMap["uuid"].(string)
				}
				if uid == "" {
					uid, _ = rcMap["password"].(string)
				}
				email, _ := rcMap["email"].(string)
				cl := map[string]interface{}{
					"id":    uid,
					"email": email,
				}
				if alt := common.ParseIntValue(rcMap["alterId"]); alt > 0 {
					cl["alterId"] = alt
				}
				if sec, ok := rcMap["security"].(string); ok && sec != "" {
					cl["security"] = sec
				}
				clients = append(clients, cl)
			}
		}
		settings["clients"] = clients
	}
	if clientsList, ok := settings["clients"].([]map[string]interface{}); !ok || len(clientsList) == 0 {
		if rawList, ok := settings["clients"].([]interface{}); !ok || len(rawList) == 0 {
			uid, err := crypto.GenerateRandomUUID()
			if err != nil {
				return nil, err
			}
			settings["clients"] = []map[string]interface{}{
				{
					"id":       uid,
					"email":    "default",
					"alterId":  0,
					"security": "auto",
				},
			}
		}
	}

	streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "vmess",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}
