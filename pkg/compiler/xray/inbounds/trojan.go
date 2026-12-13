package inbounds

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func buildTrojanInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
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
			pwd := c.Password
			if pwd == "" {
				pwd = c.UUID
			}
			if pwd == "" {
				pwd = c.ID
			}
			clients = append(clients, map[string]interface{}{
				"password": pwd,
				"email":    c.Email,
			})
		}
		settings["clients"] = clients
	} else if rawClients, ok := settings["clients"].([]interface{}); ok && len(rawClients) > 0 {
		clients := make([]map[string]interface{}, 0, len(rawClients))
		for _, rc := range rawClients {
			if rcMap, ok := rc.(map[string]interface{}); ok {
				pwd, _ := rcMap["password"].(string)
				if pwd == "" {
					pwd, _ = rcMap["id"].(string)
				}
				if pwd == "" {
					pwd, _ = rcMap["uuid"].(string)
				}
				email, _ := rcMap["email"].(string)
				clients = append(clients, map[string]interface{}{
					"password": pwd,
					"email":    email,
				})
			}
		}
		settings["clients"] = clients
	}
	if clientsList, ok := settings["clients"].([]map[string]interface{}); !ok || len(clientsList) == 0 {
		if rawList, ok := settings["clients"].([]interface{}); !ok || len(rawList) == 0 {
			pwd, err := crypto.GenerateRandomPassword(16)
			if err != nil {
				return nil, err
			}
			settings["clients"] = []map[string]interface{}{
				{
					"password": pwd,
					"email":    "default",
				},
			}
		}
	}

	if len(sb.Fallbacks) > 0 {
		settings["fallbacks"] = normalizeFallbacks(sb.Fallbacks)
	} else if fb, ok := sb.RawSettings["fallbacks"]; ok {
		settings["fallbacks"] = normalizeFallbacks(fb)
	}

	streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "trojan",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}
