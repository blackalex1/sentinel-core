package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func buildShadowsocksInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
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

	// 1. Resolve method
	method := ""
	if m, ok := settings["method"].(string); ok && m != "" {
		method = m
	} else if c, ok := settings["cipher"].(string); ok && c != "" {
		method = c
	}
	if method == "" && sb.Security != "" && sb.Security != "none" {
		method = sb.Security
	}
	if method == "" {
		method = "2022-blake3-aes-128-gcm"
	}
	settings["method"] = method

	// 2. Extract password
	pwd := ""
	if len(sb.Clients) > 0 {
		pwd = sb.Clients[0].Password
		if pwd == "" {
			pwd = sb.Clients[0].ID
		}
		if pwd == "" {
			pwd = sb.Clients[0].UUID
		}
	}
	if pwd == "" {
		if p, ok := settings["password"].(string); ok && p != "" {
			pwd = p
		}
	}
	if pwd == "" {
		if rawClients, ok := settings["clients"].([]interface{}); ok && len(rawClients) > 0 {
			if rcMap, ok := rawClients[0].(map[string]interface{}); ok {
				if p, ok := rcMap["password"].(string); ok && p != "" {
					pwd = p
				} else if p, ok := rcMap["id"].(string); ok && p != "" {
					pwd = p
				} else if p, ok := rcMap["uuid"].(string); ok && p != "" {
					pwd = p
				}
			}
		}
	}
	if pwd == "" {
		var err error
		pwd, err = crypto.GenerateShadowsocksKey(method)
		if err != nil {
			return nil, err
		}
	}
	settings["password"] = pwd

	// 3. Xray supports SS-2022 multi-user `clients` only for 2022-blake3-aes-*-gcm;
	// classic AEAD and 2022-blake3-chacha20-poly1305 expect root password with no clients array.
	if !strings.HasPrefix(strings.ToLower(method), "2022-blake3-aes-") {
		delete(settings, "clients")
	} else {
		// For 2022 multi-user, build clients array with password field
		if len(sb.Clients) > 0 {
			clients := make([]map[string]interface{}, 0, len(sb.Clients))
			for _, c := range sb.Clients {
				cpwd := c.Password
				if cpwd == "" {
					cpwd = c.ID
				}
				if cpwd == "" {
					cpwd = c.UUID
				}
				clients = append(clients, map[string]interface{}{
					"password": cpwd,
					"email":    c.Email,
				})
			}
			settings["clients"] = clients
		}
	}

	if net, ok := settings["network"].(string); !ok || net == "" {
		settings["network"] = "tcp,udp"
	}

	streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "shadowsocks",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}
