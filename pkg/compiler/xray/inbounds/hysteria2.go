package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

// buildHysteria2Inbound compiles either a native Xray v26 Hysteria 2 inbound ("hysteria")
// or the internal local SOCKS bridge listener when pairing with standalone hysteria.exe.
func buildHysteria2Inbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
	netName := strings.ToLower(strings.TrimSpace(sb.Transport))
	if sb.StreamSettings != nil {
		if n, ok := sb.StreamSettings["network"].(string); ok && strings.TrimSpace(n) != "" {
			netName = strings.ToLower(strings.TrimSpace(n))
		}
	}

	isNativeXrayHysteria := strings.EqualFold(sb.Protocol, "hysteria") || netName == "hysteria"
	if !isNativeXrayHysteria {
		streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"tag":      sb.Tag,
			"port":     sb.Port,
			"listen":   "127.0.0.1",
			"protocol": "socks",
			"settings": map[string]interface{}{
				"udp":       true,
				"auth":      "noauth",
				"userLevel": 99,
			},
			"streamSettings": streamSettings,
			"sniffing":       buildSniffing(sb),
		}, nil
	}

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
	settings["version"] = 2

	if len(sb.Clients) > 0 {
		clients := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			auth := c.Password
			if auth == "" {
				auth = c.ID
			}
			if auth == "" {
				auth = c.UUID
			}
			cl := map[string]interface{}{"auth": auth}
			if c.Email != "" {
				cl["email"] = c.Email
			}
			clients = append(clients, cl)
		}
		settings["clients"] = clients
	} else if rawList, ok := settings["clients"].([]interface{}); !ok || len(rawList) == 0 {
		pwd, err := crypto.GenerateRandomPassword(16)
		if err != nil {
			return nil, err
		}
		settings["clients"] = []map[string]interface{}{{"auth": pwd, "email": "default"}}
	}

	// Ensure native Xray streamSettings has network=hysteria and security=tls
	specCopy := *sb
	specCopy.Transport = "hysteria"
	if specCopy.Security == "" {
		specCopy.Security = ast.SecurityTLS
	}
	streamSettings, err := buildStreamSettingsWithStrict(&specCopy, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "hysteria",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}
