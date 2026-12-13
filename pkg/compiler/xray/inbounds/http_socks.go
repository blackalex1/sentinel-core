package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func buildSOCKSInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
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

	if _, ok := settings["udp"]; !ok {
		settings["udp"] = true
	}

	if len(sb.Clients) > 0 {
		accounts := extractInboundAccounts(sb.Clients)
		if len(accounts) > 0 {
			settings["auth"] = "password"
			settings["accounts"] = accounts
		} else {
			settings["auth"] = "noauth"
		}
	} else if accs, ok := settings["accounts"].([]interface{}); ok && len(accs) > 0 {
		if _, hasAuth := settings["auth"]; !hasAuth {
			settings["auth"] = "password"
		}
	} else if _, ok := settings["auth"]; !ok {
		settings["auth"] = "noauth"
	}

	if authStr, _ := settings["auth"].(string); authStr != "password" {
		delete(settings, "accounts")
	}

	// Internal Hysteria -> Xray SOCKS bridge inbounds (inbound-*-socks) must not emit
	// duplicate Xray user>>> stats even when SOCKS auth credentials are configured.
	if ulRaw, ok := settings["userLevel"]; ok {
		settings["userLevel"] = common.ParseIntValue(ulRaw)
	} else if strings.HasPrefix(sb.Tag, "inbound-") && strings.HasSuffix(sb.Tag, "-socks") {
		settings["userLevel"] = 99
	}

	streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "socks",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}

func buildHTTPInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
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
		if accounts := extractInboundAccounts(sb.Clients); len(accounts) > 0 {
			settings["accounts"] = accounts
		}
	}

	if _, ok := settings["allowTransparent"]; !ok {
		settings["allowTransparent"] = false
	}
	if ulRaw, ok := settings["userLevel"]; ok {
		settings["userLevel"] = common.ParseIntValue(ulRaw)
	}

	streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "http",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}

func extractInboundAccounts(clients []ast.ServerInboundClient) []map[string]interface{} {
	accounts := make([]map[string]interface{}, 0, len(clients))
	for _, c := range clients {
		user := c.Email
		if user == "" {
			user = c.ID
		}
		pass := c.Password
		if pass == "" {
			pass = c.UUID
		}
		if pass == "" {
			pass = c.ID
		}
		if user != "" && pass != "" {
			accounts = append(accounts, map[string]interface{}{
				"user": user,
				"pass": pass,
			})
		}
	}
	return accounts
}
