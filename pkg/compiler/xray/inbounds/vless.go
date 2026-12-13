package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func buildVLESSInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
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
			flow := c.Flow
			if flow == "" && sb.RawSettings != nil {
				if f, ok := sb.RawSettings["flow"].(string); ok && f != "" {
					flow = f
				}
			}
			// Flow is only supported for TCP/RAW + (Reality or TLS)
			netLower := strings.ToLower(strings.TrimSpace(sb.Transport))
			if netLower != "" && netLower != "tcp" && netLower != "raw" {
				flow = ""
			}
			secVal := sb.Security
			if secVal == "" && sb.StreamSettings != nil {
				if s, ok := sb.StreamSettings["security"].(string); ok {
					secVal = s
				}
			}
			if secVal != "reality" && secVal != "tls" {
				flow = ""
			}
			if flow != "" && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
				flow = ""
			}
			if flow != "" {
				cl["flow"] = flow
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
				if fl, ok := rcMap["flow"].(string); ok && fl != "" {
					cl["flow"] = fl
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
					"id":    uid,
					"email": "default",
				},
			}
		}
	}

	// VLESS Encryption (vlessenc) vs standard VLESS
	hasDecryption := false
	if dec, ok := settings["decryption"].(string); ok && strings.HasPrefix(dec, "mlkem768x25519plus.") {
		settings["decryption"] = dec
		hasDecryption = true
	} else {
		settings["decryption"] = "none"
	}
	delete(settings, "encryption")

	sec := sb.Security
	if sec == "" && sb.StreamSettings != nil {
		if s, ok := sb.StreamSettings["security"].(string); ok {
			sec = s
		}
	}

	streamSettings, err := buildStreamSettingsWithStrict(sb, strict)
	if err != nil {
		return nil, err
	}

	if sec != "reality" && !hasDecryption {
		if len(sb.Fallbacks) > 0 {
			settings["fallbacks"] = normalizeFallbacks(sb.Fallbacks)
		} else if fb, ok := sb.RawSettings["fallbacks"]; ok {
			settings["fallbacks"] = normalizeFallbacks(fb)
		}
	} else {
		delete(settings, "fallbacks")
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}
