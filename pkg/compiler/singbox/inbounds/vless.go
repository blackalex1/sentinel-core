package inbounds

import "github.com/blackalex1/sentinel-core/pkg/ast"

func buildVLESSInboundStrict(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	listenAddr := inboundListenAddr(sb)

	inbound := map[string]interface{}{
		"type":        "vless",
		"tag":         sb.Tag,
		"listen":      listenAddr,
		"listen_port": sb.Port,
	}

	// 1. Users
	if len(sb.Clients) > 0 {
		defaultFlow := ""
		if sb.RawSettings != nil {
			if f, ok := sb.RawSettings["flow"].(string); ok && f != "" {
				defaultFlow = f
			}
		}

		users := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			uid := c.UUID
			if uid == "" {
				uid = c.ID
			}
			if uid == "" {
				uid = c.Password
			}
			userMap := map[string]interface{}{
				"name": c.Email,
				"uuid": uid,
			}
			flow := c.Flow
			if flow == "" {
				flow = defaultFlow
			}
			// Sing-box requires flow to be empty or "xtls-rprx-vision", and only for TCP + (Reality or TLS)
			if sb.Transport != "" && sb.Transport != "tcp" {
				flow = ""
			}
			sec := sb.Security
			if sec == "" && sb.StreamSettings != nil {
				if s, ok := sb.StreamSettings["security"].(string); ok {
					sec = s
				}
			}
			if sec != "reality" && sec != "tls" {
				flow = ""
			}
			if flow != "xtls-rprx-vision" {
				flow = ""
			}
			if flow != "" {
				userMap["flow"] = flow
			}
			users = append(users, userMap)
		}
		inbound["users"] = users
	} else if sb.RawSettings != nil {
		if rawClients, ok := sb.RawSettings["clients"].([]interface{}); ok && len(rawClients) > 0 {
			users := make([]map[string]interface{}, 0, len(rawClients))
			for _, rc := range rawClients {
				if rcMap, ok := rc.(map[string]interface{}); ok {
					uid, _ := rcMap["uuid"].(string)
					if uid == "" {
						uid, _ = rcMap["id"].(string)
					}
					if uid == "" {
						uid, _ = rcMap["password"].(string)
					}
					email, _ := rcMap["email"].(string)
					userMap := map[string]interface{}{
						"name": email,
						"uuid": uid,
					}
					if fl, ok := rcMap["flow"].(string); ok && fl == "xtls-rprx-vision" {
						sec := sb.Security
						if sec == "" && sb.StreamSettings != nil {
							if s, ok := sb.StreamSettings["security"].(string); ok {
								sec = s
							}
						}
						if sec == "reality" || sec == "tls" {
							userMap["flow"] = fl
						}
					}
					users = append(users, userMap)
				}
			}
			inbound["users"] = users
		}
	}

	// 2. TLS / Reality
	tlsMap, acmeProv, err := buildTLSFull(sb, false, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}

	// 3. Transport (ws, grpc, http/h2, httpupgrade)
	if trMap := buildTransport(sb); trMap != nil {
		inbound["transport"] = trMap
	}

	// 4. Common options
	applyCommonOptions(inbound, sb)

	return inbound, acmeProv, nil
}
