package server

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func applyServerTLSAndACME(configObj map[string]interface{}, inbound *ast.ServerInboundSpec, strictMode bool) error {
	certMode := strings.ToLower(strings.TrimSpace(inbound.CertMode))
	if certMode == "acme" {
		if inbound.ACME == nil || len(inbound.ACME.Domains) == 0 {
			return fmt.Errorf("hysteria2 ACME mode requires at least one domain (acmeDomains)")
		}
		acmeObj := map[string]interface{}{
			"domains": inbound.ACME.Domains,
		}
		if email := strings.TrimSpace(inbound.ACME.Email); email != "" {
			acmeObj["email"] = email
		}
		if ca := strings.TrimSpace(inbound.ACME.CA); ca != "" {
			acmeObj["ca"] = ca
		}
		if lh := strings.TrimSpace(inbound.ACME.ListenHost); lh != "" {
			acmeObj["listenHost"] = lh
		}
		if dir := strings.TrimSpace(inbound.ACME.Dir); dir != "" {
			acmeObj["dir"] = dir
		}
		acmeType := strings.ToLower(strings.TrimSpace(inbound.ACME.Type))
		if acmeType != "" {
			acmeObj["type"] = acmeType
			if inbound.ACME.AltPort > 0 && (acmeType == "http" || acmeType == "tls") {
				acmeObj[acmeType] = map[string]interface{}{"altPort": inbound.ACME.AltPort}
			}
		}
		configObj["acme"] = acmeObj
		return nil
	}

	if certMode == "custom" && (strings.TrimSpace(inbound.CertPath) == "" || strings.TrimSpace(inbound.KeyPath) == "") {
		return fmt.Errorf("hysteria2 custom TLS certificate mode requires both certPath and keyPath")
	}

	tlsMap := map[string]interface{}{}
	if inbound.CertPath != "" && inbound.KeyPath != "" {
		tlsMap["cert"] = inbound.CertPath
		tlsMap["key"] = inbound.KeyPath
	} else if strictMode {
		return fmt.Errorf("hysteria2 TLS requires certificate files or ACME domains")
	}
	if inbound.SNI != "" {
		tlsMap["sni"] = inbound.SNI
	}
	if sg := strings.TrimSpace(inbound.SNIGuard); sg != "" {
		tlsMap["sniGuard"] = sg
	}
	if ca := strings.TrimSpace(inbound.ClientCA); ca != "" {
		tlsMap["clientCA"] = ca
	}
	if len(tlsMap) > 0 {
		configObj["tls"] = tlsMap
	}
	return nil
}

func applyServerAuth(configObj map[string]interface{}, inbound *ast.ServerInboundSpec) {
	if inbound.AuthURL != "" {
		httpAuth := map[string]interface{}{
			"url": inbound.AuthURL,
		}
		if inbound.Insecure || strings.Contains(inbound.AuthURL, "127.0.0.1") || strings.Contains(inbound.AuthURL, "localhost") {
			httpAuth["insecure"] = true
		}
		configObj["auth"] = map[string]interface{}{
			"type": "http",
			"http": httpAuth,
		}
		return
	}
	for _, c := range inbound.Clients {
		if c.Email == "http_webhook" || c.Email == "webhook-backend" || c.ID == "webhook" {
			httpAuth := map[string]interface{}{
				"url": c.Password,
			}
			if inbound.Insecure || strings.Contains(c.Password, "127.0.0.1") || strings.Contains(c.Password, "localhost") {
				httpAuth["insecure"] = true
			}
			configObj["auth"] = map[string]interface{}{
				"type": "http",
				"http": httpAuth,
			}
			return
		}
	}
	if len(inbound.Clients) > 0 {
		userPassMap := make(map[string]string)
		for _, c := range inbound.Clients {
			user := c.Email
			if user == "" {
				user = c.UUID
			}
			if user == "" {
				user = "user"
			}
			userPassMap[user] = c.Password
		}
		configObj["auth"] = map[string]interface{}{
			"type":     "userpass",
			"userpass": userPassMap,
		}
		return
	}
	configObj["auth"] = map[string]interface{}{
		"type":     "password",
		"password": "default-secret",
	}
}

func applyServerObfs(configObj map[string]interface{}, inbound *ast.ServerInboundSpec) error {
	obfsType := strings.ToLower(strings.TrimSpace(inbound.ObfsType))
	if obfsType == "none" {
		return nil
	}
	if inbound.ObfsPassword == "" {
		if obfsType != "" {
			return fmt.Errorf("hysteria2 obfs (%s) requires obfsPassword", obfsType)
		}
		return nil
	}
	if obfsType == "" {
		obfsType = "salamander"
	} else {
		obfsType = strings.TrimSpace(inbound.ObfsType)
	}
	if strings.EqualFold(obfsType, "gecko") && len(inbound.ObfsPassword) < 4 {
		return fmt.Errorf("hysteria2 obfs.gecko requires a password (PSK) of at least 4 bytes")
	}
	configObj["obfs"] = map[string]interface{}{
		"type": obfsType,
		obfsType: map[string]interface{}{
			"password": inbound.ObfsPassword,
		},
	}
	return nil
}

func applyServerMasquerade(configObj map[string]interface{}, inbound *ast.ServerInboundSpec, hyStream map[string]interface{}, strictMode bool) error {
	masqType := strings.ToLower(strings.TrimSpace(inbound.MasqType))
	if masqType == "" || masqType == "none" || masqType == "off" {
		return nil
	}
	masqMap := map[string]interface{}{}
	switch masqType {
	case "file":
		if strings.TrimSpace(inbound.MasqValue) == "" {
			if strictMode {
				return fmt.Errorf("hysteria2 file masquerade requires directory path (masqValue)")
			}
			return nil
		}
		masqMap["type"] = "file"
		masqMap["file"] = map[string]interface{}{"dir": strings.TrimSpace(inbound.MasqValue)}
	case "proxy":
		if strings.TrimSpace(inbound.MasqValue) == "" {
			if strictMode {
				return fmt.Errorf("hysteria2 proxy masquerade requires target URL (masqValue)")
			}
			return nil
		}
		rewriteHost := true
		if hyStream != nil {
			if rawRW, exists := hyStream["masqRewriteHost"]; exists {
				if rwBool, ok := rawRW.(bool); ok {
					rewriteHost = rwBool
				}
			}
		} else if inbound.MasqRewriteHost {
			rewriteHost = true
		}
		proxyObj := map[string]interface{}{
			"url":         normalizeMasqURL(inbound.MasqValue),
			"rewriteHost": rewriteHost,
		}
		if inbound.MasqInsecure {
			proxyObj["insecure"] = true
		}
		masqMap["type"] = "proxy"
		masqMap["proxy"] = proxyObj
	case "string", "status", "drop":
		statusCode := 404
		if inbound.MasqStatusCode > 0 {
			statusCode = inbound.MasqStatusCode
		} else if masqType == "status" && inbound.MasqValue != "" {
			if scInt, err := strconv.Atoi(strings.TrimSpace(inbound.MasqValue)); err == nil && scInt > 0 {
				statusCode = scInt
			}
		}
		content := inbound.MasqValue
		if content == "" || (masqType == "status" && strconv.Itoa(statusCode) == strings.TrimSpace(content)) {
			switch statusCode {
			case 403:
				content = "Forbidden"
			case 444:
				content = "Connection dropped"
			default:
				content = "Not Found"
			}
		}
		strObj := map[string]interface{}{
			"statusCode": statusCode,
			"content":    content,
		}
		if len(inbound.MasqHeaders) > 0 {
			strObj["headers"] = inbound.MasqHeaders
		}
		masqMap["type"] = "string"
		masqMap["string"] = strObj
	default:
		if strictMode {
			return fmt.Errorf("unsupported hysteria2 masquerade type: %s", masqType)
		}
		return nil
	}
	if lh := strings.TrimSpace(inbound.MasqListenHTTP); lh != "" {
		masqMap["listenHTTP"] = lh
	}
	if lhs := strings.TrimSpace(inbound.MasqListenHTTPS); lhs != "" {
		masqMap["listenHTTPS"] = lhs
	}
	if inbound.MasqForceHTTPS {
		masqMap["forceHTTPS"] = true
	}
	configObj["masquerade"] = masqMap
	return nil
}

func normalizeMasqURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return "https://" + raw
	}
	return raw
}
