package inbounds

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildTLSFull(sb *ast.ServerInboundSpec, forceTLS bool, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	if sb == nil {
		return nil, nil, nil
	}

	sec := strings.ToLower(strings.TrimSpace(sb.Security))
	if sec == "" && sb.StreamSettings != nil {
		if s, ok := sb.StreamSettings["security"].(string); ok {
			sec = strings.ToLower(strings.TrimSpace(s))
		}
	}
	if forceTLS && (sec == "" || sec == ast.SecurityNone) {
		sec = ast.SecurityTLS
	}

	if sec != ast.SecurityTLS && sec != ast.SecurityReality {
		return nil, nil, nil
	}

	tlsMap := map[string]interface{}{
		"enabled": true,
	}
	var acmeProvider map[string]interface{}

	if sb.SNI != "" {
		tlsMap["server_name"] = sb.SNI
	}
	if sb.CertPath != "" {
		tlsMap["certificate_path"] = sb.CertPath
	}
	if sb.KeyPath != "" {
		tlsMap["key_path"] = sb.KeyPath
	}

	var tlsSet, rsSet, hySet map[string]interface{}
	if sb.StreamSettings != nil {
		tlsSet = common.ParseMapOrJSON(sb.StreamSettings["tlsSettings"])
		rsSet = common.ParseMapOrJSON(sb.StreamSettings["realitySettings"])
		hySet = common.ParseMapOrJSON(sb.StreamSettings["hysteria"])
	}

	if len(tlsSet) > 0 {
		if sn := common.FirstMapStr(tlsSet, "serverName", "server_name"); sn != "" {
			tlsMap["server_name"] = sn
		}
		if alpn := common.ExtractStringList(tlsSet["alpn"]); len(alpn) > 0 {
			tlsMap["alpn"] = alpn
		}
		if mv := common.FirstMapStr(tlsSet, "minVersion", "min_version"); mv != "" {
			tlsMap["min_version"] = mv
		}
		if mv := common.FirstMapStr(tlsSet, "maxVersion", "max_version"); mv != "" {
			tlsMap["max_version"] = mv
		}
		if cs := common.ExtractStringList(common.FirstMapVal(tlsSet, "cipherSuites", "cipher_suites")); len(cs) > 0 {
			tlsMap["cipher_suites"] = cs
		}
		if curves := common.ExtractStringList(common.FirstMapVal(tlsSet, "curvePreferences", "curve_preferences", "curves")); len(curves) > 0 {
			tlsMap["curve_preferences"] = curves
		}
		if ca := common.FirstMapStr(tlsSet, "clientAuthentication", "client_authentication"); ca != "" {
			tlsMap["client_authentication"] = ca
		}
		if ccp := common.ExtractStringList(common.FirstMapVal(tlsSet, "clientCertificatePath", "client_certificate_path")); len(ccp) > 0 {
			tlsMap["client_certificate_path"] = ccp
		}
		if ccSha := common.ExtractStringList(common.FirstMapVal(tlsSet, "clientCertificatePublicKeySha256", "client_certificate_public_key_sha256")); len(ccSha) > 0 {
			tlsMap["client_certificate_public_key_sha256"] = ccSha
		}
		if ht := common.ParseDurationField(common.FirstMapVal(tlsSet, "handshakeTimeout", "handshake_timeout")); ht != "" {
			tlsMap["handshake_timeout"] = ht
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "kernelTx", "kernel_tx")); ok && b {
			tlsMap["kernel_tx"] = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "kernelRx", "kernel_rx")); ok && b {
			tlsMap["kernel_rx"] = true
		}

		// Certificate files / inline PEM
		if cp := common.FirstMapStr(tlsSet, "certificatePath", "certificate_path", "certificateFile"); cp != "" {
			tlsMap["certificate_path"] = cp
		}
		if kp := common.FirstMapStr(tlsSet, "keyPath", "key_path", "keyFile"); kp != "" {
			tlsMap["key_path"] = kp
		}
		if certInline := common.FirstMapStr(tlsSet, "certificate"); certInline != "" {
			tlsMap["certificate"] = certInline
		}
		if keyInline := common.FirstMapStr(tlsSet, "key"); keyInline != "" {
			tlsMap["key"] = keyInline
		}
		for _, cert := range common.UnmarshalAnyMapSlice(tlsSet["certificates"]) {
			cf := common.FirstMapStr(cert, "certificateFile", "certificate_path")
			kf := common.FirstMapStr(cert, "keyFile", "key_path")
			if cf != "" && kf != "" {
				tlsMap["certificate_path"] = cf
				tlsMap["key_path"] = kf
				break
			}
			ci := common.FirstMapStr(cert, "certificate")
			ki := common.FirstMapStr(cert, "key")
			if ci != "" && ki != "" {
				tlsMap["certificate"] = ci
				tlsMap["key"] = ki
				break
			}
		}

		// ECH configuration
		if echMap := common.ParseMapOrJSON(tlsSet["ech"]); len(echMap) > 0 {
			echEnabled, hasEnabled := common.ParseBoolValue(echMap["enabled"])
			if !hasEnabled || echEnabled {
				echOut := map[string]interface{}{"enabled": true}
				if k := common.FirstMapStr(echMap, "key"); k != "" {
					echOut["key"] = k
				}
				if kp := common.FirstMapStr(echMap, "key_path", "keyPath"); kp != "" {
					echOut["key_path"] = kp
				}
				if len(echOut) > 1 {
					tlsMap["ech"] = echOut
				}
			}
		} else if echKeys := common.FirstMapStr(tlsSet, "echServerKeys", "echKeyPath", "ech_key"); echKeys != "" {
			echOut := map[string]interface{}{"enabled": true}
			if strings.Contains(echKeys, "BEGIN ECH KEYS") {
				echOut["key"] = echKeys
			} else if strings.Contains(echKeys, "/") || strings.Contains(echKeys, "\\") || strings.HasSuffix(strings.ToLower(echKeys), ".pem") {
				echOut["key_path"] = echKeys
			} else {
				echOut["key"] = echKeys
			}
			tlsMap["ech"] = echOut
		}

		// ACME -> Sing-box 1.14+ certificate_providers (replaces deprecated inline tls.acme)
		if cpRef := common.FirstMapStr(tlsSet, "certificateProvider", "certificate_provider"); cpRef != "" {
			tlsMap["certificate_provider"] = cpRef
		} else if acmeRaw := common.FirstMapVal(tlsSet, "acme"); acmeRaw != nil {
			sniStr, _ := tlsMap["server_name"].(string)
			var fallbackDomains []string
			if sniStr != "" {
				fallbackDomains = []string{sniStr}
			}
			provTag, prov, acmeErr := buildACMEProvider(sb.Tag, acmeRaw, fallbackDomains, sniStr)
			if acmeErr != nil && strict {
				return nil, nil, acmeErr
			}
			if prov != nil {
				tlsMap["certificate_provider"] = provTag
				acmeProvider = prov
			}
		}
	}

	// Hysteria ACME/ECH on Sing-box when certMode == "acme" or ECH key provided
	if len(hySet) > 0 {
		certMode := strings.ToLower(strings.TrimSpace(common.FirstMapStr(hySet, "certMode", "cert_mode")))
		if certMode == "acme" {
			domains := common.ExtractStringList(common.FirstMapVal(hySet, "acmeDomains", "acme_domains"))
			sniStr, _ := tlsMap["server_name"].(string)
			if len(domains) == 0 && sniStr != "" {
				domains = []string{sniStr}
			}
			acmeSpec := map[string]interface{}{
				"domains":  domains,
				"email":    common.FirstMapStr(hySet, "acmeEmail", "acme_email"),
				"provider": common.FirstMapStr(hySet, "acmeCa", "acme_ca"),
				"dir":      common.FirstMapStr(hySet, "acmeDir"),
				"altPort":  common.FirstMapVal(hySet, "acmeAltPort"),
			}
			delete(tlsMap, "certificate_path")
			delete(tlsMap, "key_path")
			provTag, prov, acmeErr := buildACMEProvider(sb.Tag, acmeSpec, domains, sniStr)
			if acmeErr != nil && strict {
				return nil, nil, acmeErr
			}
			if prov != nil {
				tlsMap["certificate_provider"] = provTag
				acmeProvider = prov
			}
		}
		if _, hasECH := tlsMap["ech"]; !hasECH {
			if ek := common.FirstMapStr(hySet, "echKeyPath", "ech_key_path"); ek != "" {
				tlsMap["ech"] = map[string]interface{}{
					"enabled":  true,
					"key_path": ek,
				}
			}
		}
	}

	if sec == ast.SecurityReality {
		// Sing-box forbids certificate fields when REALITY is enabled.
		delete(tlsMap, "certificate_path")
		delete(tlsMap, "key_path")
		delete(tlsMap, "certificate")
		delete(tlsMap, "key")
		delete(tlsMap, "certificate_provider")
		acmeProvider = nil

		realityMap := map[string]interface{}{
			"enabled": true,
		}
		privKey := strings.TrimSpace(sb.PrivateKey)
		if privKey == "" && len(rsSet) > 0 {
			privKey = common.FirstMapStr(rsSet, "privateKey", "private_key")
		}
		if privKey != "" {
			realityMap["private_key"] = privKey
		}

		shortIDs := sb.ShortIDs
		if len(shortIDs) == 0 && len(rsSet) > 0 {
			shortIDs = common.ExtractStringList(common.FirstMapVal(rsSet, "shortIds", "short_id"))
		}
		if len(shortIDs) > 0 {
			realityMap["short_id"] = shortIDs
		}

		var destStr string
		if len(rsSet) > 0 {
			destStr = common.FirstMapStr(rsSet, "dest", "target")
			if destStr == "" {
				if hsMap := common.ParseMapOrJSON(rsSet["handshake"]); len(hsMap) > 0 {
					h := common.FirstMapStr(hsMap, "server", "address", "host")
					p := common.ParseIntValue(common.FirstMapVal(hsMap, "server_port", "port"))
					if p <= 0 {
						p = 443
					}
					if h != "" {
						destStr = net.JoinHostPort(h, strconv.Itoa(p))
					}
				}
			}
			if names := common.ExtractStringList(common.FirstMapVal(rsSet, "serverNames", "server_names")); len(names) > 0 {
				if _, hasSN := tlsMap["server_name"]; !hasSN {
					tlsMap["server_name"] = names[0]
				}
			}
			if mtd := common.FirstMapVal(rsSet, "maxTimeDiff", "max_time_difference"); mtd != nil {
				switch mv := mtd.(type) {
				case string:
					if strings.TrimSpace(mv) != "" && strings.TrimSpace(mv) != "0" {
						if _, err := strconv.Atoi(strings.TrimSpace(mv)); err == nil {
							realityMap["max_time_difference"] = strings.TrimSpace(mv) + "ms"
						} else {
							realityMap["max_time_difference"] = strings.TrimSpace(mv)
						}
					}
				case int:
					if mv > 0 {
						realityMap["max_time_difference"] = strconv.Itoa(mv) + "ms"
					}
				case float64:
					if int(mv) > 0 {
						realityMap["max_time_difference"] = strconv.Itoa(int(mv)) + "ms"
					}
				}
			}
		}

		if destStr == "" {
			if sniExplicit, _ := tlsMap["server_name"].(string); strings.TrimSpace(sniExplicit) != "" {
				destStr = net.JoinHostPort(strings.TrimSpace(sniExplicit), "443")
			}
		}

		if destStr != "" {
			host, portNum := common.ParseHostPortValue(destStr, 443)
			if host != "" {
				realityMap["handshake"] = map[string]interface{}{
					"server":      host,
					"server_port": portNum,
				}
				if _, hasSN := tlsMap["server_name"]; !hasSN {
					tlsMap["server_name"] = host
				}
			}
		}

		if strict {
			if _, hasHS := realityMap["handshake"]; !hasHS {
				return nil, nil, fmt.Errorf("REALITY inbound %q requires handshake destination (dest / serverNames)", sb.Tag)
			}
			if sniVal, _ := tlsMap["server_name"].(string); strings.TrimSpace(sniVal) == "" {
				return nil, nil, fmt.Errorf("REALITY inbound %q requires explicit SNI (no fallback SNI)", sb.Tag)
			}
			if priv, _ := realityMap["private_key"].(string); strings.TrimSpace(priv) == "" {
				return nil, nil, fmt.Errorf("REALITY inbound %q requires private_key", sb.Tag)
			}
		}

		tlsMap["reality"] = realityMap
	} else if strict {
		sniVal, _ := tlsMap["server_name"].(string)
		certPath, _ := tlsMap["certificate_path"].(string)
		keyPath, _ := tlsMap["key_path"].(string)
		certInline, _ := tlsMap["certificate"].(string)
		keyInline, _ := tlsMap["key"].(string)
		certProv, _ := tlsMap["certificate_provider"].(string)
		hasCertFiles := strings.TrimSpace(certPath) != "" && strings.TrimSpace(keyPath) != ""
		hasCertInline := strings.TrimSpace(certInline) != "" && strings.TrimSpace(keyInline) != ""
		if strings.TrimSpace(sniVal) == "" && !hasCertFiles && !hasCertInline && strings.TrimSpace(certProv) == "" {
			return nil, nil, fmt.Errorf("TLS inbound %q requires SNI (serverName), certificate/key files, or ACME certificate_provider", sb.Tag)
		}
	}

	return tlsMap, acmeProvider, nil
}

func buildTLS(sb *ast.ServerInboundSpec) map[string]interface{} {
	tlsMap, _, _ := buildTLSFull(sb, false, false)
	return tlsMap
}
