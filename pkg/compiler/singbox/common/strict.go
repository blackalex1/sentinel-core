package common

import (
	"fmt"
	"strings"
)

// ValidateOutboundsStrict enforces strict TLS/REALITY/ShadowTLS SNI & key checks without fallback domains.
func ValidateOutboundsStrict(outbounds []map[string]interface{}) error {
	for _, ob := range outbounds {
		if ob == nil {
			continue
		}
		obType, _ := ob["type"].(string)
		tag, _ := ob["tag"].(string)
		tLower := strings.ToLower(strings.TrimSpace(obType))

		if tLower == "" || tLower == "direct" || tLower == "block" || tLower == "selector" || tLower == "urltest" {
			continue
		}

		if tLower == "shadowtls" {
			if pwd, _ := ob["password"].(string); strings.TrimSpace(pwd) == "" {
				return fmt.Errorf("shadowtls outbound %q requires password", tag)
			}
		}

		tlsMap, hasTLS := ob["tls"].(map[string]interface{})
		if !hasTLS || tlsMap == nil {
			if tLower == "shadowtls" || tLower == "tuic" || tLower == "anytls" || tLower == "naive" || tLower == "hysteria2" || tLower == "hysteria" {
				return fmt.Errorf("%s outbound %q requires TLS configuration", tLower, tag)
			}
			continue
		}

		enabled, _ := tlsMap["enabled"].(bool)
		if !enabled {
			continue
		}

		sni, _ := tlsMap["server_name"].(string)
		sniTrim := strings.TrimSpace(sni)

		if realityMap, ok := tlsMap["reality"].(map[string]interface{}); ok && realityMap != nil {
			if rEnabled, _ := realityMap["enabled"].(bool); rEnabled {
				if sniTrim == "" {
					return fmt.Errorf("REALITY outbound %q requires SNI (server_name)", tag)
				}
				if pbk, _ := realityMap["public_key"].(string); strings.TrimSpace(pbk) == "" {
					return fmt.Errorf("REALITY outbound %q requires public_key", tag)
				}
				continue
			}
		}

		disableSNI, _ := tlsMap["disable_sni"].(bool)
		hasPin := false
		if pins, ok := tlsMap["certificate_public_key_sha256"].([]string); ok && len(pins) > 0 {
			hasPin = true
		} else if pinsAny, ok := tlsMap["certificate_public_key_sha256"].([]interface{}); ok && len(pinsAny) > 0 {
			hasPin = true
		}

		if tLower == "shadowtls" && sniTrim == "" {
			return fmt.Errorf("shadowtls outbound %q requires explicit SNI (no fallback SNI)", tag)
		}
		if !disableSNI && !hasPin && sniTrim == "" {
			return fmt.Errorf("TLS outbound %q (%s) requires explicit SNI (server_name) or certificate_public_key_sha256", tag, tLower)
		}
	}
	return nil
}
