package outbounds

import (
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// isHexLeafCertSHA256 reports whether pin is a 64-char hex (or colon-separated) leaf certificate SHA-256 fingerprint.
// Sing-box certificate_public_key_sha256 compares base64-encoded SubjectPublicKeyInfo (SPKI) hashes, never leaf DER hex.
func isHexLeafCertSHA256(pin string) bool {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ':', '-', ' ', '\t':
			return -1
		default:
			return r
		}
	}, strings.TrimSpace(pin))
	if len(clean) != 64 {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func filterSingboxSPKIPins(pins []string) []string {
	if len(pins) == 0 {
		return nil
	}
	var valid []string
	for _, p := range pins {
		tr := strings.TrimSpace(p)
		if tr == "" || isHexLeafCertSHA256(tr) {
			continue
		}
		valid = append(valid, tr)
	}
	return valid
}

// buildTLS extracts and builds TLS/Reality configuration map from an ast.ServerProfile.
func buildTLS(node *ast.ServerProfile) map[string]interface{} {
	sec := strings.ToLower(strings.TrimSpace(node.Security))
	var spkiPins []string
	if node.Extra != nil {
		spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(node.Extra, "certificatePublicKeySha256", "certificate_public_key_sha256")))
	}
	if len(spkiPins) == 0 {
		spkiPins = filterSingboxSPKIPins(common.ExtractStringList(node.PinnedPeerCertSha256))
	}
	hasSPKIPin := len(spkiPins) > 0
	if sec == "" {
		if node.PublicKey != "" {
			sec = ast.SecurityReality
		} else if node.SNI != "" || node.Flow == "xtls-rprx-vision" || node.Insecure || hasSPKIPin || node.TLSFragment || node.DisableSNI {
			sec = ast.SecurityTLS
		}
	}
	if sec == "" || sec == ast.SecurityNone {
		return nil
	}

	tlsMap := map[string]interface{}{
		"enabled": true,
	}
	if node.SNI != "" {
		tlsMap["server_name"] = node.SNI
	}
	if node.Insecure {
		tlsMap["insecure"] = true
	}
	if node.DisableSNI {
		tlsMap["disable_sni"] = true
	}
	if len(node.ALPN) > 0 {
		tlsMap["alpn"] = node.ALPN
	}
	if node.MinVersion != "" {
		tlsMap["min_version"] = node.MinVersion
	}
	if node.MaxVersion != "" {
		tlsMap["max_version"] = node.MaxVersion
	}
	if cs := common.ExtractStringList(node.CipherSuites); len(cs) > 0 {
		tlsMap["cipher_suites"] = cs
	}
	if len(node.Curves) > 0 {
		tlsMap["curve_preferences"] = node.Curves
	}
	if len(spkiPins) > 0 {
		tlsMap["certificate_public_key_sha256"] = spkiPins
	}
	if node.ClientCertificatePath != "" {
		tlsMap["client_certificate_path"] = node.ClientCertificatePath
	}
	if node.ClientKeyPath != "" {
		tlsMap["client_key_path"] = node.ClientKeyPath
	}
	if node.TLSFragment {
		tlsMap["fragment"] = true
	}
	if node.TLSFragmentFallbackDelay != "" {
		tlsMap["fragment_fallback_delay"] = node.TLSFragmentFallbackDelay
	}
	if node.TLSRecordFragment {
		tlsMap["record_fragment"] = true
	}
	if node.TLSSpoof != "" {
		tlsMap["spoof"] = node.TLSSpoof
	}
	if node.TLSSpoofMethod != "" {
		tlsMap["spoof_method"] = node.TLSSpoofMethod
	}

	var echQuerySNI string
	if node.Extra != nil {
		applyExtraBoolAndString(
			tlsMap,
			node.Extra,
			[][2]string{
				{"disable_sni", "disableSni"},
				{"fragment", "tlsFragment"},
				{"record_fragment", "tlsRecordFragment"},
			},
			[][2]string{
				{"fragment_fallback_delay", "tlsFragmentFallbackDelay"},
				{"spoof", "tlsSpoof"},
				{"spoof_method", "tlsSpoofMethod"},
				{"min_version", "minVersion"},
				{"max_version", "maxVersion"},
				{"client_certificate_path", "clientCertificatePath"},
				{"client_key_path", "clientKeyPath"},
			},
		)
		echQuerySNI = common.FirstMapStr(node.Extra, "ech_query_server_name", "echQueryServerName")
	}

	if node.ECHConfigList != "" || echQuerySNI != "" {
		echObj := map[string]interface{}{"enabled": true}
		if node.ECHConfigList != "" {
			if strings.Contains(node.ECHConfigList, "BEGIN ECH CONFIGS") {
				echObj["config"] = node.ECHConfigList
			} else if strings.Contains(node.ECHConfigList, "/") || strings.Contains(node.ECHConfigList, "\\") || strings.HasSuffix(strings.ToLower(node.ECHConfigList), ".pem") {
				echObj["config_path"] = node.ECHConfigList
			} else {
				echObj["config"] = node.ECHConfigList
			}
		}
		if echQuerySNI != "" {
			echObj["query_server_name"] = echQuerySNI
		}
		tlsMap["ech"] = echObj
	}

	fp := strings.TrimSpace(node.Fingerprint)
	if fp == "" && sec == ast.SecurityReality {
		fp = "chrome"
	}
	if fp != "" {
		tlsMap["utls"] = map[string]interface{}{
			"enabled":     true,
			"fingerprint": fp,
		}
	}

	if sec == ast.SecurityReality {
		realityMap := map[string]interface{}{
			"enabled": true,
		}
		if node.PublicKey != "" {
			realityMap["public_key"] = node.PublicKey
		}
		if node.ShortID != "" {
			realityMap["short_id"] = node.ShortID
		}
		tlsMap["reality"] = realityMap
	}

	return tlsMap
}

func applyRawTLS(out, tsMap map[string]interface{}, defaultServerName string) {
	if tsMap == nil {
		return
	}
	sec, _ := tsMap["security"].(string)
	secLower := strings.ToLower(strings.TrimSpace(sec))
	if secLower == "" || secLower == "none" {
		return
	}

	tlsMap := map[string]interface{}{"enabled": true}
	var fp string

	if secLower == "tls" {
		tlsSet := common.ParseMapOrJSON(tsMap["tlsSettings"])
		if len(tlsSet) > 0 {
			if sn := common.FirstMapStr(tlsSet, "serverName", "server_name"); sn != "" {
				tlsMap["server_name"] = sn
			}
			if alpn := common.ExtractStringList(tlsSet["alpn"]); len(alpn) > 0 {
				tlsMap["alpn"] = alpn
			}
			fp = common.FirstMapStr(tlsSet, "fingerprint", "fp")
			if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "allowInsecure", "insecure")); ok && b {
				tlsMap["insecure"] = true
			}
			if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "disableSni", "disable_sni")); ok && b {
				tlsMap["disable_sni"] = true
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
			pins := filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(tlsSet, "certificatePublicKeySha256", "certificate_public_key_sha256")))
			if len(pins) == 0 {
				pins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(tlsSet, "pinnedPeerCertSha256", "pinSHA256", "pin_sha256")))
			}
			if len(pins) > 0 {
				tlsMap["certificate_public_key_sha256"] = pins
			}
			if ccp := common.FirstMapStr(tlsSet, "clientCertificatePath", "client_certificate_path"); ccp != "" {
				tlsMap["client_certificate_path"] = ccp
			}
			if ckp := common.FirstMapStr(tlsSet, "clientKeyPath", "client_key_path"); ckp != "" {
				tlsMap["client_key_path"] = ckp
			}
			if b, ok := common.ParseBoolValue(tlsSet["fragment"]); ok && b {
				tlsMap["fragment"] = true
			}
			if ffd := common.ParseDurationField(common.FirstMapVal(tlsSet, "fragmentFallbackDelay", "fragment_fallback_delay")); ffd != "" {
				tlsMap["fragment_fallback_delay"] = ffd
			}
			if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "recordFragment", "record_fragment")); ok && b {
				tlsMap["record_fragment"] = true
			}
			if sp := common.FirstMapStr(tlsSet, "spoof"); sp != "" {
				tlsMap["spoof"] = sp
			}
			if sm := common.FirstMapStr(tlsSet, "spoofMethod", "spoof_method"); sm != "" {
				tlsMap["spoof_method"] = sm
			}
			if echMap := common.ParseMapOrJSON(tlsSet["ech"]); len(echMap) > 0 {
				tlsMap["ech"] = echMap
			} else if echCfg := common.FirstMapStr(tlsSet, "echConfigList", "ech_config"); echCfg != "" {
				echOut := map[string]interface{}{"enabled": true, "config": echCfg}
				if q := common.FirstMapStr(tlsSet, "echQueryServerName", "query_server_name"); q != "" {
					echOut["query_server_name"] = q
				}
				tlsMap["ech"] = echOut
			}
		}
		if _, hasSN := tlsMap["server_name"]; !hasSN && defaultServerName != "" && net.ParseIP(defaultServerName) == nil {
			tlsMap["server_name"] = defaultServerName
		}
	} else if secLower == "reality" {
		realSet := common.ParseMapOrJSON(tsMap["realitySettings"])
		realityMap := map[string]interface{}{"enabled": true}
		if len(realSet) > 0 {
			if sn := common.FirstMapStr(realSet, "serverName", "server_name"); sn != "" {
				tlsMap["server_name"] = sn
			} else if names := common.ExtractStringList(realSet["serverNames"]); len(names) > 0 {
				tlsMap["server_name"] = names[0]
			}
			if pbk := common.FirstMapStr(realSet, "publicKey", "public_key", "pbk"); pbk != "" {
				realityMap["public_key"] = pbk
			}
			if sid := common.FirstMapStr(realSet, "shortId", "short_id", "sid"); sid != "" {
				realityMap["short_id"] = sid
			}
			fp = common.FirstMapStr(realSet, "fingerprint", "fp")
		}
		tlsMap["reality"] = realityMap
	}

	if fp == "" {
		fp = common.FirstMapStr(tsMap, "fingerprint")
	}
	if fp == "" && secLower == "reality" {
		fp = "chrome"
	}
	if fp != "" {
		tlsMap["utls"] = map[string]interface{}{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	out["tls"] = tlsMap
}

func hydrateRawServerProfileTLS(node *ast.ServerProfile, sMap, tsMap map[string]interface{}) {
	if sMap != nil {
		if sni := common.FirstMapStr(sMap, "sni", "server_name"); sni != "" {
			node.SNI = sni
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "allowInsecure", "insecure")); ok && b {
			node.Insecure = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "disableSni", "disable_sni")); ok && b {
			node.DisableSNI = true
		}
		if fp := common.FirstMapStr(sMap, "fingerprint", "fp"); fp != "" {
			node.Fingerprint = fp
		}
		if pin := common.FirstMapStr(sMap, "pinnedPeerCertSha256", "certificate_public_key_sha256"); pin != "" {
			node.PinnedPeerCertSha256 = pin
		}
		if ech := common.FirstMapStr(sMap, "echConfigList", "ech_config"); ech != "" {
			node.ECHConfigList = ech
		}
	}
	if tsMap != nil {
		if tlsSet := common.ParseMapOrJSON(tsMap["tlsSettings"]); len(tlsSet) > 0 {
			if sni := common.FirstMapStr(tlsSet, "serverName", "server_name"); sni != "" {
				node.SNI = sni
			}
			if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "allowInsecure", "insecure")); ok && b {
				node.Insecure = true
			}
			if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "disableSni", "disable_sni")); ok && b {
				node.DisableSNI = true
			}
			if fp := common.FirstMapStr(tlsSet, "fingerprint", "fp"); fp != "" {
				node.Fingerprint = fp
			}
			if alpn := common.ExtractStringList(tlsSet["alpn"]); len(alpn) > 0 {
				node.ALPN = alpn
			}
			if pin := common.FirstMapStr(tlsSet, "pinnedPeerCertSha256", "certificate_public_key_sha256"); pin != "" {
				node.PinnedPeerCertSha256 = pin
			}
			if ech := common.FirstMapStr(tlsSet, "echConfigList", "ech_config"); ech != "" {
				node.ECHConfigList = ech
			}
			if b, ok := common.ParseBoolValue(tlsSet["fragment"]); ok && b {
				node.TLSFragment = true
			}
			if ffd := common.FirstMapStr(tlsSet, "fragmentFallbackDelay", "fragment_fallback_delay"); ffd != "" {
				node.TLSFragmentFallbackDelay = ffd
			}
			if b, ok := common.ParseBoolValue(common.FirstMapVal(tlsSet, "recordFragment", "record_fragment")); ok && b {
				node.TLSRecordFragment = true
			}
			if mv := common.FirstMapStr(tlsSet, "minVersion", "min_version"); mv != "" {
				node.MinVersion = mv
			}
			if mv := common.FirstMapStr(tlsSet, "maxVersion", "max_version"); mv != "" {
				node.MaxVersion = mv
			}
		}
	}
}
