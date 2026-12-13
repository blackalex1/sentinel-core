package adapter

import (
	"strings"
)

func tlsSNIOrPin(ts, ss, st map[string]interface{}) (string, bool, bool) {
	sni := firstStr([]map[string]interface{}{ts, ss, st}, "serverName", "sni", "server_name")
	disableSNI := paramBool(ts, "disableSni", "disable_sni") || paramBool(st, "disableSni", "disable_sni")
	pin := firstStr([]map[string]interface{}{ts, ss, st}, "pinnedPeerCertSha256", "certificatePublicKeySha256", "pin_sha256")
	hasPin := pin != "" || len(parseALPNList(ts["certificatePublicKeySha256"])) > 0 || len(parseALPNList(st["certificatePublicKeySha256"])) > 0
	return sni, disableSNI, hasPin
}

func validateStrictOutboundForm(req ValidateOutboundRequest, proto string, st, ss map[string]interface{}) ValidationResult {
	lang := req.Lang
	if strings.TrimSpace(req.Remark) == "" {
		return failVal(tLang(lang, "VAL_OUTBOUND_REMARK_REQUIRED"), "outboundModal.remark", "")
	}
	if strings.TrimSpace(req.Tag) == "" {
		return failVal(tLang(lang, "VAL_OUTBOUND_TAG_REQUIRED"), "outboundModal.tag", "")
	}
	switch proto {
	case "freedom", "direct", "blackhole", "block", "loopback", "dns":
		return ValidationResult{Valid: true}
	}
	prof, _ := IngestPanelOutbound(proto, st, ss, req.Tag)
	if proto != "warp" && proto != "masque" && (prof == nil || strings.TrimSpace(prof.Address) == "") {
		return failVal(tLang(lang, "VAL_OUTBOUND_ADDR_REQUIRED"), "outboundModal.host", "")
	}
	rawPortVal := req.FlatValues["port"]
	if rawPortVal == nil {
		rawPortVal = st["port"]
	}
	if rawPortVal == nil && prof != nil && prof.Port > 0 {
		rawPortVal = prof.Port
	}
	if proto != "masque" {
		if pInt := paramInt(map[string]interface{}{"p": rawPortVal}, "p"); pInt < 1 || pInt > 65535 {
			return failVal(tLang(lang, "VAL_PORT_RANGE"), "outboundModal.port", "")
		}
	}
	switch proto {
	case "vless", "vmess", "tuic":
		if prof == nil || (prof.UUID == "" && prof.Password == "") {
			return failVal(tLang(lang, "VAL_UUID_REQUIRED"), "outboundModal.uuid", "")
		}
	case "hysteria2", "hysteria":
		if prof == nil || prof.Password == "" {
			return failVal(tLang(lang, "VAL_HY_AUTH_PASS_REQUIRED"), "outboundModal.password", "")
		}
	case "shadowsocks", "ss", "trojan", "anytls":
		if prof == nil || prof.Password == "" {
			return failVal(tLang(lang, "VAL_PASSWORD_REQUIRED"), "outboundModal.password", "")
		}
	}
	if (proto == "vless" || proto == "trojan") && strings.EqualFold(strVal(ss["security"]), "reality") {
		rs := parseJSONOrMap(ss["realitySettings"])
		if firstStr([]map[string]interface{}{rs, st}, "publicKey", "pbk") == "" {
			return failVal(tLang(lang, "VAL_REALITY_PUBKEY_REQUIRED"), "outboundModal.pbk", "")
		}
	}
	return ValidationResult{Valid: true}
}

// ValidateOutbound checks outbound parameters and SNI/credential requirements across Xray, Sing-box, and Hysteria 2.
func ValidateOutbound(req ValidateOutboundRequest) ValidationResult {
	lang := req.Lang
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" && len(req.FlatValues) > 0 {
		proto = strings.ToLower(strVal(req.FlatValues["protocol"]))
	}
	st := parseJSONOrMap(req.Settings)
	ss := parseJSONOrMap(req.StreamSettings)
	if len(req.FlatValues) > 0 && len(st) == 0 && len(ss) == 0 {
		if normSt, normSS, _, err := BuildCanonicalDBOutboundFromFlat(proto, req.FlatValues, nil, nil); err == nil {
			st = normSt
			ss = normSS
		}
	}
	if req.StrictForm {
		if res := validateStrictOutboundForm(req, proto, st, ss); !res.Valid {
			return res
		}
	}
	ts := parseJSONOrMap(ss["tlsSettings"])

	switch proto {
	case "tuic":
		sni, disableSNI, hasPin := tlsSNIOrPin(ts, ss, st)
		if firstStr([]map[string]interface{}{st}, "uuid", "id") == "" {
			return failVal(tLang(lang, "VAL_OUT_TUIC_UUID"), "outboundModal.uuid", "")
		}
		if sni == "" && !disableSNI && !hasPin {
			return failVal(tLang(lang, "VAL_OUT_TUIC_SNI"), "outboundModal.sni", "")
		}
		return ValidationResult{Valid: true}
	case "shadowtls":
		sni, _, _ := tlsSNIOrPin(ts, ss, st)
		if sni == "" {
			return failVal(tLang(lang, "VAL_OUT_SHADOWTLS_SNI"), "outboundModal.sni", "")
		}
		ver := paramInt(st, "version")
		if ver == 0 {
			ver = 3
		}
		if ver >= 2 && firstStr([]map[string]interface{}{st}, "password", "shadowtlsPassword") == "" {
			return failVal(tLang(lang, "VAL_OUT_SHADOWTLS_PASS", ver), "outboundModal.password", "")
		}
		return ValidationResult{Valid: true}
	case "anytls":
		sni, disableSNI, hasPin := tlsSNIOrPin(ts, ss, st)
		if strVal(st["password"]) == "" {
			return failVal(tLang(lang, "VAL_OUT_ANYTLS_PASS"), "outboundModal.password", "")
		}
		if sni == "" && !disableSNI && !hasPin {
			return failVal(tLang(lang, "VAL_OUT_ANYTLS_SNI"), "outboundModal.sni", "")
		}
		return ValidationResult{Valid: true}
	case "naive":
		sni, disableSNI, hasPin := tlsSNIOrPin(ts, ss, st)
		if (strVal(st["username"]) == "" || strVal(st["password"]) == "") && (strVal(st["user"]) == "" || strVal(st["pass"]) == "") {
			return failVal(tLang(lang, "VAL_OUT_NAIVE_CREDS"), "outboundModal.username", "")
		}
		if sni == "" && !disableSNI && !hasPin {
			return failVal(tLang(lang, "VAL_OUT_NAIVE_SNI"), "outboundModal.sni", "")
		}
		return ValidationResult{Valid: true}
	case "loopback":
		if strVal(st["inboundTag"]) == "" {
			return failVal(tLang(lang, "VAL_OUT_LOOPBACK_TAG"), "", "")
		}
		return ValidationResult{Valid: true}
	case "hysteria", "hysteria1", "hysteria2":
		sni, disableSNI, hasPin := tlsSNIOrPin(ts, ss, st)
		if sni == "" && !hasPin && !(proto == "hysteria1" && disableSNI) {
			return failVal(tLang(lang, "VAL_OUT_HY_SNI"), "outboundModal.sni", "")
		}
		obfsType, obfsPwd := extractHysteriaObfs(st, nil)
		obfsType = strings.ToLower(obfsType)
		if obfsType == "gecko" && strings.Contains(strings.ToLower(req.Engine), "xray") {
			return failVal(tLang(lang, "VAL_OUT_GECKO_UNSUPPORTED_XRAY"), "outboundModal.obfsType", "")
		}
		if res := checkHysteriaObfsPassword(obfsType, obfsPwd, "outboundModal.obfsPassword", "", lang, false); !res.Valid {
			return res
		}
		return ValidationResult{Valid: true}
	}

	sec := strings.ToLower(firstStr([]map[string]interface{}{ss, st}, "security"))
	if sec == "reality" {
		rs := parseJSONOrMap(ss["realitySettings"])
		if firstStr([]map[string]interface{}{rs, ss, st}, "serverName", "sni") == "" {
			return failVal(tLang(lang, "VAL_OUT_REALITY_SNI"), "outboundModal.sni", "")
		}
	} else if sec == "tls" {
		sni, disableSNI, hasPin := tlsSNIOrPin(ts, ss, st)
		if sni == "" && !disableSNI && !hasPin && (proto == "vless" || proto == "vmess" || proto == "trojan" || proto == "masque") {
			return failVal(tLang(lang, "VAL_OUT_TLS_SNI"), "outboundModal.sni", "")
		}
	}
	return ValidationResult{Valid: true}
}
