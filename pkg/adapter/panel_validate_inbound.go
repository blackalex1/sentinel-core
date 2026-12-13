package adapter

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

func validateVLESSEncryption(st map[string]interface{}, lang string) ValidationResult {
	dec := strVal(st["decryption"])
	enc := strVal(st["encryption"])
	if dec == "" {
		dec = "none"
	}
	if enc == "" {
		enc = "none"
	}
	if dec != "none" && !strings.HasPrefix(dec, "mlkem768x25519plus.") {
		return failVal(tLang(lang, "VAL_VLESS_DEC_FORMAT"), `[data-target-field="settings.decryption"]`, "protocol")
	}
	if enc != "none" && !strings.HasPrefix(enc, "mlkem768x25519plus.") {
		return failVal(tLang(lang, "VAL_VLESS_ENC_FORMAT"), `[data-target-field="settings.encryption"]`, "protocol")
	}
	hasDec := strings.ToLower(dec) != "none"
	hasEnc := strings.ToLower(enc) != "none"
	if (hasDec && !hasEnc) || (!hasDec && hasEnc) {
		return failVal(tLang(lang, "VAL_VLESS_ENC_PAIR"), `[data-target-field="settings.decryption"]`, "protocol")
	}
	if hasDec {
		if fb := firstNonEmptySlice(st["fallbacks"]); len(fb) > 0 {
			return failVal(tLang(lang, "VAL_VLESS_NO_FALLBACKS"), `[data-target-field="settings.decryption"]`, "protocol")
		}
	}
	return ValidationResult{Valid: true}
}

func hasValidTLSCerts(ts map[string]interface{}) bool {
	for _, item := range firstNonEmptySlice(ts["certificates"]) {
		if m, ok := item.(map[string]interface{}); ok {
			if strVal(m["certificateFile"]) != "" && strVal(m["keyFile"]) != "" {
				return true
			}
		}
	}
	return false
}

func hasSingboxTLSCertOrACME(ts map[string]interface{}) bool {
	if (strVal(ts["certificatePath"]) != "" || strVal(ts["certificate_path"]) != "") &&
		(strVal(ts["keyPath"]) != "" || strVal(ts["key_path"]) != "") {
		return true
	}
	if hasValidTLSCerts(ts) {
		return true
	}
	if len(parseALPNList(ts["certificate"])) > 0 && len(parseALPNList(ts["key"])) > 0 {
		return true
	}
	return paramBool(parseJSONOrMap(ts["acme"]), "enabled")
}

func checkHysteriaObfsPassword(obfsType, obfsPwd, field, tab, lang string, includePSK bool) ValidationResult {
	passKey, lenKey := "VAL_OUT_OBFS_PASS", "VAL_OUT_OBFS_GECKO_LEN"
	if includePSK {
		passKey, lenKey = "VAL_OBFS_PSK_REQUIRED", "VAL_OBFS_GECKO_LEN"
	}
	if (obfsType == "salamander" || obfsType == "gecko") && strings.TrimSpace(obfsPwd) == "" {
		return failVal(tLang(lang, passKey, obfsType), field, tab)
	}
	if obfsType == "gecko" && len(obfsPwd) < 4 {
		return failVal(tLang(lang, lenKey), field, tab)
	}
	return ValidationResult{Valid: true}
}

func validateInboundSemantics(req ValidateInboundRequest) ValidationResult {
	lang := req.Lang
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	coreNorm := strings.ToLower(strings.TrimSpace(req.Core))
	if coreNorm == "" {
		coreNorm = DetectInboundCore(proto, "")
	}
	st := parseJSONOrMap(req.Settings)
	ss := parseJSONOrMap(req.StreamSettings)
	sec := strings.ToLower(strVal(ss["security"]))
	net := strings.ToLower(strVal(ss["network"]))
	if net == "" {
		switch proto {
		case "hysteria":
			net = "hysteria"
		case "masque":
			net = "masque"
		default:
			net = "tcp"
		}
	}

	if proto == "vless" {
		if res := validateVLESSEncryption(st, lang); !res.Valid {
			return res
		}
	}
	if (coreNorm == "xray" || coreNorm == "xray-core") && proto != "hysteria2" {
		if res := validateXrayInboundSemantics(proto, sec, net, ss, lang); !res.Valid {
			return res
		}
	}
	if proto == "hysteria2" {
		if res := validateHysteria2InboundSemantics(coreNorm, ss, lang); !res.Valid {
			return res
		}
	}
	if coreNorm == "singbox" || coreNorm == "sing-box" {
		if res := validateSingboxInboundSemantics(proto, sec, net, st, ss, lang); !res.Valid {
			return res
		}
	}
	return ValidationResult{Valid: true}
}

func validateXrayInboundSemantics(proto, sec, net string, ss map[string]interface{}, lang string) ValidationResult {
	if sec == "reality" {
		switch net {
		case "tcp", "raw", "grpc", "xhttp", "splithttp":
		default:
			return failVal(tLang(lang, "VAL_XRAY_REALITY_TRANSPORT", net), `[data-target-field="streamSettings.security"]`, "security")
		}
		rs := parseJSONOrMap(ss["realitySettings"])
		if strVal(rs["dest"]) == "" && strVal(rs["target"]) == "" {
			return failVal(tLang(lang, "VAL_REALITY_DEST_REQUIRED"), `[data-target-field="streamSettings.realitySettings.dest"]`, "security")
		}
		if len(parseALPNList(rs["serverNames"])) == 0 {
			return failVal(tLang(lang, "VAL_REALITY_SNI_REQUIRED"), `[data-target-field="streamSettings.realitySettings.serverNames"]`, "security")
		}
	} else if sec == "tls" {
		ts := parseJSONOrMap(ss["tlsSettings"])
		if strVal(ts["serverName"]) == "" && !hasValidTLSCerts(ts) {
			return failVal(tLang(lang, "VAL_TLS_SNI_OR_CERT_REQUIRED"), `[data-target-field="streamSettings.tlsSettings.serverName"]`, "security")
		}
	}
	if (proto == "hysteria" || proto == "masque") && sec != "tls" {
		return failVal(tLang(lang, "VAL_XRAY_PROTO_TLS_REQUIRED", proto), `[data-target-field="streamSettings.security"]`, "security")
	}
	return ValidationResult{Valid: true}
}

func validateHysteria2InboundSemantics(coreNorm string, ss map[string]interface{}, lang string) ValidationResult {
	ho := parseJSONOrMap(ss["hysteria"])
	certMode := strings.ToLower(strVal(ho["certMode"]))
	if certMode == "" {
		certMode = "self"
	}
	if certMode == "acme" {
		ts := parseJSONOrMap(ss["tlsSettings"])
		tsAcme := parseJSONOrMap(ts["acme"])
		hasDomains := len(parseALPNList(ho["acmeDomains"])) > 0 || len(parseALPNList(tsAcme["domains"])) > 0
		if !hasDomains && (coreNorm == "singbox" || coreNorm == "sing-box") {
			hasDomains = strVal(ho["sni"]) != "" || strVal(ts["serverName"]) != ""
		}
		if !hasDomains {
			return failVal(tLang(lang, "VAL_HY2_ACME_DOMAIN_REQUIRED"), `[data-target-field="streamSettings.hysteria.acmeDomains"]`, "stream")
		}
	} else if certMode == "custom" && (strVal(ho["certPath"]) == "" || strVal(ho["keyPath"]) == "") {
		return failVal(tLang(lang, "VAL_HY2_CUSTOM_CERT_REQUIRED"), `[data-target-field="streamSettings.hysteria.certPath"]`, "stream")
	}

	obfsType := strings.ToLower(strVal(ho["obfsType"]))
	obfsPass, _ := ho["obfsPassword"].(string)
	if res := checkHysteriaObfsPassword(obfsType, obfsPass, `[data-target-field="streamSettings.hysteria.obfsPassword"]`, "stream", lang, true); !res.Valid {
		return res
	}

	masqType := strings.ToLower(strVal(ho["masqType"]))
	masqVal := strVal(ho["masqValue"])
	if masqType == "proxy" && masqVal == "" {
		return failVal(tLang(lang, "VAL_HY2_MASQ_PROXY_URL"), `[data-target-field="streamSettings.hysteria.masqValue"]`, "stream")
	}
	if masqType == "file" && masqVal == "" {
		return failVal(tLang(lang, "VAL_HY2_MASQ_FILE_DIR"), `[data-target-field="streamSettings.hysteria.masqValue"]`, "stream")
	}
	if rawObs, ok := ho["outboundsJson"].(string); ok && strings.TrimSpace(rawObs) != "" {
		var parsed interface{}
		if err := json.Unmarshal([]byte(rawObs), &parsed); err != nil {
			return failVal(tLang(lang, "VAL_HY2_OUTBOUNDS_JSON_ERR", err), `[data-target-field="streamSettings.hysteria.outboundsJson"]`, "stream")
		}
		if _, isArr := parsed.([]interface{}); !isArr {
			return failVal(tLang(lang, "VAL_HY2_OUTBOUNDS_JSON_ARRAY"), `[data-target-field="streamSettings.hysteria.outboundsJson"]`, "stream")
		}
	}
	return ValidationResult{Valid: true}
}

func validateSingboxInboundSemantics(proto, sec, net string, st, ss map[string]interface{}, lang string) ValidationResult {
	if sec == "reality" {
		if net != "tcp" && net != "raw" && net != "" {
			return failVal(tLang(lang, "VAL_SB_REALITY_TRANSPORT", net), `[data-target-field="streamSettings.security"]`, "security")
		}
		rs := parseJSONOrMap(ss["realitySettings"])
		hs := parseJSONOrMap(rs["handshake"])
		sniOK := len(parseALPNList(rs["serverNames"])) > 0 || strVal(rs["serverName"]) != ""
		if strVal(rs["dest"]) == "" && strVal(rs["target"]) == "" && strVal(hs["server"]) == "" && !sniOK {
			return failVal(tLang(lang, "VAL_SB_REALITY_DEST"), `[data-target-field="streamSettings.realitySettings.dest"]`, "security")
		}
		if strVal(rs["privateKey"]) == "" && strVal(rs["private_key"]) == "" {
			return failVal(tLang(lang, "VAL_SB_REALITY_PRIVKEY"), `[data-target-field="streamSettings.realitySettings.privateKey"]`, "security")
		}
		if len(parseALPNList(rs["shortIds"])) == 0 && len(parseALPNList(rs["short_id"])) == 0 {
			return failVal(tLang(lang, "VAL_SB_REALITY_SHORTIDS"), `[data-target-field="streamSettings.realitySettings.shortIds"]`, "security")
		}
	}
	ts := parseJSONOrMap(ss["tlsSettings"])
	tsAcme := parseJSONOrMap(ts["acme"])
	if paramBool(tsAcme, "enabled") && len(parseALPNList(tsAcme["domains"])) == 0 && strVal(ts["serverName"]) == "" {
		return failVal(tLang(lang, "VAL_SB_ACME_DOMAINS"), `[data-target-field="streamSettings.tlsSettings.acme.domains"]`, "security")
	}
	if (sec == "tls" || proto == "tuic" || proto == "anytls" || proto == "naive" || proto == "hysteria1") && proto != "hysteria2" && proto != "shadowtls" {
		if firstStr([]map[string]interface{}{ts}, "serverName", "server_name") == "" && !hasSingboxTLSCertOrACME(ts) {
			return failVal(tLang(lang, "VAL_SB_TLS_SNI_CERT"), `[data-target-field="streamSettings.tlsSettings.serverName"]`, "security")
		}
	}

	users := firstNonEmptySlice(st["clients"])
	if len(users) == 0 {
		users = firstNonEmptySlice(st["users"])
	}
	switch proto {
	case "shadowtls":
		hs := parseJSONOrMap(st["handshake"])
		hsSrv := firstStr([]map[string]interface{}{st, hs}, "handshakeServer", "handshake_server", "server")
		hsMap := parseJSONOrMap(mapGet(st, "handshakeForServerName", "handshake_for_server_name"))
		if hsSrv == "" && len(hsMap) == 0 {
			return failVal(tLang(lang, "VAL_SHADOWTLS_HS"), `[data-target-field="settings.handshakeServer"]`, "protocol")
		}
		ver := paramInt(st, "version")
		if ver == 0 {
			ver = 3
		}
		if ver == 2 && strVal(st["password"]) == "" {
			return failVal(tLang(lang, "VAL_SHADOWTLS_V2_PASS"), `[data-target-field="settings.password"]`, "protocol")
		}
		if ver >= 3 && len(users) == 0 && strVal(st["password"]) == "" {
			return failVal(tLang(lang, "VAL_SHADOWTLS_V3_AUTH"), `[data-target-field="settings.password"]`, "protocol")
		}
	case "tuic":
		if len(users) == 0 {
			return failVal(tLang(lang, "VAL_TUIC_INBOUND_CLIENT"), "inboundModal.port", "protocol")
		}
	case "anytls":
		if len(users) == 0 && strVal(st["password"]) == "" {
			return failVal(tLang(lang, "VAL_ANYTLS_INBOUND_PASS"), `[data-target-field="settings.password"]`, "protocol")
		}
	case "naive":
		if len(users) == 0 && (strVal(st["username"]) == "" || strVal(st["password"]) == "") {
			return failVal(tLang(lang, "VAL_NAIVE_INBOUND_USER"), `[data-target-field="settings.password"]`, "protocol")
		}
	case "wireguard":
		if firstStr([]map[string]interface{}{st}, "privateKey", "secretKey") == "" {
			return failVal(tLang(lang, "VAL_WG_PRIVKEY"), `[data-target-field="settings.privateKey"]`, "protocol")
		}
	case "tun":
		addrList := parseALPNList(mapGet(st, "address", "inet4Address", "inet6Address"))
		if len(addrList) == 0 && firstStr([]map[string]interface{}{st}, "interfaceName", "interface_name") == "" {
			return failVal(tLang(lang, "VAL_TUN_ADDR_OR_IFACE"), `[data-target-field="settings.address"]`, "protocol")
		}
	}
	return ValidationResult{Valid: true}
}

// ValidateInbound performs full collision, OS port bind, semantic validation, and optional strict-mode dry-run compilation.
func ValidateInbound(req ValidateInboundRequest) ValidationResult {
	if req.StrictForm {
		if strings.TrimSpace(req.Remark) == "" {
			return failVal(tLang(req.Lang, "VAL_INBOUND_REMARK_REQUIRED"), "inboundModal.remark", "basic")
		}
		proto := strings.ToLower(strings.TrimSpace(req.Protocol))
		minPort := 1
		if proto == "tun" {
			minPort = 0
		}
		if req.Port < minPort || req.Port > 65535 {
			return failVal(tLang(req.Lang, "VAL_PORT_RANGE"), "inboundModal.port", "basic")
		}
		ss := parseJSONOrMap(req.StreamSettings)
		if strings.EqualFold(strVal(ss["security"]), "reality") && DetectInboundCore(proto, req.Core) == "xray" {
			rs := parseJSONOrMap(ss["realitySettings"])
			if strVal(rs["privateKey"]) == "" {
				return failVal(tLang(req.Lang, "VAL_REALITY_PRIVKEY_REQUIRED"), `[data-target-field="streamSettings.realitySettings.privateKey"]`, "security")
			}
			if strVal(rs["publicKey"]) == "" {
				return failVal(tLang(req.Lang, "VAL_REALITY_PUBKEY_REQUIRED"), `[data-target-field="streamSettings.realitySettings.publicKey"]`, "security")
			}
		}
	}
	if !req.SkipPortCheck {
		if res := validatePortCollisions(req); !res.Valid {
			return res
		}
	}
	if !req.SkipSemantics {
		if res := validateInboundSemantics(req); !res.Valid {
			return res
		}
	}
	if req.RunCoreDryRun {
		return validateInboundDryRun(req)
	}
	return ValidationResult{Valid: true}
}

func validateInboundDryRun(req ValidateInboundRequest) ValidationResult {
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	coreNorm := strings.ToLower(strings.TrimSpace(req.Core))
	if coreNorm == "" {
		coreNorm = DetectInboundCore(proto, "")
	}
	dryRemark := strOrDefault(req.Remark, proto)
	dryRemark = strOrDefault(dryRemark, "inbound")

	snap := PanelSnapshot{
		StrictMode: true,
		Inbounds: []PanelInboundRecord{{
			ID:             0,
			Tag:            "dry-" + dryRemark,
			Port:           req.Port,
			Protocol:       req.Protocol,
			Core:           coreNorm,
			Enable:         true,
			Settings:       parseJSONOrMap(req.Settings),
			StreamSettings: parseJSONOrMap(req.StreamSettings),
			Sniffing:       parseJSONOrMap(req.Sniffing),
		}},
		Settings: PanelSettings{
			HysteriaCertPath: req.HysteriaCertPath,
			HysteriaKeyPath:  req.HysteriaKeyPath,
		},
	}

	switch {
	case (coreNorm == "xray" || coreNorm == "xray-core") && proto != "hysteria2":
		snap.TargetCore = string(ast.CoreXray)
		if _, err := CompilePanelServerConfig(snap); err != nil {
			return failVal(err.Error(), "inboundModal.port", "basic")
		}
	case coreNorm == "singbox" || coreNorm == "sing-box":
		snap.TargetCore = string(ast.CoreSingBox)
		cfgStr, err := CompilePanelServerConfig(snap)
		if err != nil {
			return failVal(err.Error(), "inboundModal.port", "basic")
		}
		if bin := strings.TrimSpace(req.SingboxBinPath); bin != "" {
			if _, stErr := os.Stat(bin); stErr == nil {
				if tmpF, fErr := os.CreateTemp("", "sentinel-sb-dry-*.json"); fErr == nil {
					tmpName := tmpF.Name()
					_, _ = tmpF.WriteString(cfgStr)
					_ = tmpF.Close()
					ok, out, vErr := supervisor.GetProcessManager().ValidateCoreConfig("sing-box", bin, tmpName)
					_ = os.Remove(tmpName)
					if !ok {
						errStr := strings.TrimSpace(out)
						if errStr == "" && vErr != nil {
							errStr = strings.TrimSpace(vErr.Error())
						}
						lower := strings.ToLower(errStr)
						if strings.Contains(lower, "cronet") {
							return failVal(tLang(req.Lang, "VAL_SB_CRONET_REQUIRED"), "inboundModal.protocol", "basic")
						}
						if strings.Contains(lower, "tcp brutal is only supported on linux") {
							return failVal(tLang(req.Lang, "VAL_SB_BRUTAL_LINUX_ONLY"), "inboundModal.protocol", "basic")
						}
						if errStr != "" {
							return failVal(errStr, "inboundModal.port", "basic")
						}
						return failVal(tLang(req.Lang, "VAL_SB_CHECK_FAILED"), "inboundModal.port", "basic")
					}
				}
			}
		}
	case proto == "hysteria2" && (coreNorm == "hysteria" || coreNorm == "hysteria2" || coreNorm == "hy2"):
		snap.TargetCore = string(ast.CoreHysteria2)
		if _, err := CompilePanelServerConfig(snap); err != nil {
			return failVal(err.Error(), "inboundModal.port", "stream")
		}
	}
	return ValidationResult{Valid: true}
}
