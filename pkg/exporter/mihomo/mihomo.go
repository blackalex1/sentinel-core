package mihomo

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

func buildMihomoForProtocol(ctx shareContext) map[string]any {
	switch ctx.protocol {
	case "socks", "socks5", "mixed", "http":
		proxyType := "http"
		if ctx.protocol != "http" {
			proxyType = "socks5"
		}
		pass := firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.clientEmail)
		return map[string]any{
			"name":     ctx.displayName,
			"type":     proxyType,
			"server":   ctx.host,
			"port":     ctx.port,
			"username": ctx.clientEmail,
			"password": pass,
		}
	case "vless":
		return buildMihomoVLESS(ctx)
	case "vmess":
		return buildMihomoVMess(ctx)
	case "trojan":
		return buildMihomoTrojan(ctx)
	case "shadowsocks", "ss":
		method := firstNonEmptyStr(ctx.settings["method"])
		if method == "" {
			method = "aes-256-gcm"
		}
		return map[string]any{
			"name":     ctx.displayName,
			"type":     "ss",
			"server":   ctx.host,
			"port":     ctx.port,
			"cipher":   method,
			"password": firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["password"]),
			"udp":      true,
		}
	case "hysteria2", "hysteria":
		return buildMihomoHysteria2(ctx)
	case "tuic":
		return buildMihomoTUIC(ctx)
	case "shadowtls":
		return buildMihomoShadowTLS(ctx)
	case "anytls":
		return buildMihomoAnyTLS(ctx)
	case "hysteria1":
		return buildMihomoHysteria1(ctx)
	case "wireguard", "wg":
		return buildMihomoWireGuard(ctx)
	}
	return map[string]any{}
}

func buildMihomoVLESS(ctx shareContext) map[string]any {
	proxy := map[string]any{
		"name":   ctx.displayName,
		"type":   "vless",
		"server": ctx.host,
		"port":   ctx.port,
		"uuid":   firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["id"]),
		"udp":    true,
	}
	if enc := firstNonEmptyStr(ctx.settings["encryption"]); enc != "" && enc != "none" {
		proxy["encryption"] = enc
	}
	if ctx.flow != "" {
		proxy["flow"] = ctx.flow
	}
	if ctx.security == "reality" {
		rs := asMap(ctx.streamSettings["realitySettings"])
		inner := asMap(mapVal(rs, "settings"))
		sni := firstNonEmptyStr(mapVal(inner, "serverName"), mapVal(rs, "serverName"))
		if sni == "" {
			if sn := parseStrList(mapVal(rs, "serverNames")); len(sn) > 0 {
				sni = sn[0]
			}
		}
		sids := parseStrList(mapVal(inner, "shortIds"))
		if len(sids) == 0 {
			sids = parseStrList(mapVal(rs, "shortIds"))
		}
		shortID := ""
		if len(sids) > 0 {
			shortID = sids[0]
		}
		proxy["tls"] = true
		if sni != "" {
			proxy["servername"] = sni
		}
		proxy["client-fingerprint"] = getConfiguredFingerprint(ctx.streamSettings, "reality")
		ro := map[string]any{
			"public-key": firstNonEmptyStr(mapVal(inner, "publicKey"), mapVal(rs, "publicKey")),
			"short-id":   shortID,
		}
		if spx := firstNonEmptyStr(mapVal(inner, "spiderX"), mapVal(rs, "spiderX"), mapVal(rs, "spx")); spx != "" {
			ro["spider-x"] = spx
		}
		proxy["reality-opts"] = ro
	} else if ctx.security == "tls" {
		ts := asMap(ctx.streamSettings["tlsSettings"])
		proxy["tls"] = true
		if sni := firstNonEmptyStr(mapVal(ts, "serverName")); sni != "" {
			proxy["servername"] = sni
		}
		if fp := getConfiguredFingerprint(ctx.streamSettings, "tls"); fp != "" {
			proxy["client-fingerprint"] = fp
		}
		proxy["skip-cert-verify"] = true
	}
	applyMihomoTransport(proxy, ctx.streamSettings, ctx.network, ctx.host, true)
	return proxy
}

func buildMihomoVMess(ctx shareContext) map[string]any {
	proxy := map[string]any{
		"name":    ctx.displayName,
		"type":    "vmess",
		"server":  ctx.host,
		"port":    ctx.port,
		"uuid":    firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["id"]),
		"alterId": ctx.alterID,
		"cipher":  ctx.securityCipher,
		"udp":     true,
	}
	if ctx.security == "tls" || ctx.security == "reality" {
		ts := asMap(ctx.streamSettings["tlsSettings"])
		proxy["tls"] = true
		if sni := firstNonEmptyStr(mapVal(ts, "serverName")); sni != "" {
			proxy["servername"] = sni
		}
		if fp := getConfiguredFingerprint(ctx.streamSettings, "tls"); fp != "" {
			proxy["client-fingerprint"] = fp
		}
		proxy["skip-cert-verify"] = true
	}
	applyMihomoTransport(proxy, ctx.streamSettings, ctx.network, ctx.host, false)
	return proxy
}

func buildMihomoTrojan(ctx shareContext) map[string]any {
	proxy := map[string]any{
		"name":     ctx.displayName,
		"type":     "trojan",
		"server":   ctx.host,
		"port":     ctx.port,
		"password": firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["password"]),
		"udp":      true,
	}
	if ctx.security == "tls" {
		ts := asMap(ctx.streamSettings["tlsSettings"])
		if sni := firstNonEmptyStr(mapVal(ts, "serverName")); sni != "" {
			proxy["sni"] = sni
		}
		if fp := getConfiguredFingerprint(ctx.streamSettings, "tls"); fp != "" {
			proxy["client-fingerprint"] = fp
		}
		proxy["skip-cert-verify"] = true
	}
	if ctx.network == "ws" || ctx.network == "grpc" {
		applyMihomoTransport(proxy, ctx.streamSettings, ctx.network, ctx.host, false)
	}
	return proxy
}

func buildMihomoHysteria2(ctx shareContext) map[string]any {
	isNativeXray := ctx.protocol == "hysteria"
	rawPwd := firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["password"])
	fullPwd := rawPwd
	if !isNativeXray && ctx.clientEmail != "" && !strings.Contains(rawPwd, ":") {
		fullPwd = ctx.clientEmail + ":" + rawPwd
	}
	hy := asMap(ctx.streamSettings["hysteria"])
	ts := asMap(ctx.streamSettings["tlsSettings"])
	hop := firstNonEmptyStr(mapVal(hy, "hop"))
	effectivePort := getEffectiveHysteriaPort(ctx.port, hop)
	sni := firstNonEmptyStr(mapVal(hy, "sni"), mapVal(ts, "serverName"), ctx.streamSettings["sni"])
	if sni == "" {
		sni = ctx.host
	}
	certMode := firstNonEmptyStr(mapVal(hy, "certMode"))
	if certMode == "" {
		certMode = "self"
	}
	proxy := map[string]any{
		"name":             ctx.displayName,
		"type":             "hysteria2",
		"server":           ctx.host,
		"port":             effectivePort,
		"password":         fullPwd,
		"sni":              sni,
		"skip-cert-verify": certMode == "self",
		"tfo":              false,
	}
	if !toBool(mapVal(hy, "ignoreClientBandwidth")) {
		if up := toInt(common.FirstNonEmptyAny(mapVal(hy, "upMbps"), mapVal(hy, "up_mbps")), 0); up > 0 {
			proxy["up"] = fmt.Sprintf("%d Mbps", up)
		}
		if down := toInt(common.FirstNonEmptyAny(mapVal(hy, "downMbps"), mapVal(hy, "down_mbps")), 0); down > 0 {
			proxy["down"] = fmt.Sprintf("%d Mbps", down)
		}
	}
	if hop != "" {
		proxy["ports"] = hop
	}
	obfsType := firstNonEmptyStr(mapVal(hy, "obfsType"))
	obfsPwd := firstNonEmptyStr(mapVal(hy, "obfsPassword"))
	if obfsPwd != "" && !strings.EqualFold(obfsType, "none") {
		if obfsType == "" {
			obfsType = "salamander"
		}
		proxy["obfs"] = obfsType
		proxy["obfs-password"] = obfsPwd
	}
	certPath := resolveHysteria2CertPath(ctx)
	if certPath != "" && certMode != "acme" {
		if fpHash := certPinFromPEMFile(certPath); fpHash != "" {
			proxy["ca-sha256"] = fpHash
		}
	}
	return proxy
}

func buildMihomoTUIC(ctx shareContext) map[string]any {
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	cc := firstNonEmptyStr(ctx.settings["congestionControl"], ctx.settings["congestion_control"])
	if cc == "" {
		cc = "cubic"
	}
	urm := firstNonEmptyStr(ctx.settings["udpRelayMode"], ctx.settings["udp_relay_mode"])
	if urm == "" {
		urm = "native"
	}
	proxy := map[string]any{
		"name":                  ctx.displayName,
		"type":                  "tuic",
		"server":                ctx.host,
		"port":                  ctx.port,
		"uuid":                  firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.settings["uuid"]),
		"password":              resolveTUICPassword(ctx.client, ctx.settings, ctx.clientEmail),
		"congestion-controller": cc,
		"udp-relay-mode":        urm,
		"skip-cert-verify":      toBool(ts["allowInsecure"]) || toBool(ts["insecure"]),
	}
	if sni := firstNonEmptyStr(ts["serverName"], ts["server_name"], ctx.settings["sni"]); sni != "" {
		proxy["sni"] = sni
	}
	if toBool(ts["disableSni"]) || toBool(ts["disable_sni"]) {
		proxy["disable-sni"] = true
	}
	if alpn := parseStrList(ts["alpn"]); len(alpn) > 0 {
		proxy["alpn"] = alpn
	}
	if toBool(ctx.settings["zeroRttHandshake"]) || toBool(ctx.settings["zero_rtt_handshake"]) {
		proxy["reduce-rtt"] = true
	}
	return proxy
}

func buildMihomoShadowTLS(ctx shareContext) map[string]any {
	ver := toInt(ctx.settings["version"], 0)
	if ver == 0 {
		ver = toInt(ctx.settings["shadowTlsVersion"], 3)
	}
	proxy := map[string]any{
		"name":     ctx.displayName,
		"type":     "shadowtls",
		"server":   ctx.host,
		"port":     ctx.port,
		"version":  ver,
		"password": resolveShadowTLSPassword(ctx.client, ctx.settings, ctx.clientEmail),
	}
	if sni := resolveShadowTLSSNI(ctx.settings, ctx.streamSettings); sni != "" {
		proxy["sni"] = sni
	}
	return proxy
}

func buildMihomoAnyTLS(ctx shareContext) map[string]any {
	sc := findSettingsClient(ctx.client, ctx.settings, ctx.clientEmail)
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	proxy := map[string]any{
		"name":             ctx.displayName,
		"type":             "anytls",
		"server":           ctx.host,
		"port":             ctx.port,
		"password":         firstNonEmptyStr(mapVal(sc, "password"), ctx.client["client_uuid_or_pwd"], ctx.settings["password"]),
		"skip-cert-verify": toBool(ts["allowInsecure"]) || toBool(ts["insecure"]),
	}
	if sni := firstNonEmptyStr(ts["serverName"], ts["server_name"], ctx.settings["sni"]); sni != "" {
		proxy["sni"] = sni
	}
	if alpn := parseStrList(ts["alpn"]); len(alpn) > 0 {
		proxy["alpn"] = alpn
	}
	return proxy
}

func buildMihomoHysteria1(ctx shareContext) map[string]any {
	hy := asMap(ctx.streamSettings["hysteria"])
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	proto := firstNonEmptyStr(ctx.settings["protocol"])
	if proto == "" {
		proto = "udp"
	}
	proxy := map[string]any{
		"name":             ctx.displayName,
		"type":             "hysteria",
		"server":           ctx.host,
		"port":             ctx.port,
		"auth-str":         firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.settings["auth_str"], ctx.settings["auth"], ctx.settings["password"]),
		"protocol":         proto,
		"skip-cert-verify": toBool(ts["allowInsecure"]) || toBool(ts["insecure"]),
	}
	if sni := firstNonEmptyStr(ts["serverName"], mapVal(hy, "sni"), ctx.settings["sni"]); sni != "" {
		proxy["sni"] = sni
	}
	if up := firstNonEmptyStr(mapVal(hy, "upMbps"), ctx.settings["up_mbps"], ctx.settings["upMbps"]); up != "" {
		proxy["up"] = formatMbps(up)
	}
	if down := firstNonEmptyStr(mapVal(hy, "downMbps"), ctx.settings["down_mbps"], ctx.settings["downMbps"]); down != "" {
		proxy["down"] = formatMbps(down)
	}
	return proxy
}

func formatMbps(raw string) string {
	if _, err := strconv.Atoi(raw); err == nil {
		return raw + " Mbps"
	}
	return raw
}

func buildMihomoWireGuard(ctx shareContext) map[string]any {
	wg := extractWireGuardFields(ctx.client, ctx.settings)
	proxy := map[string]any{
		"name":        ctx.displayName,
		"type":        "wireguard",
		"server":      ctx.host,
		"port":        ctx.port,
		"private-key": wg.privateKey,
		"udp":         true,
	}
	if wg.serverPublicKey != "" {
		proxy["public-key"] = wg.serverPublicKey
	}
	if wg.preSharedKey != "" {
		proxy["pre-shared-key"] = wg.preSharedKey
	}
	if len(wg.allowedIPs) > 0 {
		proxy["ip"] = wg.allowedIPs[0]
	}
	if wg.mtu > 0 {
		proxy["mtu"] = wg.mtu
	}
	if len(wg.reserved) > 0 {
		proxy["reserved"] = wg.reserved
	}
	return proxy
}
