package mihomo

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/common"
	"github.com/blackalex1/sentinel-core/pkg/parser"
)

func buildLinkForProtocol(ctx shareContext) string {
	var p *ast.ServerProfile
	switch ctx.protocol {
	case "socks", "socks5", "mixed", "http":
		protoName := "http"
		if ctx.protocol != "http" {
			protoName = "socks"
		}
		p = &ast.ServerProfile{
			Protocol: protoName,
			Name:     ctx.displayName,
			Address:  ctx.host,
			Port:     ctx.port,
			Username: ctx.clientEmail,
			Password: firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.clientEmail),
		}
	case "vless":
		p = &ast.ServerProfile{
			Protocol:   ast.ProtoVLESS,
			Name:       ctx.displayName,
			Address:    ctx.host,
			Port:       ctx.port,
			UUID:       firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["id"]),
			Flow:       ctx.flow,
			Encryption: firstNonEmptyStr(ctx.settings["encryption"]),
		}
		applyStreamProfile(p, ctx.streamSettings, ctx.network, ctx.security, ctx.req.DefaultCertPath)
	case "vmess":
		p = &ast.ServerProfile{
			Protocol: ast.ProtoVMess,
			Name:     ctx.displayName,
			Address:  ctx.host,
			Port:     ctx.port,
			UUID:     firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["id"]),
			AlterID:  ctx.alterID,
			Cipher:   ctx.securityCipher,
		}
		applyStreamProfile(p, ctx.streamSettings, ctx.network, ctx.security, ctx.req.DefaultCertPath)
		if ctx.network == "mkcp" {
			p.Transport = "mkcp"
			if p.Seed != "" && p.Path == "" {
				p.Path = p.Seed
			}
		}
	case "trojan":
		p = &ast.ServerProfile{
			Protocol: ast.ProtoTrojan,
			Name:     ctx.displayName,
			Address:  ctx.host,
			Port:     ctx.port,
			Password: firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["password"]),
		}
		applyStreamProfile(p, ctx.streamSettings, ctx.network, ctx.security, ctx.req.DefaultCertPath)
	case "shadowsocks", "ss":
		method := firstNonEmptyStr(ctx.settings["method"])
		if method == "" {
			method = "aes-256-gcm"
		}
		p = &ast.ServerProfile{
			Protocol: ast.ProtoShadowsocks,
			Name:     ctx.displayName,
			Address:  ctx.host,
			Port:     ctx.port,
			Cipher:   method,
			Password: firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["password"]),
		}
	case "hysteria2", "hysteria":
		p = buildHysteria2LinkProfile(ctx)
	case "tuic":
		p = buildTUICLinkProfile(ctx)
	case "shadowtls":
		p = buildShadowTLSLinkProfile(ctx)
	case "anytls":
		p = buildAnyTLSLinkProfile(ctx)
	case "naive":
		p = buildNaiveLinkProfile(ctx)
	case "hysteria1":
		p = buildHysteria1LinkProfile(ctx)
	case "wireguard", "wg":
		p = buildWireGuardLinkProfile(ctx)
	default:
		return ""
	}
	uri, err := parser.GenerateURI(p)
	if err != nil {
		return ""
	}
	return uri
}

func buildHysteria2LinkProfile(ctx shareContext) *ast.ServerProfile {
	isNativeXray := ctx.protocol == "hysteria"
	hy := asMap(ctx.streamSettings["hysteria"])
	ts := asMap(ctx.streamSettings["tlsSettings"])
	fm := asMap(ctx.streamSettings["finalmask"])
	qp := asMap(mapVal(fm, "quicParams"))
	hop := firstNonEmptyStr(mapVal(hy, "hop"))
	effectivePort := getEffectiveHysteriaPort(ctx.port, hop)
	sni := firstNonEmptyStr(mapVal(hy, "sni"), mapVal(ts, "serverName"), ctx.streamSettings["sni"])
	if sni == "" && ctx.host != "" && !isIPAddr(ctx.host) {
		sni = ctx.host
	}
	user := ctx.clientEmail
	if isNativeXray {
		user = ""
	}
	p := &ast.ServerProfile{
		Protocol:      ast.ProtoHysteria2,
		Name:          ctx.displayName,
		Address:       ctx.host,
		Port:          effectivePort,
		Username:      user,
		Password:      firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.client["password"]),
		SNI:           sni,
		ALPN:          parseStrList(mapVal(ts, "alpn")),
		ECHConfigList: firstNonEmptyStr(mapVal(hy, "echConfigList"), mapVal(ts, "echConfigList")),
		PortHopping:   hop,
	}
	certMode := firstNonEmptyStr(mapVal(hy, "certMode"))
	if certMode == "" {
		certMode = "self"
	}
	certPath := resolveHysteria2CertPath(ctx)
	fpHash := ""
	if certPath != "" && certMode != "acme" {
		fpHash = certPinFromPEMFile(certPath)
	}
	if fpHash != "" {
		p.PinnedPeerCertSha256 = fpHash
	}
	if (certMode == "self" && !isNativeXray) || (certMode != "acme" && fpHash == "") {
		p.Insecure = true
	}
	if !toBool(mapVal(hy, "ignoreClientBandwidth")) {
		p.BandwidthUp = extractLeadingPositiveInt(firstNonEmptyStr(mapVal(hy, "upMbps"), mapVal(hy, "up_mbps"), mapVal(qp, "brutalUp")))
		p.BandwidthDown = extractLeadingPositiveInt(firstNonEmptyStr(mapVal(hy, "downMbps"), mapVal(hy, "down_mbps"), mapVal(qp, "brutalDown")))
	}
	obfsType := firstNonEmptyStr(mapVal(hy, "obfsType"))
	obfsPassword := firstNonEmptyStr(mapVal(hy, "obfsPassword"))
	if obfsPassword != "" && !strings.EqualFold(obfsType, "none") {
		if obfsType == "" {
			obfsType = "salamander"
		}
		p.ObfsType = obfsType
		p.ObfsPassword = obfsPassword
	}
	return p
}

func buildTUICLinkProfile(ctx shareContext) *ast.ServerProfile {
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	return &ast.ServerProfile{
		Protocol:          ast.ProtoTUIC,
		Name:              ctx.displayName,
		Address:           ctx.host,
		Port:              ctx.port,
		UUID:              firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.settings["uuid"]),
		Password:          resolveTUICPassword(ctx.client, ctx.settings, ctx.clientEmail),
		SNI:               firstNonEmptyStr(ts["serverName"], ts["server_name"], ctx.settings["sni"]),
		CongestionControl: firstNonEmptyStr(ctx.settings["congestionControl"], ctx.settings["congestion_control"]),
		UDPRelayMode:      firstNonEmptyStr(ctx.settings["udpRelayMode"], ctx.settings["udp_relay_mode"]),
		Insecure:          toBool(ts["allowInsecure"]) || toBool(ts["insecure"]),
		DisableSNI:        toBool(ts["disableSni"]) || toBool(ts["disable_sni"]),
		ZeroRTTHandshake:  toBool(ctx.settings["zeroRttHandshake"]) || toBool(ctx.settings["zero_rtt_handshake"]),
		ALPN:              parseStrList(common.FirstNonEmptyAny(ts["alpn"], ctx.settings["alpn"])),
	}
}

func buildShadowTLSLinkProfile(ctx shareContext) *ast.ServerProfile {
	ver := toInt(ctx.settings["version"], 0)
	if ver == 0 {
		ver = toInt(ctx.settings["shadowTlsVersion"], 3)
	}
	pwd := resolveShadowTLSPassword(ctx.client, ctx.settings, ctx.clientEmail)
	return &ast.ServerProfile{
		Protocol:          ast.ProtoShadowTLS,
		Name:              ctx.displayName,
		Address:           ctx.host,
		Port:              ctx.port,
		Password:          pwd,
		ShadowTLSPassword: pwd,
		ShadowTLSVersion:  ver,
		ShadowTLSSNI:      resolveShadowTLSSNI(ctx.settings, ctx.streamSettings),
	}
}

func buildAnyTLSLinkProfile(ctx shareContext) *ast.ServerProfile {
	sc := findSettingsClient(ctx.client, ctx.settings, ctx.clientEmail)
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	return &ast.ServerProfile{
		Protocol:    ast.ProtoAnyTLS,
		Name:        ctx.displayName,
		Address:     ctx.host,
		Port:        ctx.port,
		Password:    firstNonEmptyStr(mapVal(sc, "password"), ctx.client["client_uuid_or_pwd"], ctx.settings["password"]),
		SNI:         firstNonEmptyStr(ts["serverName"], ts["server_name"], ctx.settings["sni"]),
		ALPN:        parseStrList(ts["alpn"]),
		Fingerprint: firstNonEmptyStr(ts["fingerprint"], ts["fp"]),
		Insecure:    toBool(ts["allowInsecure"]) || toBool(ts["insecure"]),
	}
}

func buildNaiveLinkProfile(ctx shareContext) *ast.ServerProfile {
	sc := findSettingsClient(ctx.client, ctx.settings, ctx.clientEmail)
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	isQUIC := toBool(ctx.settings["quic"]) || strings.EqualFold(toStr(ctx.streamSettings["network"]), "quic")
	transport := ""
	if isQUIC {
		transport = ast.TransportQUIC
	}
	return &ast.ServerProfile{
		Protocol:  ast.ProtoNaive,
		Name:      ctx.displayName,
		Address:   ctx.host,
		Port:      ctx.port,
		Username:  firstNonEmptyStr(mapVal(sc, "username"), mapVal(sc, "email"), ctx.clientEmail, ctx.settings["username"]),
		Password:  firstNonEmptyStr(mapVal(sc, "password"), ctx.client["client_uuid_or_pwd"], ctx.settings["password"]),
		SNI:       firstNonEmptyStr(ts["serverName"], ts["server_name"], ctx.settings["sni"]),
		QUIC:      isQUIC,
		Transport: transport,
	}
}

func buildHysteria1LinkProfile(ctx shareContext) *ast.ServerProfile {
	hy := asMap(ctx.streamSettings["hysteria"])
	ts := extractSingboxTLS(ctx.streamSettings, ctx.settings)
	return &ast.ServerProfile{
		Protocol:      ast.ProtoHysteria1,
		Name:          ctx.displayName,
		Address:       ctx.host,
		Port:          ctx.port,
		Password:      firstNonEmptyStr(ctx.client["client_uuid_or_pwd"], ctx.settings["auth_str"], ctx.settings["auth"], ctx.settings["password"]),
		SNI:           firstNonEmptyStr(ts["serverName"], mapVal(hy, "sni"), ctx.settings["sni"]),
		Insecure:      toBool(ts["allowInsecure"]) || toBool(ts["insecure"]),
		ObfsPassword:  firstNonEmptyStr(mapVal(hy, "obfsPassword"), ctx.settings["obfs"]),
		BandwidthUp:   firstNonEmptyStr(mapVal(hy, "upMbps"), ctx.settings["up_mbps"], ctx.settings["upMbps"]),
		BandwidthDown: firstNonEmptyStr(mapVal(hy, "downMbps"), ctx.settings["down_mbps"], ctx.settings["downMbps"]),
	}
}

func buildWireGuardLinkProfile(ctx shareContext) *ast.ServerProfile {
	wg := extractWireGuardFields(ctx.client, ctx.settings)
	return &ast.ServerProfile{
		Protocol:      ast.ProtoWireGuard,
		Name:          ctx.displayName,
		Address:       ctx.host,
		Port:          ctx.port,
		PrivateKey:    wg.privateKey,
		PeerPublicKey: wg.serverPublicKey,
		PreSharedKey:  wg.preSharedKey,
		LocalAddress:  wg.allowedIPs,
		MTU:           wg.mtu,
		ReservedBytes: wg.reserved,
	}
}
