package adapter

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// IngestPanelOutbound converts panel outbound JSON dictionaries (or flat AST dictionaries) into canonical ast.ServerProfile.
func IngestPanelOutbound(protocol string, rawSettings, rawStreamSettings interface{}, name string) (*ast.ServerProfile, error) {
	if strings.TrimSpace(name) == "" {
		name = "proxy"
	}
	rawSet := parseJSONOrMap(rawSettings)
	streamSet := parseJSONOrMap(rawStreamSettings)

	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = strings.ToLower(firstStr([]map[string]interface{}{rawSet}, "protocol"))
	}
	if proto == "hysteria" {
		proto = "hysteria2"
	}

	tlsSet := parseJSONOrMap(mapGet(streamSet, "tlsSettings", "tls_settings"))
	realSet := parseJSONOrMap(mapGet(streamSet, "realitySettings", "reality_settings"))
	wsSet := parseJSONOrMap(mapGet(streamSet, "wsSettings", "ws_settings"))
	grpcSet := parseJSONOrMap(mapGet(streamSet, "grpcSettings", "grpc_settings"))
	xhttpSet := parseJSONOrMap(mapGet(streamSet, "xhttpSettings", "splithttpSettings", "xhttp_settings"))
	huSet := parseJSONOrMap(mapGet(streamSet, "httpupgradeSettings", "httpupgrade_settings"))
	hystSet := parseJSONOrMap(mapGet(streamSet, "hysteriaSettings", "hysteria"))
	h2Set := parseJSONOrMap(mapGet(streamSet, "httpSettings", "h2Settings"))
	muxSet := parseJSONOrMap(mapGet(rawSet, "multiplex"))
	sockoptSet := parseJSONOrMap(mapGet(streamSet, "sockopt"))

	vnextEntry := mapFromSliceFirst(rawSet["vnext"])
	vnextUser := mapFromSliceFirst(vnextEntry["users"])
	srvEntry := mapFromSliceFirst(rawSet["servers"])
	srvUser := mapFromSliceFirst(srvEntry["users"])
	peersList := firstNonEmptySlice(rawSet["peers"])
	peerEntry := mapFromSliceFirst(rawSet["peers"])
	epHost, epPort := splitEndpointHostPort(strVal(peerEntry["endpoint"]))

	address := firstStr([]map[string]interface{}{rawSet, vnextEntry, srvEntry}, "address", "server", "host")
	if address == "" {
		address = epHost
	}

	rawPort := mapGet(rawSet, "port", "server_port")
	if rawPort == nil {
		rawPort = mapGet(vnextEntry, "port")
	}
	if rawPort == nil {
		rawPort = mapGet(srvEntry, "port")
	}
	if rawPort == nil && epPort != "" {
		rawPort = epPort
	}
	port := parsePortInt(rawPort)

	uuidVal := firstStr([]map[string]interface{}{rawSet, vnextUser}, "uuid", "id")
	password := firstStr([]map[string]interface{}{rawSet, streamSet, hystSet, srvEntry, srvUser}, "password", "pass", "auth", "auth_str")
	username := firstStr([]map[string]interface{}{rawSet, srvEntry, srvUser}, "username", "user")

	transport := resolveOutboundTransport(proto, streamSet, rawSet, wsSet, grpcSet, xhttpSet, huSet)

	security := strings.ToLower(firstStr([]map[string]interface{}{streamSet, rawSet}, "security"))
	if !outboundSupportsReality(proto) && security == "reality" {
		security = ""
	}
	allowReality := outboundSupportsReality(proto) && (security == "reality" || security == "")
	var realSNISrc map[string]interface{}
	var pbk, sid, spx, pqv string
	if allowReality {
		realSNISrc = realSet
		pbk = firstStr([]map[string]interface{}{realSet, rawSet}, "publicKey", "public_key", "pbk")
		sid = firstStr([]map[string]interface{}{realSet, rawSet}, "shortId", "short_id", "sid")
		spx = firstStr([]map[string]interface{}{realSet, rawSet}, "spiderX", "spider_x", "spx")
		pqv = firstStr([]map[string]interface{}{realSet, rawSet}, "mldsa65Verify", "pqv")
	}
	sni := extractSNI(tlsSet, realSNISrc, hystSet, streamSet, rawSet)

	if security == "" {
		switch {
		case allowReality && pbk != "":
			security = "reality"
		case len(tlsSet) > 0 || sni != "" || proto == "hysteria2" || proto == "hysteria1" || proto == "tuic" || proto == "shadowtls" || proto == "anytls" || proto == "naive":
			security = "tls"
		default:
			security = "none"
		}
	}
	if security != "reality" {
		pbk = ""
		sid = ""
		spx = ""
		pqv = ""
		realSNISrc = nil
	}

	fp := firstStr([]map[string]interface{}{realSNISrc, tlsSet, streamSet, rawSet}, "fingerprint", "fp")
	var alpn []string
	for _, src := range []interface{}{tlsSet["alpn"], hystSet["alpn"], streamSet["alpn"], rawSet["alpn"]} {
		if parsed := parseALPNList(src); len(parsed) > 0 {
			alpn = parsed
			break
		}
	}

	insecure := paramBool(tlsSet, "allowInsecure", "insecure") ||
		paramBool(hystSet, "insecure", "allowInsecure") ||
		paramBool(streamSet, "allowInsecure", "insecure") ||
		paramBool(rawSet, "allowInsecure", "insecure")

	pinnedCert := firstStr([]map[string]interface{}{tlsSet, streamSet, rawSet}, "pinnedPeerCertSha256", "pinSHA256")
	spkiRaw := mapGet(tlsSet, "certificatePublicKeySha256")
	if spkiRaw == nil {
		spkiRaw = mapGet(streamSet, "certificatePublicKeySha256")
	}
	if spkiRaw == nil {
		spkiRaw = mapGet(rawSet, "certificatePublicKeySha256")
	}
	spkiList := parseALPNList(spkiRaw)

	wsHeaders := parseJSONOrMap(wsSet["headers"])
	h2Headers := parseJSONOrMap(h2Set["headers"])

	host := firstStr([]map[string]interface{}{wsHeaders}, "Host", "host")
	if host == "" {
		if h2HostList := parseALPNList(h2Set["host"]); len(h2HostList) > 0 {
			host = h2HostList[0]
		}
	}
	if host == "" {
		host = firstStr([]map[string]interface{}{wsSet, xhttpSet, huSet, streamSet, rawSet}, "host", "wsHost")
	}
	path := firstStr([]map[string]interface{}{wsSet, h2Set, xhttpSet, huSet, streamSet, rawSet}, "path")

	stVer := paramInt(rawSet, "shadowTlsVersion")
	if stVer == 0 {
		stVer = paramInt(streamSet, "shadowTlsVersion")
	}
	if stVer == 0 {
		stVer = 3
	}
	stPass := firstStr([]map[string]interface{}{rawSet}, "shadowTlsPassword")
	if stPass == "" {
		stPass = password
	}
	stSNI := firstStr([]map[string]interface{}{rawSet}, "shadowTlsSni")
	if stSNI == "" {
		stSNI = sni
	}

	nodeID := firstStr([]map[string]interface{}{rawSet}, "id")
	if nodeID == "" {
		nodeID = name
	}

	p := &ast.ServerProfile{
		ID:                       nodeID,
		Name:                     name,
		Protocol:                 proto,
		Address:                  address,
		Port:                     port,
		Transport:                transport,
		Security:                 security,
		UUID:                     uuidVal,
		Password:                 password,
		Username:                 username,
		SNI:                      sni,
		ALPN:                     alpn,
		Fingerprint:              fp,
		Insecure:                 insecure,
		PublicKey:                pbk,
		ShortID:                  sid,
		SpiderX:                  spx,
		Flow:                     firstStr([]map[string]interface{}{rawSet, vnextUser}, "flow"),
		Encryption:               firstStr([]map[string]interface{}{rawSet, vnextUser}, "encryption"),
		Path:                     path,
		Host:                     host,
		ServiceName:              firstStr([]map[string]interface{}{grpcSet, rawSet}, "serviceName", "service_name"),
		XHTTPMode:                firstStr([]map[string]interface{}{xhttpSet, rawSet}, "mode", "xhttpMode"),
		MultiMode:                paramBool(grpcSet, "multiMode", "multi_mode") || paramBool(rawSet, "multiMode"),
		Cipher:                   firstStr([]map[string]interface{}{rawSet, srvEntry}, "cipher", "method"),
		PinnedPeerCertSha256:     pinnedCert,
		CongestionControl:        firstStr([]map[string]interface{}{rawSet}, "congestionControl", "congestion_control"),
		UDPRelayMode:             firstStr([]map[string]interface{}{rawSet}, "udpRelayMode", "udp_relay_mode"),
		ZeroRTTHandshake:         paramBool(rawSet, "zeroRttHandshake", "zero_rtt_handshake"),
		ShadowTLSVersion:         stVer,
		ShadowTLSPassword:        stPass,
		ShadowTLSSNI:             stSNI,
		PrivateKey:               firstStr([]map[string]interface{}{rawSet}, "privateKey", "secretKey"),
		PeerPublicKey:            firstStr([]map[string]interface{}{rawSet, peerEntry}, "peerPublicKey", "publicKey"),
		PreSharedKey:             firstStr([]map[string]interface{}{rawSet, peerEntry}, "preSharedKey"),
		Detour:                   firstStr([]map[string]interface{}{sockoptSet, rawSet}, "detour", "dialerProxy"),
		ConnectTimeout:           firstStr([]map[string]interface{}{sockoptSet, rawSet}, "connectTimeout"),
		DomainResolver:           firstStr([]map[string]interface{}{sockoptSet, rawSet}, "domainResolver"),
		UDPOverTCP:               paramBool(rawSet, "udpOverTcp"),
		PacketEncoding:           firstStr([]map[string]interface{}{rawSet, vnextUser}, "packetEncoding"),
		MultiplexProtocol:        firstStr([]map[string]interface{}{rawSet, muxSet}, "multiplexProtocol", "protocol"),
		MuxPadding:               paramBool(rawSet, "muxPadding") || paramBool(muxSet, "padding"),
		DisableSNI:               paramBool(tlsSet, "disableSni", "disable_sni") || paramBool(rawSet, "disableSni"),
		TLSFragment:              paramBool(tlsSet, "fragment", "tlsFragment") || paramBool(rawSet, "tlsFragment"),
		TLSFragmentFallbackDelay: firstStr([]map[string]interface{}{tlsSet, rawSet}, "fragmentFallbackDelay", "tlsFragmentFallbackDelay"),
		TLSRecordFragment:        paramBool(tlsSet, "recordFragment", "tlsRecordFragment") || paramBool(rawSet, "tlsRecordFragment"),
		MinVersion:               firstStr([]map[string]interface{}{tlsSet, rawSet}, "minVersion"),
		MaxVersion:               firstStr([]map[string]interface{}{tlsSet, rawSet}, "maxVersion"),
		ClientCertificatePath:    firstStr([]map[string]interface{}{tlsSet, rawSet}, "clientCertificatePath"),
		ClientKeyPath:            firstStr([]map[string]interface{}{tlsSet, rawSet}, "clientKeyPath"),
		GlobalPadding:            paramBool(rawSet, "globalPadding") || paramBool(vnextUser, "globalPadding"),
		AuthenticatedLength:      paramBool(rawSet, "authenticatedLength") || paramBool(vnextUser, "authenticatedLength"),
		UDPOverStream:            paramBool(rawSet, "udpOverStream"),
		Heartbeat:                firstStr([]map[string]interface{}{rawSet}, "heartbeat"),
		SystemInterface:          paramBool(rawSet, "system", "systemInterface"),
		QUIC:                     paramBool(rawSet, "quic"),
		BrutalDebug:              paramBool(rawSet, "brutalDebug"),
		DisableChromeParrot:      paramBool(rawSet, "disableChromeParrot"),
		DisablePathMTUDiscovery:  paramBool(rawSet, "disablePathMtuDiscovery") || paramBool(hystSet, "disablePathMtuDiscovery"),
		MTU:                      paramInt(rawSet, "mtu"),
		ReservedBytes:            paramIntSlice(rawSet, "reserved", "reservedBytes"),
		InboundTag:               firstStr([]map[string]interface{}{rawSet}, "inboundTag"),
		Redirect:                 firstStr([]map[string]interface{}{rawSet}, "redirect"),
		UserLevel:                paramInt(rawSet, "userLevel"),
		SecretKey:                firstStr([]map[string]interface{}{rawSet}, "secretKey"),
		Endpoint:                 firstStr([]map[string]interface{}{rawSet}, "endpoint"),
		Mldsa65Verify:            pqv,
		ECHConfigList:            firstStr([]map[string]interface{}{tlsSet, rawSet}, "echConfigList"),
		DisableSystemRoot:        paramBool(tlsSet, "disableSystemRoot") || paramBool(rawSet, "disableSystemRoot"),
		Curves:                   parseALPNList(mapGet(tlsSet, "curves")),
		Mux:                      paramBool(rawSet, "mux"),
		MuxConcurrency:           paramInt(rawSet, "muxConcurrency"),
		XUDPConcurrency:          paramInt(rawSet, "xudpConcurrency"),
		XUDPProxyUDP443:          firstStr([]map[string]interface{}{rawSet}, "xudpProxyUDP443"),
		TCPMptcp:                 paramBool(sockoptSet, "tcpMptcp") || paramBool(rawSet, "tcpMptcp"),
		DialerProxy:              firstStr([]map[string]interface{}{sockoptSet, rawSet}, "dialerProxy", "dialer_proxy", "detour"),
		InterfaceName:            firstStr([]map[string]interface{}{sockoptSet, rawSet}, "interface"),
		DomainStrategy:           firstStr([]map[string]interface{}{sockoptSet, rawSet}, "domainStrategy"),
		QuicBrutalUp:             firstStr([]map[string]interface{}{rawSet}, "brutalUp"),
		QuicBrutalDown:           firstStr([]map[string]interface{}{rawSet}, "brutalDown"),
		HeaderType:               firstStr([]map[string]interface{}{rawSet}, "mkcpHeaderType", "headerType"),
		Seed:                     firstStr([]map[string]interface{}{rawSet}, "seed"),
		Authority:                firstStr([]map[string]interface{}{grpcSet, rawSet}, "authority"),
		AcceptProxyProtocol:      paramBool(rawSet, "acceptProxyProtocol") || paramBool(wsSet, "acceptProxyProtocol") || paramBool(huSet, "acceptProxyProtocol"),
		IdleSessionCheckInterval: firstStr([]map[string]interface{}{rawSet}, "idleSessionCheckInterval"),
		IdleSessionTimeout:       firstStr([]map[string]interface{}{rawSet}, "idleSessionTimeout"),
		MinIdleSession:           paramInt(rawSet, "minIdleSession"),
		QUICCongestionControl:    firstStr([]map[string]interface{}{rawSet}, "quicCongestionControl"),
		InsecureConcurrency:      paramInt(rawSet, "insecureConcurrency"),
		Workers:                  paramInt(rawSet, "workers"),
		QUICMaxIdleTimeout:       firstStr([]map[string]interface{}{rawSet}, "quicMaxIdleTimeout"),
		QUICKeepAlivePeriod:      firstStr([]map[string]interface{}{rawSet}, "quicKeepAlivePeriod"),
		HopIntervalMax:           firstStr([]map[string]interface{}{rawSet}, "hopIntervalMax"),
		BBRProfile:               firstStr([]map[string]interface{}{rawSet}, "bbrProfile"),
	}

	applyOutboundAuxFields(p, proto, rawSet, streamSet, sockoptSet, muxSet, vnextUser, wsHeaders, h2Headers)
	if proto == "hysteria2" || proto == "hysteria1" {
		applyOutboundHysteriaFields(p, rawSet, hystSet)
	}
	if extra := buildOutboundExtraMap(p, rawSet, tlsSet, wsSet, grpcSet, h2Set, sockoptSet, wsHeaders, h2Headers, peersList, spkiList); len(extra) > 0 {
		p.Extra = extra
	}
	return p, nil
}

func outboundSupportsReality(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless", "trojan":
		return true
	default:
		return false
	}
}

func resolveOutboundTransport(proto string, streamSet, rawSet, wsSet, grpcSet, xhttpSet, huSet map[string]interface{}) string {
	transport := strings.ToLower(strings.TrimSpace(firstStr([]map[string]interface{}{streamSet, rawSet}, "network", "transport")))
	switch proto {
	case "hysteria2":
		if transport == "hysteria" || transport == "quic" {
			return transport
		}
		return "quic"
	case "hysteria1", "tuic":
		return "quic"
	case "masque":
		return "masque"
	}
	if transport != "" {
		return transport
	}
	switch {
	case len(wsSet) > 0:
		return "ws"
	case len(grpcSet) > 0:
		return "grpc"
	case len(xhttpSet) > 0:
		return "xhttp"
	case len(huSet) > 0:
		return "httpupgrade"
	default:
		return "tcp"
	}
}

func applyOutboundAuxFields(p *ast.ServerProfile, proto string, rawSet, streamSet, sockoptSet, muxSet, vnextUser, wsHeaders, h2Headers map[string]interface{}) {
	if len(p.Curves) == 0 {
		p.Curves = parseALPNList(mapGet(rawSet, "curves"))
	}
	if v := mapGet(sockoptSet, "udpFragment"); v != nil {
		b := paramBool(sockoptSet, "udpFragment")
		p.UDPFragment = &b
	} else if v := mapGet(rawSet, "udpFragment"); v != nil {
		b := paramBool(rawSet, "udpFragment")
		p.UDPFragment = &b
	}
	if v := mapGet(sockoptSet, "tcpFastOpen"); v != nil {
		p.TCPFastOpen = v
	} else if v := mapGet(rawSet, "tcpFastOpen"); v != nil {
		p.TCPFastOpen = v
	}

	p.MuxMaxConnections = paramInt(rawSet, "muxMaxConnections")
	if p.MuxMaxConnections == 0 {
		p.MuxMaxConnections = paramInt(muxSet, "max_connections", "maxConnections")
	}
	p.MuxMinStreams = paramInt(rawSet, "muxMinStreams")
	if p.MuxMinStreams == 0 {
		p.MuxMinStreams = paramInt(muxSet, "min_streams", "minStreams")
	}
	p.MuxMaxStreams = paramInt(rawSet, "muxMaxStreams")
	if p.MuxMaxStreams == 0 {
		p.MuxMaxStreams = paramInt(muxSet, "max_streams", "maxStreams")
	}

	muxBrutal := parseJSONOrMap(muxSet["brutal"])
	p.MuxBrutal = paramBool(rawSet, "muxBrutal") || paramBool(muxBrutal, "enabled")
	if bu := firstStr([]map[string]interface{}{rawSet}, "muxBrutalUp"); bu != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.ToLower(bu), "mbps"))); err == nil {
			p.MuxBrutalUp = n
		}
	} else if bu := paramInt(muxBrutal, "up_mbps"); bu > 0 {
		p.MuxBrutalUp = bu
	}
	if bd := firstStr([]map[string]interface{}{rawSet}, "muxBrutalDown"); bd != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.ToLower(bd), "mbps"))); err == nil {
			p.MuxBrutalDown = n
		}
	} else if bd := paramInt(muxBrutal, "down_mbps"); bd > 0 {
		p.MuxBrutalDown = bd
	}

	srcHeaders := h2Headers
	if len(srcHeaders) == 0 {
		srcHeaders = wsHeaders
	}
	if len(srcHeaders) > 0 {
		hdrs := make(map[string]string, len(srcHeaders))
		for k, v := range srcHeaders {
			if strings.TrimSpace(k) != "" {
				hdrs[k] = strVal(v)
			}
		}
		p.Headers = hdrs
	}

	if localAddr := parseALPNList(mapGet(rawSet, "localAddress", "address")); len(localAddr) > 0 {
		hasCIDR := false
		for _, a := range localAddr {
			if strings.Contains(a, "/") {
				hasCIDR = true
				break
			}
		}
		if _, isList := rawSet["localAddress"].([]interface{}); isList || hasCIDR {
			p.LocalAddress = localAddr
		}
	}

	if aid := paramInt(vnextUser, "alterId"); aid != 0 {
		p.AlterID = aid
	} else if aid := paramInt(rawSet, "alterId"); aid != 0 {
		p.AlterID = aid
	}
	if vc := firstStr([]map[string]interface{}{vnextUser, rawSet}, "security", "vmessSecurity"); vc != "" && proto == "vmess" {
		p.Cipher = vc
	}

	if m := paramInt(sockoptSet, "mark"); m != 0 {
		p.SockoptMark = m
	} else if m := paramInt(rawSet, "sockoptMark", "mark"); m != 0 {
		p.SockoptMark = m
	}

	if qs := paramInt(rawSet, "quicInitStreamReceiveWindow"); qs > 0 {
		p.QUICInitStreamReceiveWindow = uint64(qs)
	}
	if qc := paramInt(rawSet, "quicInitConnReceiveWindow"); qc > 0 {
		p.QUICInitConnReceiveWindow = uint64(qc)
	}
	if fm := parseJSONOrMap(mapGet(streamSet, "finalmask")); len(fm) > 0 {
		p.FinalMask = fm
	} else if fm := parseJSONOrMap(mapGet(rawSet, "finalmask")); len(fm) > 0 {
		p.FinalMask = fm
	}
}

func applyOutboundHysteriaFields(p *ast.ServerProfile, rawSet, hystSet map[string]interface{}) {
	if up := firstStr([]map[string]interface{}{rawSet, hystSet}, "upMbps", "up_mbps", "bandwidthUp", "up", "brutalUp", "brutal_up"); up != "" && up != "0" {
		p.BandwidthUp = formatMbpsValue(up)
	}
	if down := firstStr([]map[string]interface{}{rawSet, hystSet}, "downMbps", "down_mbps", "bandwidthDown", "down", "brutalDown", "brutal_down"); down != "" && down != "0" {
		p.BandwidthDown = formatMbpsValue(down)
	}
	obfsType, obfsPwd := extractHysteriaObfs(rawSet, hystSet)
	if obfsType != "" && !strings.EqualFold(obfsType, "none") {
		p.ObfsType = obfsType
	}
	if strings.TrimSpace(obfsPwd) != "" {
		p.ObfsPassword = strings.TrimSpace(obfsPwd)
	}
	if ph := firstStr([]map[string]interface{}{rawSet, hystSet}, "port_hopping", "portHopping", "server_ports", "serverPorts", "hop", "ports", "mport"); ph != "" {
		p.PortHopping = ph
	} else if portsList := parseALPNList(mapGet(rawSet, "server_ports", "serverPorts")); len(portsList) > 0 {
		p.PortHopping = strings.Join(portsList, ",")
	}
	if hi := firstStr([]map[string]interface{}{rawSet, hystSet}, "hopInterval", "hop_interval", "hop-interval"); hi != "" {
		p.HopInterval = hi
	}
	p.FastOpen = paramBool(rawSet, "fastOpen", "fast_open")
	p.Lazy = paramBool(rawSet, "lazy")
}

func buildOutboundExtraMap(p *ast.ServerProfile, rawSet, tlsSet, wsSet, grpcSet, h2Set, sockoptSet, wsHeaders, h2Headers map[string]interface{}, peersList []interface{}, spkiList []string) map[string]interface{} {
	extra := map[string]interface{}{}
	if rawSet["ivCheck"] != nil {
		extra["ivCheck"] = paramBool(rawSet, "ivCheck")
	}
	if rt := firstStr([]map[string]interface{}{rawSet}, "responseType"); rt != "" {
		extra["responseType"] = rt
	}
	if niq := firstStr([]map[string]interface{}{rawSet}, "nonIPQuery"); niq != "" {
		extra["nonIPQuery"] = niq
	}
	if xm := parseJSONOrMap(rawSet["xhttpExtra"]); len(xm) > 0 {
		extra["xhttpExtra"] = xm
	}
	if len(wsHeaders) > 0 {
		extra["wsHeaders"] = wsHeaders
	}
	if len(h2Headers) > 0 {
		extra["headers"] = h2Headers
	}
	if paramBool(grpcSet, "permitWithoutStream", "permit_without_stream") {
		extra["permitWithoutStream"] = true
	}
	if netv := firstStr([]map[string]interface{}{rawSet}, "network"); netv != "" {
		extra["network"] = netv
	}
	if pl := firstStr([]map[string]interface{}{rawSet}, "plugin"); pl != "" {
		extra["plugin"] = pl
	}
	if plo := firstStr([]map[string]interface{}{rawSet}, "pluginOpts", "plugin_opts"); plo != "" {
		extra["pluginOpts"] = plo
	}
	if len(peersList) > 1 {
		extra["peers"] = peersList
	}
	if paramBool(tlsSet, "ktls") {
		extra["ktls"] = true
	}
	if ht := firstStr([]map[string]interface{}{tlsSet}, "handshakeTimeout"); ht != "" {
		extra["handshakeTimeout"] = ht
	}
	if p.MinVersion != "" {
		extra["minVersion"] = p.MinVersion
	}
	if p.MaxVersion != "" {
		extra["maxVersion"] = p.MaxVersion
	}
	if paramBool(sockoptSet, "reuseAddr") || paramBool(rawSet, "reuseAddr") {
		extra["reuseAddr"] = true
	}
	if eq := firstStr([]map[string]interface{}{tlsSet, rawSet}, "echQueryServerName"); eq != "" {
		extra["echQueryServerName"] = eq
	}
	if len(spkiList) > 0 {
		extra["certificatePublicKeySha256"] = spkiList
	}
	if me := paramInt(wsSet, "maxEarlyData"); me > 0 {
		extra["maxEarlyData"] = me
	} else if me := paramInt(rawSet, "maxEarlyData"); me > 0 {
		extra["maxEarlyData"] = me
	}
	if ed := firstStr([]map[string]interface{}{wsSet, rawSet}, "earlyDataHeaderName"); ed != "" {
		extra["earlyDataHeaderName"] = ed
	}
	if hm := firstStr([]map[string]interface{}{h2Set, rawSet}, "method"); hm != "" {
		extra["method"] = hm
	}
	if it := firstStr([]map[string]interface{}{h2Set, rawSet}, "idleTimeout"); it != "" {
		extra["idleTimeout"] = it
	}
	if pt := firstStr([]map[string]interface{}{h2Set, rawSet}, "pingTimeout"); pt != "" {
		extra["pingTimeout"] = pt
	}
	return extra
}

// ExtractCommonOutboundParams extracts normalized outbound parameter map for UI/API inspection.
func ExtractCommonOutboundParams(rawSettings, rawStreamSettings interface{}) (map[string]interface{}, error) {
	p, err := IngestPanelOutbound("", rawSettings, rawStreamSettings, "proxy")
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var res map[string]interface{}
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, err
	}
	if strVal(res["transport"]) != "" {
		res["network"] = res["transport"]
	} else {
		res["network"] = "tcp"
	}
	if strVal(res["sni"]) == "" {
		res["sni"] = strVal(res["address"])
	}
	return res, nil
}
