package adapter

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
)

func strOrDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func buildCanonicalStreamSettings(vals map[string]interface{}, prof *ast.ServerProfile, defNet, defSec string) map[string]interface{} {
	net := strings.ToLower(strings.TrimSpace(firstStr([]map[string]interface{}{vals}, "network", "transport")))
	if net == "" {
		net = defNet
	}
	if prof != nil && (prof.Protocol == "hysteria2" || prof.Protocol == "hysteria1" || prof.Protocol == "tuic") {
		if net != "quic" && !(prof.Protocol == "hysteria2" && net == "hysteria") {
			net = defNet
		}
	}
	sec := strings.ToLower(strings.TrimSpace(firstStr([]map[string]interface{}{vals}, "security")))
	if sec == "" {
		sec = defSec
	}
	if prof != nil && !outboundSupportsReality(prof.Protocol) && sec == "reality" {
		sec = defSec
	}
	ss := map[string]interface{}{"network": net, "security": sec}
	sni := strVal(vals["sni"])
	fp := strOrDefault(strVal(vals["fingerprint"]), "chrome")

	switch net {
	case "tcp":
		if strVal(vals["headerType"]) == "http" {
			hdr := map[string]interface{}{"type": "http"}
			if prof.Path != "" || prof.Host != "" {
				hMap := map[string]interface{}{}
				if prof.Host != "" {
					hMap["Host"] = []string{prof.Host}
				}
				hdr["request"] = map[string]interface{}{
					"path":    []string{strOrDefault(prof.Path, "/")},
					"headers": hMap,
				}
			}
			ss["tcpSettings"] = map[string]interface{}{"header": hdr}
		}
	case "ws":
		wsHdr := map[string]interface{}{}
		for k, v := range prof.Headers {
			wsHdr[k] = v
		}
		if prof.Host != "" {
			wsHdr["Host"] = prof.Host
		}
		ws := map[string]interface{}{
			"path":    strOrDefault(prof.Path, "/"),
			"headers": wsHdr,
		}
		if me := paramInt(vals, "maxEarlyData"); me > 0 {
			ws["maxEarlyData"] = me
		}
		if ed := strVal(vals["earlyDataHeaderName"]); ed != "" {
			ws["earlyDataHeaderName"] = ed
		}
		ss["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]interface{}{"path": strOrDefault(prof.Path, "/")}
		if prof.Host != "" {
			hu["host"] = prof.Host
		}
		ss["httpupgradeSettings"] = hu
	case "xhttp", "splithttp":
		xh := map[string]interface{}{
			"path": strOrDefault(prof.Path, "/"),
			"mode": strOrDefault(prof.XHTTPMode, "auto"),
		}
		if prof.Host != "" {
			xh["host"] = prof.Host
		}
		if xm := parseJSONOrMap(vals["xhttpExtra"]); len(xm) > 0 {
			xh["extra"] = xm
		}
		ss["xhttpSettings"] = xh
	case "grpc":
		gs := map[string]interface{}{"serviceName": strOrDefault(prof.ServiceName, "grpc")}
		if prof.MultiMode {
			gs["multiMode"] = true
		}
		if prof.Authority != "" {
			gs["authority"] = prof.Authority
		}
		ss["grpcSettings"] = gs
	case "h2", "http":
		hs := map[string]interface{}{"path": strOrDefault(prof.Path, "/")}
		if prof.Host != "" {
			hs["host"] = []string{prof.Host}
		}
		ss["httpSettings"] = hs
	case "mkcp", "kcp":
		ks := map[string]interface{}{
			"header": map[string]interface{}{"type": strOrDefault(prof.HeaderType, "none")},
		}
		if prof.Seed != "" {
			ks["seed"] = prof.Seed
		}
		ss["kcpSettings"] = ks
	}

	switch sec {
	case "reality":
		rs := map[string]interface{}{
			"serverName":  sni,
			"publicKey":   prof.PublicKey,
			"shortId":     prof.ShortID,
			"fingerprint": fp,
			"spiderX":     strOrDefault(prof.SpiderX, "/"),
		}
		if prof.Mldsa65Verify != "" {
			rs["mldsa65Verify"] = prof.Mldsa65Verify
		}
		ss["realitySettings"] = rs
	case "tls":
		ts := map[string]interface{}{"serverName": sni, "fingerprint": fp}
		if prof.PinnedPeerCertSha256 != "" {
			ts["pinnedPeerCertSha256"] = prof.PinnedPeerCertSha256
		} else if prof.Insecure {
			ts["allowInsecure"] = true
		}
		if len(prof.ALPN) > 0 {
			ts["alpn"] = prof.ALPN
		}
		if len(prof.Curves) > 0 {
			ts["curves"] = prof.Curves
		}
		if prof.DisableSystemRoot {
			ts["disableSystemRoot"] = true
		}
		if prof.ECHConfigList != "" {
			ts["echConfigList"] = prof.ECHConfigList
		}
		if prof.DisableSNI {
			ts["disableSni"] = true
		}
		if prof.TLSFragment {
			ts["fragment"] = true
		}
		if prof.TLSRecordFragment {
			ts["recordFragment"] = true
		}
		if prof.TLSFragmentFallbackDelay != "" {
			ts["fragmentFallbackDelay"] = prof.TLSFragmentFallbackDelay
		}
		if prof.MinVersion != "" {
			ts["minVersion"] = prof.MinVersion
		}
		if prof.MaxVersion != "" {
			ts["maxVersion"] = prof.MaxVersion
		}
		if spki := parseALPNList(vals["certificatePublicKeySha256"]); len(spki) > 0 {
			ts["certificatePublicKeySha256"] = spki
		}
		ss["tlsSettings"] = ts
	}

	if fm := parseJSONOrMap(vals["finalmask"]); len(fm) > 0 {
		ss["finalmask"] = fm
	}
	return ss
}

var failoverAndDialerKeys = []string{
	"backup_outbounds", "fallback_outbound", "fallback_strategy",
	"health_check_interval", "health_check_url", "mux", "muxConcurrency",
	"xudpConcurrency", "xudpProxyUDP443", "multiplexProtocol", "muxMaxConnections",
	"muxMinStreams", "muxMaxStreams", "muxPadding", "muxBrutal", "muxBrutalUp",
	"muxBrutalDown", "detour", "dialerProxy", "dialer_proxy", "connectTimeout", "domainResolver", "udpFragment",
	"reuseAddr", "tcpFastOpen", "tcpMptcp", "interface", "sockoptMark", "udpOverTcp",
}

// BuildCanonicalDBOutboundFromFlat builds normalized panel DB (settings, streamSettings) from flat UI AST values,
// preserving existing settings/streamSettings when already supplied by API callers.
func BuildCanonicalDBOutboundFromFlat(protocol string, flatValues map[string]interface{}, existingSettings, existingStream map[string]interface{}) (map[string]interface{}, map[string]interface{}, *ast.ServerProfile, error) {
	if len(existingSettings) > 0 || len(existingStream) > 0 {
		prof, err := IngestPanelOutbound(protocol, existingSettings, existingStream, strVal(flatValues["tag"]))
		return existingSettings, existingStream, prof, err
	}
	vals := parseJSONOrMap(flatValues)
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = strings.ToLower(strVal(vals["protocol"]))
	}
	prof, err := IngestPanelOutbound(proto, vals, vals, firstStr([]map[string]interface{}{vals}, "tag", "remark"))
	if err != nil {
		return nil, nil, nil, err
	}

	host := firstStr([]map[string]interface{}{vals}, "host", "address", "server")
	port := parsePortInt(vals["port"])
	if rawP := strVal(vals["port"]); strings.ContainsAny(rawP, "-,:") {
		if prof.PortHopping == "" {
			prof.PortHopping = rawP
		}
	}

	outSettings := map[string]interface{}{}
	outStream := map[string]interface{}{}

	switch proto {
	case "freedom", "direct":
		outSettings["domainStrategy"] = strOrDefault(firstStr([]map[string]interface{}{vals}, "domainStrategy"), "AsIs")
		if prof.Redirect != "" {
			outSettings["redirect"] = prof.Redirect
		}
	case "blackhole", "block":
		outSettings["response"] = map[string]interface{}{
			"type": strOrDefault(firstStr([]map[string]interface{}{vals}, "responseType"), "none"),
		}
	case "loopback":
		outSettings["inboundTag"] = prof.InboundTag
	case "dns":
		outSettings["nonIPQuery"] = strOrDefault(firstStr([]map[string]interface{}{vals}, "nonIPQuery"), "drop")
		if host != "" {
			outSettings["address"] = host
			outSettings["port"] = port
		}
	case "masque":
		outSettings = map[string]interface{}{
			"address":   strVal(vals["address"]),
			"port":      port,
			"endpoint":  prof.Endpoint,
			"secretKey": prof.PrivateKey,
			"publicKey": prof.PublicKey,
			"mtu":       prof.MTU,
		}
		outStream = buildCanonicalStreamSettings(vals, prof, "masque", "tls")
	case "wireguard":
		peer := map[string]interface{}{"publicKey": prof.PeerPublicKey}
		if host != "" {
			peer["endpoint"] = fmt.Sprintf("%s:%d", host, port)
		}
		if prof.PreSharedKey != "" {
			peer["preSharedKey"] = prof.PreSharedKey
		}
		mtu := prof.MTU
		if mtu == 0 {
			mtu = 1420
		}
		outSettings = map[string]interface{}{
			"secretKey": prof.PrivateKey,
			"address":   prof.LocalAddress,
			"peers":     []interface{}{peer},
			"mtu":       mtu,
		}
		if len(prof.ReservedBytes) > 0 {
			outSettings["reserved"] = prof.ReservedBytes
		}
	case "vless":
		u := map[string]interface{}{
			"id":         strOrDefault(prof.UUID, prof.Password),
			"encryption": strOrDefault(prof.Encryption, "none"),
			"flow":       prof.Flow,
		}
		outSettings = map[string]interface{}{
			"vnext": []interface{}{map[string]interface{}{"address": host, "port": port, "users": []interface{}{u}}},
		}
		outStream = buildCanonicalStreamSettings(vals, prof, "tcp", "reality")
	case "vmess":
		u := map[string]interface{}{
			"id":       strOrDefault(prof.UUID, prof.Password),
			"alterId":  prof.AlterID,
			"security": strOrDefault(prof.Cipher, "auto"),
		}
		outSettings = map[string]interface{}{
			"vnext": []interface{}{map[string]interface{}{"address": host, "port": port, "users": []interface{}{u}}},
		}
		outStream = buildCanonicalStreamSettings(vals, prof, "ws", "tls")
	case "trojan":
		outSettings = map[string]interface{}{
			"servers": []interface{}{map[string]interface{}{"address": host, "port": port, "password": prof.Password}},
		}
		outStream = buildCanonicalStreamSettings(vals, prof, "tcp", "tls")
	case "shadowsocks", "ss":
		outSettings = map[string]interface{}{
			"servers": []interface{}{map[string]interface{}{
				"address":  host,
				"port":     port,
				"password": prof.Password,
				"method":   strOrDefault(prof.Cipher, "2022-blake3-aes-128-gcm"),
			}},
		}
	case "socks", "socks5", "http":
		var users []interface{}
		if prof.Username != "" || prof.Password != "" {
			users = []interface{}{map[string]interface{}{"user": prof.Username, "pass": prof.Password}}
		}
		outSettings = map[string]interface{}{
			"servers": []interface{}{map[string]interface{}{"address": host, "port": port, "users": users}},
		}
	default:
		outSettings = parseJSONOrMap(vals)
		for _, k := range []string{
			"protocol", "remark", "tag", "enable",
			"security", "network", "transport",
			"tlsSettings", "tls_settings", "realitySettings", "reality_settings",
			"wsSettings", "ws_settings", "grpcSettings", "grpc_settings",
			"xhttpSettings", "xhttp_settings", "splithttpSettings",
			"httpupgradeSettings", "httpupgrade_settings", "httpSettings", "h2Settings",
			"kcpSettings", "tcpSettings", "hysteriaSettings", "hysteria",
			"sockopt", "muxConfig", "vnext", "servers",
		} {
			delete(outSettings, k)
		}
		if !outboundSupportsReality(proto) || !strings.EqualFold(prof.Security, "reality") {
			for _, k := range []string{
				"publicKey", "public_key", "pbk",
				"shortId", "short_id", "sid",
				"spiderX", "spider_x", "spx",
				"mldsa65Verify", "mldsa65_verify", "pqv",
			} {
				delete(outSettings, k)
			}
		}
		if proto == "hysteria2" || proto == "hysteria1" || proto == "anytls" || proto == "naive" || proto == "shadowtls" || proto == "tuic" {
			for _, k := range []string{"flow", "encryption", "alterId", "vmessSecurity", "headerType", "xhttpMode", "xhttpExtra"} {
				delete(outSettings, k)
			}
			if proto != "tuic" {
				delete(outSettings, "uuid")
			}
		}
		if host != "" {
			outSettings["server"] = host
			outSettings["host"] = host
		}
		if port > 0 {
			outSettings["port"] = port
		}
		if prof.PortHopping != "" && firstStr([]map[string]interface{}{outSettings}, "portHopping", "port_hopping", "serverPorts", "server_ports", "hop", "ports", "mport") == "" {
			outSettings["portHopping"] = prof.PortHopping
		}
		defNet := "tcp"
		if proto == "hysteria2" || proto == "hysteria1" || proto == "tuic" {
			defNet = "quic"
		}
		outStream = buildCanonicalStreamSettings(vals, prof, defNet, "tls")
	}

	for _, k := range failoverAndDialerKeys {
		if v, ok := vals[k]; ok && v != nil && v != "" && v != false {
			outSettings[k] = v
		}
	}
	if cascadeTag := firstStr([]map[string]interface{}{vals}, "dialerProxy", "dialer_proxy", "detour"); cascadeTag != "" {
		if outStream == nil {
			outStream = map[string]interface{}{}
		}
		so, _ := outStream["sockopt"].(map[string]interface{})
		if so == nil {
			so = map[string]interface{}{}
			outStream["sockopt"] = so
		}
		if strVal(so["dialerProxy"]) == "" {
			so["dialerProxy"] = cascadeTag
		}
		if strVal(outSettings["dialerProxy"]) == "" {
			outSettings["dialerProxy"] = cascadeTag
		}
		if strVal(outSettings["detour"]) == "" {
			outSettings["detour"] = cascadeTag
		}
	}

	reProfile, err := IngestPanelOutbound(proto, outSettings, outStream, firstStr([]map[string]interface{}{vals}, "tag", "remark"))
	return outSettings, outStream, reProfile, err
}

// CompilePanelOutbound compiles a single outbound JSON dictionary for the specified target engine.
func CompilePanelOutbound(engine, protocol string, rawSettings, rawStreamSettings interface{}, tag string) (map[string]interface{}, error) {
	if strings.TrimSpace(tag) == "" {
		tag = "test-out"
	}
	prof, err := IngestPanelOutbound(protocol, rawSettings, rawStreamSettings, tag)
	if err != nil {
		return nil, err
	}
	resolvedEngine := DetectBestEngine(protocol, engine)
	coreTarget := ast.CoreXray
	if resolvedEngine == "sing-box" || resolvedEngine == "singbox" {
		coreTarget = ast.CoreSingBox
	}
	spec := &ast.ConfigSpec{
		TargetCore: coreTarget,
		LogLevel:   "warning",
		ServerNode: prof,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:          ast.InboundModeSystemProxy,
			ListenAddress: "127.0.0.1",
			HTTPPort:      18080,
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules:         []ast.RoutingRule{},
		},
	}
	buildRes, err := builder.BuildClientConfig(spec)
	if err != nil {
		return nil, err
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(buildRes.ConfigJSON), &cfg); err != nil {
		return nil, err
	}
	for _, key := range []string{"outbounds", "endpoints"} {
		if items, ok := cfg[key].([]interface{}); ok {
			for _, item := range items {
				if entry, ok := item.(map[string]interface{}); ok && strVal(entry["tag"]) == tag {
					return entry, nil
				}
			}
		}
	}
	return nil, fmt.Errorf("compiled outbound %q missing from sentinel-core config for %s/%s", tag, resolvedEngine, protocol)
}
