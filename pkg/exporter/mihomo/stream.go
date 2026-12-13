package mihomo

import (
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
)

func isIPAddr(val string) bool {
	return net.ParseIP(strings.Trim(val, "[] \t")) != nil
}

func certPinFromPEMFile(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return ""
	}
	pin, err := diagnostics.CertPinSHA256FromPEM(data)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(pin))
}

func resolveTLSCertPin(ts map[string]any, defaultCertPath string) string {
	certPath := ""
	if certs := asSlice(ts["certificates"]); len(certs) > 0 {
		if c0 := asMap(certs[0]); c0 != nil {
			certPath = toStr(c0["certificateFile"])
		}
	}
	if certPath == "" && defaultCertPath != "" {
		if _, err := os.Stat(defaultCertPath); err == nil {
			certPath = defaultCertPath
		}
	}
	return certPinFromPEMFile(certPath)
}

func getConfiguredFingerprint(ss map[string]any, securityType string) string {
	if len(ss) == 0 {
		return "chrome"
	}
	secSettings := asMap(ss[securityType+"Settings"])
	if secSettings == nil {
		secSettings = asMap(ss["tlsSettings"])
	}
	if secSettings == nil {
		secSettings = asMap(ss["realitySettings"])
	}
	var inner map[string]any
	if secSettings != nil {
		inner = asMap(secSettings["settings"])
	}
	fp := firstNonEmptyStr(
		mapVal(inner, "fingerprint"),
		mapVal(secSettings, "fingerprint"),
		mapVal(secSettings, "fp"),
		ss["fingerprint"],
		ss["fp"],
	)
	if fp == "" {
		return "chrome"
	}
	return fp
}

func extractSingboxTLS(ss, settings map[string]any) map[string]any {
	if ts := asMap(ss["tlsSettings"]); len(ts) > 0 {
		return ts
	}
	if ts := asMap(settings["tls"]); len(ts) > 0 {
		return ts
	}
	return map[string]any{}
}

func applyStreamProfile(p *ast.ServerProfile, ss map[string]any, network, security, defaultCertPath string) {
	normNet := network
	if normNet == "mkcp" {
		normNet = "kcp"
	} else if normNet == "" {
		normNet = "tcp"
	}
	p.Transport = normNet
	if security != "" {
		p.Security = security
	} else {
		p.Security = "none"
	}

	switch security {
	case "reality":
		applyRealityStreamProfile(p, ss)
	case "tls":
		applyTLSStreamProfile(p, ss, defaultCertPath)
	}
	applyNetworkStreamProfile(p, ss, network)
}

func applyRealityStreamProfile(p *ast.ServerProfile, ss map[string]any) {
	rs := asMap(ss["realitySettings"])
	if rs == nil {
		rs = map[string]any{}
	}
	inner := asMap(rs["settings"])
	if inner == nil {
		inner = map[string]any{}
	}
	rawSNI := firstNonEmptyStr(inner["serverName"], rs["serverName"])
	if rawSNI == "" {
		if snList := parseStrList(rs["serverNames"]); len(snList) > 0 {
			rawSNI = snList[0]
		}
	}
	sni := rawSNI
	if idx := strings.Index(rawSNI, ","); idx != -1 {
		sni = strings.TrimSpace(rawSNI[:idx])
	}

	sids := parseStrList(inner["shortIds"])
	if len(sids) == 0 {
		sids = parseStrList(rs["shortIds"])
	}
	shortID := ""
	if len(sids) > 0 {
		shortID = sids[0]
	} else {
		shortID = firstNonEmptyStr(inner["shortId"], rs["shortId"])
	}

	p.Fingerprint = getConfiguredFingerprint(ss, "reality")
	p.PublicKey = firstNonEmptyStr(inner["publicKey"], rs["publicKey"])
	p.SNI = sni
	p.ShortID = shortID

	spxVal, hasInnerSpx := inner["spiderX"]
	if !hasInnerSpx {
		spxVal, hasInnerSpx = rs["spiderX"]
	}
	if !hasInnerSpx || spxVal == nil {
		p.SpiderX = "/"
	} else {
		p.SpiderX = toStr(spxVal)
	}
	p.Mldsa65Verify = firstNonEmptyStr(inner["mldsa65Verify"], rs["mldsa65Verify"], ss["mldsa65Verify"])
}

func applyTLSStreamProfile(p *ast.ServerProfile, ss map[string]any, defaultCertPath string) {
	ts := asMap(ss["tlsSettings"])
	if ts == nil {
		ts = map[string]any{}
	}
	p.SNI = firstNonEmptyStr(ts["serverName"])
	p.ALPN = parseStrList(ts["alpn"])
	p.Fingerprint = getConfiguredFingerprint(ss, "tls")
	p.ECHConfigList = firstNonEmptyStr(ts["echConfigList"], ss["echConfigList"])
	p.PinnedPeerCertSha256 = resolveTLSCertPin(ts, defaultCertPath)
}

func applyNetworkStreamProfile(p *ast.ServerProfile, ss map[string]any, network string) {
	switch network {
	case "tcp":
		if tcp := asMap(ss["tcpSettings"]); tcp != nil {
			if hdr := asMap(tcp["header"]); hdr != nil && toStr(hdr["type"]) == "http" {
				p.HeaderType = "http"
				if req := asMap(hdr["request"]); req != nil {
					if paths := parseStrList(req["path"]); len(paths) > 0 {
						p.Path = paths[0]
					}
					if hdrs := asMap(req["headers"]); hdrs != nil {
						if hosts := parseStrList(hdrs["Host"]); len(hosts) > 0 {
							p.Host = hosts[0]
						}
					}
				}
			}
		}
	case "ws":
		ws := asMap(ss["wsSettings"])
		p.Path = firstNonEmptyStr(mapVal(ws, "path"))
		if p.Path == "" {
			p.Path = "/"
		}
		if hdrs := asMap(mapVal(ws, "headers")); hdrs != nil {
			p.Host = firstNonEmptyStr(hdrs["Host"])
		}
	case "grpc":
		grpc := asMap(ss["grpcSettings"])
		p.ServiceName = firstNonEmptyStr(mapVal(grpc, "serviceName"))
		if p.ServiceName == "" {
			p.ServiceName = "grpc"
		}
	case "h2":
		h2 := asMap(ss["httpSettings"])
		p.Path = firstNonEmptyStr(mapVal(h2, "path"))
		if p.Path == "" {
			p.Path = "/"
		}
		if hosts := parseStrList(mapVal(h2, "host")); len(hosts) > 0 {
			p.Host = hosts[0]
		}
	case "mkcp":
		kcp := asMap(ss["kcpSettings"])
		hdr := asMap(mapVal(kcp, "header"))
		p.HeaderType = firstNonEmptyStr(mapVal(hdr, "type"))
		if p.HeaderType == "" {
			p.HeaderType = "none"
		}
		p.Seed = firstNonEmptyStr(mapVal(kcp, "seed"))
	case "httpupgrade":
		hu := asMap(ss["httpupgradeSettings"])
		p.Path = firstNonEmptyStr(mapVal(hu, "path"))
		if p.Path == "" {
			p.Path = "/"
		}
		p.Host = firstNonEmptyStr(mapVal(hu, "host"))
	case "xhttp", "splithttp":
		xh := asMap(ss["xhttpSettings"])
		p.Path = firstNonEmptyStr(mapVal(xh, "path"))
		if p.Path == "" {
			p.Path = "/"
		}
		p.XHTTPMode = firstNonEmptyStr(mapVal(xh, "mode"))
		if p.XHTTPMode == "" {
			p.XHTTPMode = "auto"
		}
		p.Host = firstNonEmptyStr(mapVal(xh, "host"))
	}
}

func getEffectiveHysteriaPort(port int, hop string) int {
	if port > 0 {
		return port
	}
	if idx := strings.Index(hop, "-"); idx != -1 {
		if p, err := strconv.Atoi(strings.TrimSpace(hop[:idx])); err == nil && p > 0 {
			return p
		}
	}
	return 443
}

func resolveHysteria2CertPath(ctx shareContext) string {
	hy := asMap(ctx.streamSettings["hysteria"])
	certMode := firstNonEmptyStr(mapVal(hy, "certMode"))
	if certMode == "" {
		certMode = "self"
	}
	certPath := ""
	if certMode == "custom" {
		certPath = firstNonEmptyStr(mapVal(hy, "certPath"))
	} else if ts := asMap(ctx.streamSettings["tlsSettings"]); ts != nil {
		if certs := asSlice(ts["certificates"]); len(certs) > 0 {
			if c0 := asMap(certs[0]); c0 != nil {
				certPath = firstNonEmptyStr(c0["certificateFile"])
			}
		}
	}
	if certPath == "" && ctx.protocol != "hysteria" {
		if ctx.req.HysteriaCertPath != "" {
			if _, err := os.Stat(ctx.req.HysteriaCertPath); err == nil {
				return ctx.req.HysteriaCertPath
			}
			if ctx.req.HysteriaKeyPath != "" {
				_, _ = crypto.EnsureSelfSignedCert(crypto.CertRequest{
					CertPath:     ctx.req.HysteriaCertPath,
					KeyPath:      ctx.req.HysteriaKeyPath,
					ServerDomain: "www.bing.com",
					ValidDays:    3650,
				})
				if _, err := os.Stat(ctx.req.HysteriaCertPath); err == nil {
					return ctx.req.HysteriaCertPath
				}
			}
		}
		if ctx.req.SSLCertPath != "" {
			if _, err := os.Stat(ctx.req.SSLCertPath); err == nil {
				return ctx.req.SSLCertPath
			}
		}
	}
	return certPath
}

func applyMihomoTransport(proxy, ss map[string]any, network, host string, allowHTTPUpgrade bool) {
	switch network {
	case "ws":
		ws := asMap(ss["wsSettings"])
		path := firstNonEmptyStr(mapVal(ws, "path"))
		if path == "" {
			path = "/"
		}
		opts := map[string]any{"path": path}
		if hdrs := asMap(mapVal(ws, "headers")); hdrs != nil {
			if wsHost := firstNonEmptyStr(hdrs["Host"]); wsHost != "" {
				opts["headers"] = map[string]any{"Host": wsHost}
			}
		}
		proxy["network"] = "ws"
		proxy["ws-opts"] = opts
	case "grpc":
		grpc := asMap(ss["grpcSettings"])
		sn := firstNonEmptyStr(mapVal(grpc, "serviceName"))
		if sn == "" {
			sn = "grpc"
		}
		proxy["network"] = "grpc"
		proxy["grpc-opts"] = map[string]any{"grpc-service-name": sn}
	case "h2", "http":
		h2 := asMap(ss["httpSettings"])
		path := firstNonEmptyStr(mapVal(h2, "path"))
		if path == "" {
			path = "/"
		}
		hosts := parseStrList(mapVal(h2, "host"))
		if len(hosts) == 0 {
			hosts = []string{host}
		}
		proxy["network"] = "h2"
		proxy["h2-opts"] = map[string]any{"path": path, "host": hosts}
	case "httpupgrade":
		if allowHTTPUpgrade {
			hu := asMap(ss["httpupgradeSettings"])
			path := firstNonEmptyStr(mapVal(hu, "path"))
			if path == "" {
				path = "/"
			}
			opts := map[string]any{"path": path}
			if huHost := firstNonEmptyStr(mapVal(hu, "host")); huHost != "" {
				opts["host"] = huHost
			}
			proxy["network"] = "httpupgrade"
			proxy["httpupgrade-opts"] = opts
		}
	}
}
