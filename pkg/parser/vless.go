package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func parseVLESS(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	u, err := url.Parse(cleanURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse vless URI: %w", err)
	}

	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in vless URI: %s", u.Port())
		}
		port = p
	}

	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in vless URI")
	}

	if u.User == nil || u.User.Username() == "" {
		return nil, fmt.Errorf("vless URI missing uuid")
	}
	uuid := u.User.Username()

	q := u.Query()
	var alpn []string
	if alpnStr := q.Get("alpn"); alpnStr != "" {
		alpn = strings.Split(alpnStr, ",")
	}

	name := fragment
	if name == "" {
		name = u.Fragment
	}

	pinSHA256 := q.Get("pinSHA256")
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pcs")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pinnedPeerCertSha256")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pin_sha256")
	}

	profile := &ast.ServerProfile{
		Protocol:             ast.ProtoVLESS,
		UUID:                 uuid,
		Address:              u.Hostname(),
		Port:                 port,
		Name:                 name,
		Transport:            q.Get("type"),
		Security:             q.Get("security"),
		Flow:                 q.Get("flow"),
		Encryption:           q.Get("encryption"),
		SNI:                  q.Get("sni"),
		Fingerprint:          q.Get("fp"),
		PublicKey:            q.Get("pbk"),
		ShortID:              q.Get("sid"),
		SpiderX:              q.Get("spx"),
		Mldsa65Verify:        q.Get("pqv"),
		ECHConfigList:        q.Get("ech"),
		Path:                 q.Get("path"),
		Host:                 q.Get("host"),
		ServiceName:          q.Get("serviceName"),
		HeaderType:           q.Get("headerType"),
		Seed:                 q.Get("seed"),
		XHTTPMode:            q.Get("mode"),
		MultiMode:            strings.EqualFold(q.Get("mode"), "multi"),
		ALPN:                 alpn,
		PinnedPeerCertSha256: pinSHA256,
		Insecure:             isTruthyQueryParam(q.Get("allowInsecure")) || isTruthyQueryParam(q.Get("insecure")),
		PostQuantum:          isTruthyQueryParam(q.Get("pq")) || isTruthyQueryParam(q.Get("post_quantum")) || strings.HasPrefix(q.Get("encryption"), "mlkem"),
		Mux:                  isTruthyQueryParam(q.Get("mux")),
	}

	if profile.Name == "" {
		profile.Name = fmt.Sprintf("VLESS-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateVLESS(p *ast.ServerProfile) (string, error) {
	q := url.Values{}
	if p.Transport != "" && p.Transport != "tcp" {
		q.Set("type", p.Transport)
	} else if p.Transport == "tcp" {
		q.Set("type", "tcp")
	}

	if p.Security != "" && p.Security != "none" {
		q.Set("security", p.Security)
	}

	if p.Flow != "" {
		q.Set("flow", p.Flow)
	}
	if p.Encryption != "" {
		q.Set("encryption", p.Encryption)
	}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if p.Fingerprint != "" {
		q.Set("fp", p.Fingerprint)
	}
	if p.PublicKey != "" {
		q.Set("pbk", p.PublicKey)
	}
	if p.ShortID != "" {
		q.Set("sid", p.ShortID)
	}
	if p.SpiderX != "" {
		q.Set("spx", p.SpiderX)
	}
	if p.Path != "" {
		q.Set("path", p.Path)
	}
	if p.Host != "" {
		q.Set("host", p.Host)
	}
	if p.ServiceName != "" {
		q.Set("serviceName", p.ServiceName)
	}
	if p.HeaderType != "" && !strings.EqualFold(p.HeaderType, "none") {
		q.Set("headerType", p.HeaderType)
	}
	if p.Seed != "" {
		q.Set("seed", p.Seed)
	}
	if p.XHTTPMode != "" && (strings.EqualFold(p.Transport, ast.TransportXHTTP) || strings.EqualFold(p.Transport, ast.TransportSplitHTTP)) {
		q.Set("mode", p.XHTTPMode)
	} else if p.MultiMode && strings.EqualFold(p.Transport, ast.TransportGRPC) {
		q.Set("mode", "multi")
	}
	if len(p.ALPN) > 0 {
		q.Set("alpn", strings.Join(p.ALPN, ","))
	}
	if p.Insecure {
		q.Set("allowInsecure", "1")
	}
	if p.PinnedPeerCertSha256 != "" {
		q.Set("pinSHA256", p.PinnedPeerCertSha256)
	}
	if p.Mldsa65Verify != "" {
		q.Set("pqv", p.Mldsa65Verify)
	}
	if p.ECHConfigList != "" {
		q.Set("ech", p.ECHConfigList)
	}

	queryStr := q.Encode()
	uri := fmt.Sprintf("vless://%s@%s", url.User(p.UUID).String(), formatHostPort(p.Address, p.Port))
	if queryStr != "" {
		uri += "?" + queryStr
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}
