package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func parseTrojan(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	u, err := url.Parse(cleanURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trojan URI: %w", err)
	}

	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in trojan URI: %s", u.Port())
		}
		port = p
	}

	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in trojan URI")
	}

	if u.User == nil || u.User.Username() == "" {
		return nil, fmt.Errorf("trojan URI missing password")
	}
	password := u.User.Username()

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
		Protocol:             ast.ProtoTrojan,
		Password:             password,
		Address:              u.Hostname(),
		Port:                 port,
		Name:                 name,
		Transport:            q.Get("type"),
		Security:             q.Get("security"),
		SNI:                  q.Get("sni"),
		Fingerprint:          q.Get("fp"),
		Path:                 q.Get("path"),
		Host:                 q.Get("host"),
		ServiceName:          q.Get("serviceName"),
		HeaderType:           q.Get("headerType"),
		XHTTPMode:            q.Get("mode"),
		MultiMode:            strings.EqualFold(q.Get("mode"), "multi"),
		ALPN:                 alpn,
		PinnedPeerCertSha256: pinSHA256,
		Insecure:             isTruthyQueryParam(q.Get("allowInsecure")) || isTruthyQueryParam(q.Get("insecure")),
	}

	if profile.Security == "" {
		profile.Security = ast.SecurityTLS
	}
	if profile.Name == "" {
		profile.Name = fmt.Sprintf("Trojan-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateTrojan(p *ast.ServerProfile) (string, error) {
	q := url.Values{}
	if p.Transport != "" && p.Transport != "tcp" {
		q.Set("type", p.Transport)
	}
	if p.Security != "" {
		q.Set("security", p.Security)
	}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if len(p.ALPN) > 0 {
		q.Set("alpn", strings.Join(p.ALPN, ","))
	}
	if p.Fingerprint != "" {
		q.Set("fp", p.Fingerprint)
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
	if p.Path != "" {
		q.Set("path", p.Path)
	}
	if p.Host != "" {
		q.Set("host", p.Host)
	}
	if p.ServiceName != "" {
		q.Set("serviceName", p.ServiceName)
	}

	queryStr := q.Encode()
	uri := fmt.Sprintf("trojan://%s@%s", url.User(p.Password).String(), formatHostPort(p.Address, p.Port))
	if queryStr != "" {
		uri += "?" + queryStr
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}
