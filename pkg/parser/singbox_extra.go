package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func parseAnyTLS(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	u, err := url.Parse(cleanURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse anytls URI: %w", err)
	}
	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in anytls URI: %s", u.Port())
		}
		port = p
	}
	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in anytls URI")
	}
	q := u.Query()
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pass, ok := u.User.Password(); ok && pass != "" {
			if password == "" {
				password = pass
			} else {
				password = password + ":" + pass
			}
		}
	}
	if password == "" {
		password = q.Get("password")
	}
	var alpn []string
	if alpnStr := q.Get("alpn"); alpnStr != "" {
		for _, a := range strings.Split(alpnStr, ",") {
			if t := strings.TrimSpace(a); t != "" {
				alpn = append(alpn, t)
			}
		}
	}
	name := fragment
	if name == "" {
		name = u.Fragment
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = q.Get("fingerprint")
	}
	profile := &ast.ServerProfile{
		Protocol:    ast.ProtoAnyTLS,
		Password:    password,
		Address:     u.Hostname(),
		Port:        port,
		Name:        name,
		Security:    ast.SecurityTLS,
		SNI:         q.Get("sni"),
		Fingerprint: fp,
		ALPN:        alpn,
		Insecure:    isTruthyQueryParam(q.Get("insecure")) || isTruthyQueryParam(q.Get("allowInsecure")) || isTruthyQueryParam(q.Get("allow_insecure")),
	}
	if profile.Name == "" {
		profile.Name = fmt.Sprintf("AnyTLS-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func parseNaive(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	u, err := url.Parse(cleanURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse naive URI: %w", err)
	}
	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in naive URI: %s", u.Port())
		}
		port = p
	}
	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in naive URI")
	}
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	isQUIC := strings.EqualFold(u.Scheme, "naive+quic")
	transport := ""
	if isQUIC {
		transport = ast.TransportQUIC
	}
	name := fragment
	if name == "" {
		name = u.Fragment
	}
	profile := &ast.ServerProfile{
		Protocol:  ast.ProtoNaive,
		Username:  username,
		Password:  password,
		Address:   u.Hostname(),
		Port:      port,
		Name:      name,
		Security:  ast.SecurityTLS,
		SNI:       sni,
		QUIC:      isQUIC,
		Transport: transport,
	}
	if profile.Name == "" {
		profile.Name = fmt.Sprintf("Naive-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func parseHysteria1(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	u, err := url.Parse(cleanURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse hysteria URI: %w", err)
	}
	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in hysteria URI: %s", u.Port())
		}
		port = p
	}
	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in hysteria URI")
	}
	q := u.Query()
	auth := q.Get("auth")
	if auth == "" && u.User != nil {
		auth = u.User.Username()
		if pass, ok := u.User.Password(); ok && pass != "" {
			if auth == "" {
				auth = pass
			} else {
				auth = auth + ":" + pass
			}
		}
	}
	sni := q.Get("peer")
	if sni == "" {
		sni = q.Get("sni")
	}
	obfsParam := q.Get("obfsParam")
	if obfsParam == "" {
		obfsParam = q.Get("obfs_param")
	}
	bwUp := q.Get("upmbps")
	if bwUp == "" {
		bwUp = q.Get("up")
	}
	bwDown := q.Get("downmbps")
	if bwDown == "" {
		bwDown = q.Get("down")
	}
	name := fragment
	if name == "" {
		name = u.Fragment
	}
	profile := &ast.ServerProfile{
		Protocol:      ast.ProtoHysteria1,
		Password:      auth,
		Address:       u.Hostname(),
		Port:          port,
		Name:          name,
		SNI:           sni,
		Insecure:      isTruthyQueryParam(q.Get("insecure")) || isTruthyQueryParam(q.Get("allowInsecure")),
		ObfsType:      q.Get("obfs"),
		ObfsPassword:  obfsParam,
		BandwidthUp:   bwUp,
		BandwidthDown: bwDown,
	}
	if profile.Name == "" {
		profile.Name = fmt.Sprintf("Hysteria-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateAnyTLS(p *ast.ServerProfile) (string, error) {
	q := url.Values{}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if p.Insecure {
		q.Set("insecure", "1")
	}
	if len(p.ALPN) > 0 {
		q.Set("alpn", strings.Join(p.ALPN, ","))
	}
	if p.Fingerprint != "" {
		q.Set("fp", p.Fingerprint)
	}
	uri := fmt.Sprintf("anytls://%s@%s/", url.User(p.Password).String(), formatHostPort(p.Address, p.Port))
	if enc := q.Encode(); enc != "" {
		uri += "?" + enc
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}

func generateNaive(p *ast.ServerProfile) (string, error) {
	scheme := "naive+https"
	if p.QUIC || strings.EqualFold(p.Transport, ast.TransportQUIC) {
		scheme = "naive+quic"
	}
	auth := ""
	if p.Username != "" || p.Password != "" {
		auth = url.UserPassword(p.Username, p.Password).String() + "@"
	}
	q := url.Values{}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	uri := fmt.Sprintf("%s://%s%s", scheme, auth, formatHostPort(p.Address, p.Port))
	if enc := q.Encode(); enc != "" {
		uri += "?" + enc
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}

func generateHysteria1(p *ast.ServerProfile) (string, error) {
	q := url.Values{}
	q.Set("protocol", "udp")
	if p.Password != "" {
		q.Set("auth", p.Password)
	}
	if p.SNI != "" {
		q.Set("peer", p.SNI)
	}
	if p.Insecure {
		q.Set("insecure", "1")
	}
	if p.ObfsPassword != "" {
		q.Set("obfs", "xplus")
		q.Set("obfsParam", p.ObfsPassword)
	}
	if p.BandwidthUp != "" {
		q.Set("upmbps", strings.TrimSuffix(strings.TrimSpace(p.BandwidthUp), " mbps"))
	}
	if p.BandwidthDown != "" {
		q.Set("downmbps", strings.TrimSuffix(strings.TrimSpace(p.BandwidthDown), " mbps"))
	}
	uri := fmt.Sprintf("hysteria://%s", formatHostPort(p.Address, p.Port))
	if enc := q.Encode(); enc != "" {
		uri += "?" + enc
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}
