package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func parseSocks(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	clean := cleanURI
	if len(clean) >= 9 && strings.EqualFold(clean[:9], "socks5://") {
		clean = "socks://" + clean[9:]
	} else if len(clean) >= 8 && strings.EqualFold(clean[:8], "socks://") {
		clean = "socks://" + clean[8:]
	}
	u, err := url.Parse(clean)
	if err != nil {
		return nil, fmt.Errorf("failed to parse socks URI: %w", err)
	}

	port := 1080
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in socks URI: %s", u.Port())
		}
		port = p
	}

	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in socks URI")
	}

	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	name := fragment
	if name == "" {
		name = u.Fragment
	}

	profile := &ast.ServerProfile{
		Protocol: ast.ProtoSocks,
		Username: user,
		Password: pass,
		Address:  u.Hostname(),
		Port:     port,
		Name:     name,
	}

	if profile.Name == "" {
		profile.Name = fmt.Sprintf("Socks-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func parseHTTP(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	isTLS := len(cleanURI) >= 8 && strings.EqualFold(cleanURI[:8], "https://")
	u, err := url.Parse(cleanURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse http proxy URI: %w", err)
	}

	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("missing host in http proxy URI")
	}

	port := 80
	if isTLS {
		port = 443
	}
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in http proxy URI: %s", u.Port())
		}
		port = p
	}

	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	name := fragment
	if name == "" {
		name = u.Fragment
	}

	profile := &ast.ServerProfile{
		Protocol: ast.ProtoHTTP,
		Username: user,
		Password: pass,
		Address:  u.Hostname(),
		Port:     port,
		Name:     name,
	}
	if isTLS {
		profile.Security = ast.SecurityTLS
		profile.SNI = u.Hostname()
	}

	if profile.Name == "" {
		profile.Name = fmt.Sprintf("HTTP-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateSocks(p *ast.ServerProfile) (string, error) {
	auth := ""
	if p.Username != "" || p.Password != "" {
		auth = url.UserPassword(p.Username, p.Password).String() + "@"
	}
	uri := fmt.Sprintf("socks5://%s%s", auth, formatHostPort(p.Address, p.Port))
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}

func generateHTTP(p *ast.ServerProfile) (string, error) {
	scheme := "http"
	if p.Security == ast.SecurityTLS {
		scheme = "https"
	}
	auth := ""
	if p.Username != "" || p.Password != "" {
		auth = url.UserPassword(p.Username, p.Password).String() + "@"
	}
	uri := fmt.Sprintf("%s://%s%s", scheme, auth, formatHostPort(p.Address, p.Port))
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}
