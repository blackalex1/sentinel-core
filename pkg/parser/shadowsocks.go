package parser

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func parseShadowsocks(raw string) (*ast.ServerProfile, error) {
	// Format: ss://BASE64@host:port/?plugin=...#name or ss://BASE64#name
	cleanURI, fragment := extractFragmentAndClean(raw)
	trimmed := cleanURI
	if len(trimmed) >= 5 && strings.EqualFold(trimmed[:5], "ss://") {
		trimmed = trimmed[5:]
	}

	var rawQuery string
	if qIdx := strings.Index(trimmed, "?"); qIdx != -1 {
		rawQuery = trimmed[qIdx+1:]
		trimmed = trimmed[:qIdx]
	}

	var method, password, host string
	var port int

	if strings.Contains(trimmed, "@") {
		// SIP002 format
		parts := strings.SplitN(trimmed, "@", 2)
		userinfo := parts[0]
		hostport := strings.TrimSuffix(parts[1], "/")

		decodedUser, err := decodeBase64Safe(userinfo)
		if err == nil {
			userinfo = decodedUser
		}

		userParts := strings.SplitN(userinfo, ":", 2)
		if len(userParts) == 2 {
			method = userParts[0]
			password = userParts[1]
		}

		if h, pStr, err := net.SplitHostPort(hostport); err == nil {
			host = strings.Trim(h, "[]")
			port, _ = strconv.Atoi(pStr)
		} else {
			u, err := url.Parse("http://" + hostport)
			if err == nil {
				host = u.Hostname()
				port, _ = strconv.Atoi(u.Port())
			}
		}
	} else {
		// Legacy Base64 whole string
		decoded, err := decodeBase64Safe(strings.TrimSuffix(trimmed, "/"))
		if err != nil {
			return nil, fmt.Errorf("failed to decode shadowsocks base64: %w", err)
		}
		// format: method:password@host:port
		parts := strings.SplitN(decoded, "@", 2)
		if len(parts) == 2 {
			userParts := strings.SplitN(parts[0], ":", 2)
			if len(userParts) == 2 {
				method = userParts[0]
				password = userParts[1]
			}
			hp := strings.TrimSuffix(parts[1], "/")
			if h, pStr, err := net.SplitHostPort(hp); err == nil {
				host = strings.Trim(h, "[]")
				port, _ = strconv.Atoi(pStr)
			} else if lastColon := strings.LastIndex(hp, ":"); lastColon != -1 {
				host = strings.Trim(hp[:lastColon], "[]")
				port, _ = strconv.Atoi(hp[lastColon+1:])
			}
		}
	}

	if !isValidHost(host) || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid shadowsocks configuration")
	}

	profile := &ast.ServerProfile{
		Protocol: ast.ProtoShadowsocks,
		Cipher:   method,
		Password: password,
		Address:  host,
		Port:     port,
		Name:     fragment,
	}

	if rawQuery != "" {
		if qVals, err := url.ParseQuery(rawQuery); err == nil {
			if plug := qVals.Get("plugin"); plug != "" {
				profile.Extra = map[string]interface{}{"plugin": plug}
			}
		}
	}

	if profile.Name == "" {
		profile.Name = fmt.Sprintf("SS-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateShadowsocks(p *ast.ServerProfile) (string, error) {
	cipher := p.Cipher
	if cipher == "" {
		cipher = "aes-256-gcm"
	}
	userPass := fmt.Sprintf("%s:%s", cipher, p.Password)
	b64Auth := base64.URLEncoding.EncodeToString([]byte(userPass))
	uri := fmt.Sprintf("ss://%s@%s", b64Auth, formatHostPort(p.Address, p.Port))
	if p.Extra != nil {
		if plug, ok := p.Extra["plugin"].(string); ok && plug != "" {
			q := url.Values{}
			q.Set("plugin", plug)
			uri += "/?" + q.Encode()
		}
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}
