package parser

import (
	"bufio"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// ParseSubscription parses a multi-line or base64-encoded subscription containing proxy URIs (vless://, hy2://, trojan://, ss://, etc.)
func ParseSubscription(rawContent string) ([]*ast.ServerProfile, error) {
	trimmed := strings.TrimSpace(rawContent)
	if trimmed == "" {
		return []*ast.ServerProfile{}, nil
	}

	// Try base64 decoding first if the payload has no URI schemes (handles multi-line wrapped base64 blocks too).
	if !strings.Contains(trimmed, "://") {
		compact := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, trimmed)
		if decoded, err := decodeBase64Safe(compact); err == nil && strings.Contains(decoded, "://") {
			trimmed = decoded
		}
	}

	var profiles []*ast.ServerProfile
	scanner := bufio.NewScanner(strings.NewReader(trimmed))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}

		// Handle inline base64 if needed
		if !strings.Contains(line, "://") {
			if decoded, err := decodeBase64Safe(line); err == nil && strings.Contains(decoded, "://") {
				line = strings.TrimSpace(decoded)
			}
		}

		p, err := ParseURI(line)
		if err == nil && p != nil {
			profiles = append(profiles, p)
		}
	}

	return profiles, scanner.Err()
}
