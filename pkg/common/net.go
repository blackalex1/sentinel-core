package common

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// IPCheckOptions configures optional matching rules for IsPrivateOrLocalIP.
type IPCheckOptions struct {
	IncludeCGNAT       bool
	EmptyIsPrivate     bool
	MatchPartialPrefix bool
	IncludeUnspecified bool
	LocalhostIsPrivate bool
}

// IsLoopbackHost reports whether addr points to localhost or standard loopback IPs.
func IsLoopbackHost(addr string) bool {
	trimmed := strings.TrimSpace(strings.Trim(addr, "[]"))
	return trimmed == "127.0.0.1" || trimmed == "::1" || strings.EqualFold(trimmed, "localhost")
}

// IsPrivateOrLocalIP checks whether raw represents a local, loopback, private, link-local, or optional CGNAT address.
func IsPrivateOrLocalIP(raw string, opts IPCheckOptions) bool {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if trimmed == "" {
		return opts.EmptyIsPrivate
	}
	if opts.EmptyIsPrivate && strings.EqualFold(trimmed, "unknown") {
		return true
	}
	if opts.LocalhostIsPrivate && IsLoopbackHost(trimmed) {
		return true
	}
	if opts.MatchPartialPrefix && (strings.HasPrefix(trimmed, "127.") ||
		strings.HasPrefix(trimmed, "192.168.") ||
		strings.HasPrefix(trimmed, "10.") ||
		strings.HasPrefix(trimmed, "172.16.")) {
		return true
	}

	parsed := net.ParseIP(trimmed)
	if parsed == nil {
		return false
	}

	if parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsPrivate() {
		return true
	}
	if opts.IncludeUnspecified && parsed.IsUnspecified() {
		return true
	}
	if opts.IncludeCGNAT {
		if v4 := parsed.To4(); v4 != nil && v4[0] == 100 && (v4[1]&0xC0) == 64 {
			return true
		}
	}
	return false
}

// CleanIP extracts a bare normalized IP string from endpoints like "[2001:db8::1]:443", "tcp:1.2.3.4:80", or quoted hosts.
func CleanIP(raw string, stripProtoPrefix bool) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "'\"()")
	if stripProtoPrefix && (strings.HasPrefix(s, "tcp:") || strings.HasPrefix(s, "udp:")) {
		s = strings.TrimPrefix(strings.TrimPrefix(s, "tcp:"), "udp:")
	}

	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}

	noBrackets := strings.Trim(s, "[]")
	if host, _, err := net.SplitHostPort(noBrackets); err == nil {
		return strings.Trim(host, "[]")
	}

	if net.ParseIP(noBrackets) != nil {
		return noBrackets
	}

	if idx := strings.LastIndex(noBrackets, ":"); idx != -1 {
		possibleIP := strings.Trim(noBrackets[:idx], "[]")
		possiblePort := noBrackets[idx+1:]
		if _, err := strconv.Atoi(possiblePort); err == nil {
			if net.ParseIP(possibleIP) != nil {
				return possibleIP
			}
		}
	}

	return noBrackets
}

// ParseHostPort splits an endpoint string into clean host and port, falling back to defaultPort when missing or invalid.
func ParseHostPort(raw string, defaultPort int) (string, int) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", defaultPort
	}
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		cleanHost := strings.Trim(host, "[]")
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
			return cleanHost, p
		}
		return cleanHost, defaultPort
	}
	return strings.Trim(trimmed, "[]"), defaultPort
}

// IsHexSHA256Pin reports whether pin is a 64-character hexadecimal leaf certificate SHA-256 fingerprint
// (optionally separated by ':', '-', or whitespace).
func IsHexSHA256Pin(pin string) bool {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ':', '-', ' ', '\t':
			return -1
		default:
			return r
		}
	}, strings.TrimSpace(pin))
	if len(clean) != 64 {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// OpenSSHArgsOptions configures parameter validation and flags for OpenSSH client execution.
type OpenSSHArgsOptions struct {
	Host                string
	Port                int
	User                string
	KeyPath             string
	RemoteCmd           string
	BatchMode           bool
	ConnectTimeoutSec   int
	ServerAliveInterval int
	ServerAliveCountMax int
	ForbiddenExtraChars string
}

// BuildOpenSSHArgs validates OpenSSH parameters against option/command injection (CWE-88) and builds safe argv.
func BuildOpenSSHArgs(opts OpenSSHArgsOptions) ([]string, error) {
	if opts.Host == "" {
		return nil, fmt.Errorf("empty ssh host")
	}
	forbiddenHostUser := " \t\r\n'\"`;&|" + opts.ForbiddenExtraChars
	if strings.HasPrefix(opts.Host, "-") || strings.ContainsAny(opts.Host, forbiddenHostUser) {
		return nil, fmt.Errorf("invalid or insecure ssh host: %q", opts.Host)
	}

	user := opts.User
	if user == "" {
		user = "root"
	}
	if strings.HasPrefix(user, "-") || strings.ContainsAny(user, forbiddenHostUser) {
		return nil, fmt.Errorf("invalid or insecure ssh user: %q", user)
	}

	port := opts.Port
	if port <= 0 {
		port = 22
	}

	args := []string{"-p", strconv.Itoa(port)}
	if opts.BatchMode {
		args = append(args, "-o", "BatchMode=yes")
	}
	args = append(args, "-o", "StrictHostKeyChecking=accept-new")
	if opts.ServerAliveInterval > 0 {
		args = append(args, "-o", fmt.Sprintf("ServerAliveInterval=%d", opts.ServerAliveInterval))
	}
	if opts.ServerAliveCountMax > 0 {
		args = append(args, "-o", fmt.Sprintf("ServerAliveCountMax=%d", opts.ServerAliveCountMax))
	}
	if opts.ConnectTimeoutSec > 0 {
		args = append(args, "-o", fmt.Sprintf("ConnectTimeout=%d", opts.ConnectTimeoutSec))
	}

	if opts.KeyPath != "" {
		forbiddenKey := "\r\n'\"`;&|" + opts.ForbiddenExtraChars
		if strings.HasPrefix(opts.KeyPath, "-") || strings.ContainsAny(opts.KeyPath, forbiddenKey) {
			return nil, fmt.Errorf("invalid or insecure ssh key path: %q", opts.KeyPath)
		}
		args = append(args, "-i", opts.KeyPath)
	}

	target := fmt.Sprintf("%s@%s", user, opts.Host)
	args = append(args, "--", target, opts.RemoteCmd)
	return args, nil
}
