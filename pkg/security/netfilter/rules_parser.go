package netfilter

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	routerBlockIptSrcRe  = regexp.MustCompile(`-s\s+([0-9a-fA-F.:]+)(?:/\d+)?(?:\s+|$)`)
	routerBlockNftSrcRe  = regexp.MustCompile(`saddr\s+([0-9a-fA-F.:]+)(?:/\d+)?(?:\s+|$)`)
	routerBareIptDropRe  = regexp.MustCompile(`^-A\s+(?:INPUT|FORWARD)\s+-s\s+([0-9a-fA-F.:]+)(?:/(?:32|128))?\s+-j\s+DROP$`)
	routerBareNftDropRe  = regexp.MustCompile(`^(?:ip6?\s+)?saddr\s+([0-9a-fA-F.:]+)(?:/(?:32|128))?(?:\s+counter\s+packets\s+\d+\s+bytes\s+\d+)?\s+drop$`)
	allowedFirewallChain = map[string]bool{"INPUT": true, "OUTPUT": true, "FORWARD": true}
)

// SplitShellTokens splits a rule string using POSIX-like single/double quote rules (matching shlex.split).
func SplitShellTokens(s string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			inToken = true
			escaped = false
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			} else if ch == '\\' && i+1 < len(s) && strings.ContainsRune(`\"$`, rune(s[i+1])) {
				escaped = true
			} else {
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}

		switch ch {
		case '\\':
			escaped = true
			inToken = true
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case ' ', '\t', '\r', '\n':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}

	if escaped || inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote or escape in shell tokens")
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

// ExtractIptablesDeleteArgs converts matching `-A ...` rules from iptables-save output into `[iptBin, "-D", ...]` argvs.
func ExtractIptablesDeleteArgs(saveStdout, iptBin, tag string, prefixes []string) [][]string {
	var cmds [][]string
	for _, rawLine := range strings.Split(strings.ReplaceAll(saveStdout, "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(s, "-A ") {
			continue
		}
		matched := tag != "" && strings.Contains(s, tag)
		if !matched && len(prefixes) > 0 {
			for _, pfx := range prefixes {
				if pfx != "" && strings.Contains(s, pfx) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		tokens, err := SplitShellTokens(s)
		if err != nil || len(tokens) < 3 || tokens[0] != "-A" || !allowedFirewallChain[tokens[1]] {
			continue
		}
		argv := make([]string, 0, len(tokens)+1)
		argv = append(argv, iptBin, "-D")
		argv = append(argv, tokens[1:]...)
		cmds = append(cmds, argv)
	}
	return cmds
}

// ExtractRouterBlockedIPs parses `iptables -S` and `nft list table inet fw4` output into ip -> []ruleLines.
func ExtractRouterBlockedIPs(stdout string) map[string][]string {
	detected := make(map[string][]string)
	for _, rawLine := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(rawLine)
		if s == "" {
			continue
		}
		ip := ""
		if strings.Contains(s, "ROUTER-IPS-BLOCK") {
			if strings.Contains(s, "-j DROP") {
				if m := routerBlockIptSrcRe.FindStringSubmatch(s); len(m) >= 2 {
					ip = m[1]
				}
			} else if strings.Contains(s, "drop") && strings.Contains(s, "saddr") {
				if m := routerBlockNftSrcRe.FindStringSubmatch(s); len(m) >= 2 {
					ip = m[1]
				}
			}
		} else if !strings.Contains(s, "comment") {
			if m := routerBareIptDropRe.FindStringSubmatch(s); len(m) >= 2 {
				ip = m[1]
			} else if m := routerBareNftDropRe.FindStringSubmatch(s); len(m) >= 2 {
				ip = m[1]
			}
		}
		if ip != "" {
			detected[ip] = append(detected[ip], s)
		}
	}
	return detected
}

// ValidateIPNoZone validates and canonicalizes an IPv4/IPv6 literal, rejecting scope IDs (%), CIDRs, or spaces.
func ValidateIPNoZone(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "%/ \t\r\n") {
		return "", fmt.Errorf("invalid IP literal: %q", raw)
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return "", fmt.Errorf("invalid IP literal: %q", raw)
	}
	return ip.String(), nil
}

// ValidateIPOrPortRule validates IP, IP:port, [IPv6]:port, or IP:* rules and returns normalized notation.
func ValidateIPOrPortRule(rawRule string) (string, error) {
	val := strings.TrimSpace(rawRule)
	if val == "" || strings.ContainsAny(val, " \t\r\n") {
		return "", fmt.Errorf("invalid IP/port rule: %q", rawRule)
	}
	hostPart := val
	hasPort := false
	portPart := ""

	if strings.HasPrefix(val, "[") {
		endIdx := strings.Index(val, "]")
		if endIdx == -1 {
			return "", fmt.Errorf("unclosed bracket in IPv6 rule: %q", rawRule)
		}
		hostPart = val[1:endIdx]
		rest := val[endIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", fmt.Errorf("invalid suffix after IPv6 bracket: %q", rawRule)
			}
			hasPort = true
			portPart = rest[1:]
		}
	} else if strings.Count(val, ":") == 1 {
		idx := strings.Index(val, ":")
		hostPart = val[:idx]
		portPart = val[idx+1:]
		hasPort = true
	}

	normIP, err := ValidateIPNoZone(hostPart)
	if err != nil {
		return "", err
	}
	if !hasPort {
		return normIP, nil
	}

	normPort := ""
	if portPart == "*" {
		normPort = "*"
	} else {
		pInt, err := strconv.Atoi(portPart)
		if err != nil || pInt < 1 || pInt > 65535 {
			return "", fmt.Errorf("invalid port value: %q", portPart)
		}
		normPort = strconv.Itoa(pInt)
	}

	if strings.Contains(normIP, ":") {
		return fmt.Sprintf("[%s]:%s", normIP, normPort), nil
	}
	return fmt.Sprintf("%s:%s", normIP, normPort), nil
}
