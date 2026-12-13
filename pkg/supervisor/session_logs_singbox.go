package supervisor

import (
	"net"
	"regexp"
	"strings"
)

var (
	singboxConnIDPattern = regexp.MustCompile(`\[(?:conn-)?([0-9]{1,16})\s+[0-9\.]+(?:ms|µs|us|s|ns|m)\]|\[(?:conn-)?([0-9]{5,16})\]`)
	singboxFromPattern   = regexp.MustCompile(`(?:from|client|accepted(?:\s+(?:tcp|udp):?)?)\s*(?:tcp:|udp:)?\[?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[0-9a-fA-F:]{3,39})\]?(?::(\d+))?`)
	singboxUserPattern   = regexp.MustCompile(`(?:inbound/[^:]+|inbound[^:]*):\s*\[([a-zA-Z0-9_.+@-]+)\]|router:\s*match\[\d+\]\s*(?:inbound/[^\s]+\s+)?\[([a-zA-Z0-9_.+@-]+)\]|\[([a-zA-Z0-9_.+@-]+)\]\s+(?:inbound connection|accepted|router|route|match|connection closed)|accepted\s+(?:tcp|udp):?\S*\s+\[([a-zA-Z0-9_.+@-]+)\]|(?:user|email|client|username|auth)[:=\s]+([a-zA-Z0-9_.+@-]+)|\[([a-zA-Z0-9_.+@-]+@[a-zA-Z0-9_.+@-]+)\]`)
)

func isIgnoredTagOrLevel(val string) bool {
	if val == "" {
		return true
	}
	upper := strings.ToUpper(val)
	if upper == "INFO" || upper == "DEBUG" || upper == "WARN" || upper == "WARNING" || upper == "ERROR" || upper == "TRACE" || upper == "FATAL" || upper == "PANIC" {
		return true
	}
	lower := strings.ToLower(val)
	if lower == "direct" || lower == "block" || lower == "dns" || lower == "dns-out" || lower == "mixed-in" || lower == "vless-in" || lower == "ss-in" || lower == "trojan-in" || lower == "hysteria-in" || lower == "tuic-in" {
		return true
	}
	if strings.HasPrefix(lower, "inbound-") && !strings.Contains(lower, "@") {
		return true
	}
	return false
}

func (st *SessionTracker) processSingBoxLine(line string, now int64, nowStr string) {
	if !strings.Contains(line, "inbound connection") && !strings.Contains(line, "accepted") && !strings.Contains(line, "inbound/") && !strings.Contains(line, "router:") {
		return
	}

	// Extract connection ID if present (e.g. [388439065 0ms], [388439065 79ms])
	var connID string
	if m := singboxConnIDPattern.FindStringSubmatch(line); len(m) > 1 {
		for _, g := range m[1:] {
			if g != "" {
				connID = g
				break
			}
		}
	}

	var fromIP, fromPort string
	if m := singboxFromPattern.FindStringSubmatch(line); len(m) > 1 {
		fromIP = parseCleanIP(m[1])
		if len(m) > 2 {
			fromPort = m[2]
		}
	}
	if fromIP == "" && (strings.Contains(line, "inbound connection from") || strings.Contains(line, "accepted")) {
		fromIP = extractAnyNonLoopbackIP(line)
	}

	fullAddr := fromIP
	if fromIP != "" && fromPort != "" {
		fullAddr = net.JoinHostPort(fromIP, fromPort)
	}

	// Stage 1: Handshake with Source IP / Address
	if fromIP != "" && connID != "" {
		st.recordSingBoxConnAddr(connID, fromIP, fullAddr)
	}

	// Stage 2: Authenticated user routing
	var email string
	if m := singboxUserPattern.FindStringSubmatch(line); len(m) > 1 {
		for _, g := range m[1:] {
			if g != "" {
				email = g
				break
			}
		}
	}
	email = strings.Trim(email, "[]'\"")
	if isIgnoredTagOrLevel(email) {
		email = ""
	}

	if email != "" {
		st.recordSingBoxAuthUser(email, connID, fromIP, fullAddr, now, nowStr)
	}
}

func (st *SessionTracker) recordSingBoxConnAddr(connID, fromIP, fullAddr string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.singboxConns == nil {
		st.singboxConns = make(map[string]string)
	}
	st.singboxConns[connID] = fromIP
	if fullAddr != fromIP {
		st.singboxConns[connID+"_addr"] = fullAddr
	}
	if len(st.singboxConns) > 5000 {
		count := 0
		for k := range st.singboxConns {
			delete(st.singboxConns, k)
			count++
			if count >= 2500 {
				break
			}
		}
	}
}

func (st *SessionTracker) recordSingBoxAuthUser(email, connID, fromIP, fullAddr string, now int64, nowStr string) {
	var srcIP, srcAddr string
	if fromIP != "" {
		srcIP = fromIP
		srcAddr = fullAddr
	} else if connID != "" {
		st.mu.RLock()
		srcIP = st.singboxConns[connID]
		srcAddr = st.singboxConns[connID+"_addr"]
		if srcAddr == "" {
			srcAddr = srcIP
		}
		st.mu.RUnlock()
	}

	if srcIP == "" {
		return
	}

	st.registerConnect("sing-box", email, srcIP, now, nowStr)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.singboxAddrUsers == nil {
		st.singboxAddrUsers = make(map[string]string)
	}
	if st.singboxIPUsers == nil {
		st.singboxIPUsers = make(map[string]string)
	}
	if srcAddr != "" {
		st.singboxAddrUsers[srcAddr] = email
	}
	st.singboxIPUsers[srcIP] = email
	st.singboxLastUser = email
	if len(st.singboxAddrUsers) > 5000 {
		cnt := 0
		for k := range st.singboxAddrUsers {
			delete(st.singboxAddrUsers, k)
			cnt++
			if cnt >= 2500 {
				break
			}
		}
	}
	if len(st.singboxIPUsers) > 2000 {
		cnt := 0
		for k := range st.singboxIPUsers {
			delete(st.singboxIPUsers, k)
			cnt++
			if cnt >= 1000 {
				break
			}
		}
	}
}

// ResolveSingBoxUser attempts to identify the client email associated with a Sing-box connection.
func (st *SessionTracker) ResolveSingBoxUser(srcIP, srcPort string) string {
	st.mu.RLock()
	defer st.mu.RUnlock()

	if srcIP != "" && srcPort != "" {
		cleanIP := strings.Trim(srcIP, "[]")
		addr := net.JoinHostPort(cleanIP, srcPort)
		if u, ok := st.singboxAddrUsers[addr]; ok && u != "" {
			return u
		}
		legacyAddr := cleanIP + ":" + srcPort
		if u, ok := st.singboxAddrUsers[legacyAddr]; ok && u != "" {
			return u
		}
	}
	if srcIP != "" {
		cleanIP := strings.Trim(srcIP, "[]")
		if u, ok := st.singboxIPUsers[cleanIP]; ok && u != "" {
			return u
		}
		if u, ok := st.singboxIPUsers[srcIP]; ok && u != "" {
			return u
		}
		return ""
	}

	// Only attribute unmatched/no-IP Sing-box traffic when strictly ONE Sing-box client session is active.
	distinctUsers := make(map[string]bool)
	var singleUser string
	for _, sess := range st.sessions {
		if (sess.Core == "sing-box" || sess.Core == "singbox") && sess.Email != "" {
			distinctUsers[sess.Email] = true
			singleUser = sess.Email
			if len(distinctUsers) > 1 {
				return ""
			}
		}
	}
	if len(distinctUsers) == 1 && singleUser != "" {
		return singleUser
	}
	return ""
}
