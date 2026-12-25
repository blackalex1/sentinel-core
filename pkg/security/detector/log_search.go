package detector

import (
	"context"
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

type dnsCacheEntry struct {
	ips       map[string]bool
	expiresAt time.Time
}

var (
	domainDNSCacheMu             sync.RWMutex
	domainDNSCache               = make(map[string]dnsCacheEntry)
	domainDNSCacheTTL            = 5 * time.Minute
	maxDomainCandidatesPerSearch = 16
	// lookupDomainIPs resolves a hostname to IP strings; tests may override it.
	lookupDomainIPs = func(host string) []string {
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil
		}
		out := make([]string, 0, len(addrs))
		for _, a := range addrs {
			if a.IP != nil {
				out = append(out, a.IP.String())
			}
		}
		return out
	}
)

func normalizeIPLiteral(raw string) string {
	trimmed := strings.TrimSpace(strings.Trim(raw, "[]"))
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.String()
	}
	return ""
}

func hostsMatchIP(host, cleanDstIP string) bool {
	trimmedHost := strings.Trim(strings.TrimSpace(host), "[]")
	if trimmedHost == cleanDstIP {
		return true
	}
	normHost := normalizeIPLiteral(trimmedHost)
	normTarget := normalizeIPLiteral(cleanDstIP)
	return normHost != "" && normTarget != "" && normHost == normTarget
}

func isDomainHost(host string) bool {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if trimmed == "" || net.ParseIP(trimmed) != nil {
		return false
	}
	return !strings.ContainsAny(trimmed, " \t/\\:")
}

func domainResolvesToIP(host, cleanTargetIP string) bool {
	normTarget := normalizeIPLiteral(cleanTargetIP)
	if normTarget == "" {
		return false
	}
	key := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if key == "" {
		return false
	}

	now := time.Now()
	domainDNSCacheMu.RLock()
	entry, ok := domainDNSCache[key]
	domainDNSCacheMu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.ips[normTarget]
	}

	resolved := lookupDomainIPs(key)
	ipSet := make(map[string]bool, len(resolved))
	for _, r := range resolved {
		if norm := normalizeIPLiteral(r); norm != "" {
			ipSet[norm] = true
		}
	}

	ttl := domainDNSCacheTTL
	if len(ipSet) == 0 {
		ttl = 15 * time.Second
	}
	domainDNSCacheMu.Lock()
	if len(domainDNSCache) > 1024 {
		domainDNSCache = make(map[string]dnsCacheEntry)
	}
	domainDNSCache[key] = dnsCacheEntry{ips: ipSet, expiresAt: now.Add(ttl)}
	domainDNSCacheMu.Unlock()

	return ipSet[normTarget]
}

func resetDomainDNSCache() {
	domainDNSCacheMu.Lock()
	domainDNSCache = make(map[string]dnsCacheEntry)
	domainDNSCacheMu.Unlock()
}

var (
	// xrayTimeRegex optionally captures a leading +HHMM timezone offset (sing-box format: "+0300 2026-08-31 14:10:09").
	xrayTimeRegex     = regexp.MustCompile(`([+-]\d{4})\s+(\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2})|(\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2})`)
	hyTimeJSONRegex   = regexp.MustCompile(`\{.*"time"\s*:\s*"([^"]+)".*\}`)
	hyTimeISO8601     = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)`)
	hyTimeNoYear      = regexp.MustCompile(`\b(\d{2}-\d{2}T\d{2}:\d{2}:\d{2})`)

	hyIDJSONRegex     = regexp.MustCompile(`"id"\s*:\s*"([^"]+)"`)
	hyAuthJSONRegex   = regexp.MustCompile(`"auth"\s*:\s*"([^"]+)"`)
	hyAuthTextRegex   = regexp.MustCompile(`auth\s*=\s*([^\s,}]+)`)
	hyConnTextRegex   = regexp.MustCompile(`connection:\s*([^\s(]+)`)
	hyEmailRegex      = regexp.MustCompile(`[\w\.-]+@[\w\.-]+\.\w+`)
	hyDestHostRegex   = regexp.MustCompile(`->\s*(\[[a-fA-F0-9:]+\]|[^:\s]+):(\d+)`)
	hyClientConnRegex = regexp.MustCompile(`client connected:?(?:\s*auth=[^,]+,)?\s*(\[[a-fA-F0-9:]+\]|[^:\s,]+:\d+|\S+)`)
	hyConnIPRegex     = regexp.MustCompile(`connection:\s*[^\s(]+\s*\(([^)]+)\)`)

	sbInboundTagRegex = regexp.MustCompile(`(?:inbound/[^:]+|inbound[^:]*):\s*\[([a-zA-Z0-9_\.\-]+)\]\s+inbound connection to`)
	sbBracketUser     = regexp.MustCompile(`\[([a-zA-Z0-9_\.\-]+)\]\s+inbound connection to`)
	sbRouterMatchRegex = regexp.MustCompile(`router:\s*match\[\d+\]\s*(?:inbound/[^\s]+\s+)?\[([a-zA-Z0-9_\.\-]+)\]`)
	sbAcceptedRegex   = regexp.MustCompile(`accepted\s+(?:tcp|udp):?\S*\s+\[([a-zA-Z0-9_\.\-]+)\]`)
	xrayEmailRegex    = regexp.MustCompile(`email:\s*(\S+)`)
	xrayAcceptedRegex = regexp.MustCompile(`accepted\s+(?:tcp|udp):\S+\s+\[[^\]]+\]\s+([a-zA-Z0-9_\.\-]+)`)
	xrayUserTagRegex  = regexp.MustCompile(`(?:user|username|clientUser|auth_user):\s*([^\s,\]]+)`)
	xrayJSONUserRegex = regexp.MustCompile(`"(?:user|username|id|email|auth)"\s*:\s*"([^"]+)"`)
	sbConnUserRegex   = regexp.MustCompile(`inbound connection\s+.*?\s+\[([a-zA-Z0-9_\.\-]+)\]`)
	sbEndUserRegex    = regexp.MustCompile(`\[([a-zA-Z0-9_\.\-]+@[a-zA-Z0-9_\.\-]+|[a-zA-Z0-9_\.\-]+)\]\s*$`)
	genericEmailRegex = regexp.MustCompile(`([a-zA-Z0-9_\.\-]+@[a-zA-Z0-9_\.\-]+)`)

	xrayIPAcceptedRegex = regexp.MustCompile(`(?:\[)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)(?:\])?:\d+\s+(?:accepted|inbound connection)`)
	xrayIPFromRegex     = regexp.MustCompile(`from\s+(?:\[)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)(?:\])?`)
	xrayTagMatchRegex   = regexp.MustCompile(`(?:accepted|connection)\s+(?:tcp|udp):\S+\s+\[([^\]]+)\]`)
	sbInboundTagFromPrefix = regexp.MustCompile(`inbound/[a-zA-Z0-9_\.\-]+\[([a-zA-Z0-9_\.\-]+)\]`)
	sbInboundConnTag    = regexp.MustCompile(`\[([^\]]+)\]\s+inbound connection`)
	xrayDestMatchRegex  = regexp.MustCompile(`(?:accepted|connection)\s+(?:tcp|udp):(\[[^\]]+\]|[^:]+):`)

	// sing-box two-line format: connID links "inbound connection from IP" and "[user] inbound connection to DST".
	// sbConnIDLineRegex extracts the connID from any timed log line: [338227781 79ms].
	sbConnIDLineRegex = regexp.MustCompile(`\[(\d+)\s+[\d.]+(?:ms|µs|us|s|ns|m)\]`)
	// sbFromIPLineRegex extracts (connID, clientIP) from "inbound connection from IP:PORT" lines.
	sbFromIPLineRegex = regexp.MustCompile(`\[(\d+)\s+[\d.]+(?:ms|µs|us|s|ns|m)\]\s+\S+:\s+inbound connection from\s+(?:\[)?([a-fA-F0-9:.]+)(?:\])?:\d+`)
)

// containsPortToken checks if portToken (e.g. ":22") appears on a non-digit boundary,
// so ":22" does not falsely match ":2222".
func containsPortToken(line, portToken string) bool {
	if portToken == "" {
		return true
	}
	searchFrom := 0
	for {
		idx := strings.Index(line[searchFrom:], portToken)
		if idx < 0 {
			return false
		}
		end := searchFrom + idx + len(portToken)
		if end == len(line) || line[end] < '0' || line[end] > '9' {
			return true
		}
		searchFrom += idx + 1
	}
}

// containsIPToken checks if cleanIP appears on IP token boundaries so e.g. "10.0.0.1"
// does not falsely match "10.0.0.10" or "110.0.0.1".
func containsIPToken(line, cleanIP string) bool {
	if cleanIP == "" {
		return true
	}
	isIPChar := func(b byte) bool {
		return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == '.' || b == ':'
	}
	// Special care: colon immediately before/after IP (like IP:port or IPv6) can be a separator for IPv4.
	isIPv4 := strings.Contains(cleanIP, ".") && !strings.Contains(cleanIP, ":")
	searchFrom := 0
	for {
		idx := strings.Index(line[searchFrom:], cleanIP)
		if idx < 0 {
			return false
		}
		start := searchFrom + idx
		end := start + len(cleanIP)
		leftOK := start == 0 || (isIPv4 && line[start-1] == ':') || !isIPChar(line[start-1])
		rightOK := end == len(line) || (isIPv4 && line[end] == ':') || !isIPChar(line[end])
		if leftOK && rightOK {
			return true
		}
		searchFrom = start + 1
	}
}

// ParseXrayTimestamp extracts a time.Time from an Xray/Sing-box log line.
// Handles the sing-box format with timezone prefix: "+0000 2026-08-31 11:33:20"
// as well as plain Xray format: "2026/08/31 11:33:20".
// The returned time is always in UTC.
func ParseXrayTimestamp(line string) *time.Time {
	m := xrayTimeRegex.FindStringSubmatch(line)
	if len(m) < 2 {
		return nil
	}

	var tzOffset, dateStr string
	// xrayTimeRegex has 3 groups: (tzOffset) (dateWithTZ) | (dateNoTZ)
	if m[1] != "" {
		// Groups 1+2: timezone offset + date string
		tzOffset = m[1]
		dateStr = m[2]
	} else {
		// Group 3: plain date without timezone prefix (Xray format)
		dateStr = m[3]
	}
	if dateStr == "" {
		return nil
	}

	normalized := strings.ReplaceAll(dateStr, "/", "-")
	normalized = strings.ReplaceAll(normalized, "T", " ")

	if tzOffset != "" && len(tzOffset) == 5 {
		// sing-box: explicit offset present — parse naive, then shift to UTC.
		// "+0300 14:10:09" → UTC 11:10:09 ; "+0000 11:10:09" → UTC 11:10:09
		t, err := time.Parse("2006-01-02 15:04:05", normalized)
		if err != nil {
			return nil
		}
		sign := 1
		if tzOffset[0] == '-' {
			sign = -1
		}
		hh := int(tzOffset[1]-'0')*10 + int(tzOffset[2]-'0')
		mm := int(tzOffset[3]-'0')*10 + int(tzOffset[4]-'0')
		offsetSec := sign * (hh*3600 + mm*60)
		utc := t.Add(-time.Duration(offsetSec) * time.Second).UTC()
		return &utc
	}

	// No offset — Xray writes in server local time without prefix.
	// Parse as local time so the result converts correctly to real UTC.
	t, err := time.ParseInLocation("2006-01-02 15:04:05", normalized, time.Local)
	if err != nil {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// checkAge returns true if the log timestamp is within maxAgeSec seconds of now.
func checkAge(logTime *time.Time, maxAgeSec int) bool {
	if logTime == nil || maxAgeSec <= 0 {
		return true
	}
	diff := time.Since(*logTime)
	if diff < 0 {
		diff = -diff
	}
	if diff <= time.Duration(maxAgeSec)*time.Second {
		return true
	}

	// Fallback for timezone differences (e.g. log wrote local time formatted with Z or UTC vs Local)
	locTime := time.Date(logTime.Year(), logTime.Month(), logTime.Day(), logTime.Hour(), logTime.Minute(), logTime.Second(), 0, time.Local)
	diffLoc := time.Since(locTime)
	if diffLoc < 0 {
		diffLoc = -diffLoc
	}
	return diffLoc <= time.Duration(maxAgeSec)*time.Second
}


func parseHysteriaTimeString(raw string) *time.Time {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if t, err := time.Parse(layout, clean); err == nil {
			utc := t.UTC()
			return &utc
		}
	}
	for _, layout := range []string{
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	} {
		if t, err := time.ParseInLocation(layout, clean, time.Local); err == nil {
			utc := t.UTC()
			return &utc
		}
	}
	return nil
}

// ParseHysteriaTimestamp extracts a time.Time from a Hysteria 2 log line.
func ParseHysteriaTimestamp(line string) *time.Time {
	clean := strings.TrimSpace(line)
	// 1. JSON substring with "time" field
	if m := hyTimeJSONRegex.FindStringSubmatch(clean); len(m) >= 2 {
		if t := parseHysteriaTimeString(m[1]); t != nil {
			return t
		}
	}

	if strings.HasPrefix(clean, "{") {
		var obj struct {
			Time string `json:"time"`
		}
		if err := json.Unmarshal([]byte(clean), &obj); err == nil && obj.Time != "" {
			if t := parseHysteriaTimeString(obj.Time); t != nil {
				return t
			}
		}
	}

	// 2. ISO8601 / RFC3339 text format (with optional subseconds and timezone offset)
	if m := hyTimeISO8601.FindStringSubmatch(clean); len(m) >= 2 {
		if t := parseHysteriaTimeString(m[1]); t != nil {
			return t
		}
	}

	// 3. No year format (e.g. 06-16T15:17:37)
	if m := hyTimeNoYear.FindStringSubmatch(clean); len(m) >= 2 {
		curYear := strconv.Itoa(time.Now().Year())
		fullStr := curYear + "-" + m[1]
		if t, err := time.ParseInLocation("2006-01-02T15:04:05", fullStr, time.Local); err == nil {
			utc := t.UTC()
			return &utc
		}
	}

	return nil
}

// FindEmailInHysteriaLog searches Hysteria 2 log lines for the user ID associated with a target IP:port.
func FindEmailInHysteriaLog(lines []string, dstIP string, dstPort int, maxAgeSec int) string {
	dstPortStr := ":" + strconv.Itoa(dstPort)

	extractEmail := func(line string) string {
		if m := hyIDJSONRegex.FindStringSubmatch(line); len(m) >= 2 {
			return strings.Trim(m[1], "\"'[]")
		}
		if m := hyAuthJSONRegex.FindStringSubmatch(line); len(m) >= 2 {
			return strings.Trim(m[1], "\"'[]")
		}
		if m := hyAuthTextRegex.FindStringSubmatch(line); len(m) >= 2 {
			return strings.Trim(m[1], "\"'[]")
		}
		if m := hyConnTextRegex.FindStringSubmatch(line); len(m) >= 2 {
			return strings.Trim(m[1], "\"'[]")
		}
		if m := hyEmailRegex.FindStringSubmatch(line); len(m) >= 1 {
			return strings.Trim(m[0], "\"'[]")
		}
		return ""
	}

	extractDestEndpoint := func(line string) (string, int) {
		if idx := strings.Index(line, "{"); idx != -1 {
			var obj struct {
				ReqAddr string `json:"reqAddr"`
				Req     string `json:"req"`
			}
			if err := json.Unmarshal([]byte(line[idx:]), &obj); err == nil {
				reqVal := common.FirstNonEmpty(obj.ReqAddr, obj.Req)
				if reqVal != "" {
					if host, portStr, err := net.SplitHostPort(reqVal); err == nil {
						port, _ := strconv.Atoi(portStr)
						return strings.Trim(host, "[]"), port
					}
					return common.CleanIP(reqVal, false), 0
				}
			}
		}
		if m := hyDestHostRegex.FindStringSubmatch(line); len(m) >= 3 {
			port, _ := strconv.Atoi(m[2])
			return strings.Trim(m[1], "[]"), port
		}
		return "", 0
	}

	type domainCandidate struct {
		host  string
		email string
	}
	var domainCandidates []domainCandidate

	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		t := ParseHysteriaTimestamp(line)
		if !checkAge(t, maxAgeSec) {
			continue
		}

		destHost, destPort := extractDestEndpoint(line)
		if destPort > 0 {
			if destPort != dstPort {
				continue
			}
		} else if !containsPortToken(line, dstPortStr) {
			continue
		}

		if dstIP != "" {
			cleanDstIP := strings.Trim(dstIP, "[]")
			if destHost != "" {
				if !hostsMatchIP(destHost, cleanDstIP) {
					if isDomainHost(destHost) {
						if email := extractEmail(line); email != "" {
							domainCandidates = append(domainCandidates, domainCandidate{host: destHost, email: email})
						}
					}
					continue
				}
			} else if !containsIPToken(line, cleanDstIP) {
				continue
			}
		}

		if email := extractEmail(line); email != "" {
			return email
		}
	}

	if dstIP != "" && len(domainCandidates) > 0 {
		cleanDstIP := strings.Trim(dstIP, "[]")
		checkedDomains := make(map[string]bool)
		for _, cand := range domainCandidates {
			key := strings.ToLower(strings.TrimSpace(cand.host))
			if !checkedDomains[key] {
				if len(checkedDomains) >= maxDomainCandidatesPerSearch {
					continue
				}
				checkedDomains[key] = true
			}
			if domainResolvesToIP(cand.host, cleanDstIP) {
				return cand.email
			}
		}
	}

	return ""
}

// FindClientIPForEmailInHysteriaLog searches for the latest client IP used by an email.
func FindClientIPForEmailInHysteriaLog(lines []string, email string, maxAgeSec int) string {
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		t := ParseHysteriaTimestamp(line)
		if !checkAge(t, maxAgeSec) {
			continue
		}

		if idx := strings.Index(line, "{"); idx != -1 {
			var obj struct {
				ID   string `json:"id"`
				Auth string `json:"auth"`
				Addr string `json:"addr"`
			}
			if err := json.Unmarshal([]byte(line[idx:]), &obj); err == nil {
				idVal := common.FirstNonEmpty(obj.ID, obj.Auth)
				if idVal == email && obj.Addr != "" {
					return common.CleanIP(obj.Addr, false)
				}
			}
		}

		if strings.Contains(line, email) {
			if strings.Contains(line, "client connected") {
				if m := hyClientConnRegex.FindStringSubmatch(line); len(m) >= 2 {
					return common.CleanIP(m[1], false)
				}
			}
			if strings.Contains(line, "connection:") {
				if m := hyConnIPRegex.FindStringSubmatch(line); len(m) >= 2 {
					return common.CleanIP(m[1], false)
				}
			}
		}
	}
	return ""
}

// FindEmailAndIPInXrayLog searches Xray and Sing-box log lines for client email, IP, and inbound tag.
func FindEmailAndIPInXrayLog(lines []string, clientIP, dstIP string, dstPort int, maxAgeSec int) (email, ip, inboundTag string) {
	dstPortStr := ":" + strconv.Itoa(dstPort)

	extractInfo := func(line string) (foundEmail, foundIP, foundTag string) {
		if m := xrayEmailRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := sbInboundTagRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := sbBracketUser.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := sbRouterMatchRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := genericEmailRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := xrayAcceptedRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := xrayUserTagRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := xrayJSONUserRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := sbConnUserRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := sbAcceptedRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		} else if m := sbEndUserRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundEmail = m[1]
		}

		if foundEmail == "" {
			return "", "", ""
		}

		foundEmail = strings.Trim(foundEmail, "[]'\"")
		if isIgnoredTagOrLevel(foundEmail) {
			return "", "", ""
		}

		if m := xrayIPAcceptedRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundIP = m[1]
		} else if m := xrayIPFromRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundIP = m[1]
		} else {
			foundIP = clientIP
		}

		if m := sbInboundTagFromPrefix.FindStringSubmatch(line); len(m) >= 2 {
			foundTag = m[1]
		} else if m := xrayTagMatchRegex.FindStringSubmatch(line); len(m) >= 2 {
			foundTag = m[1]
		} else if m := sbInboundConnTag.FindStringSubmatch(line); len(m) >= 2 {
			foundTag = m[1]
		} else {
			foundTag = "proxy"
		}

		return foundEmail, foundIP, foundTag
	}

	extractDestHost := func(line string) string {
		if m := xrayDestMatchRegex.FindStringSubmatch(line); len(m) >= 2 {
			return strings.Trim(m[1], "[]")
		}
		if idx := strings.Index(line, "inbound connection to "); idx != -1 {
			rem := strings.TrimSpace(line[idx+len("inbound connection to "):])
			if strings.HasPrefix(rem, "[") {
				if endBracket := strings.Index(rem, "]"); endBracket != -1 {
					return rem[1:endBracket]
				}
			}
			if parts := strings.Split(rem, ":"); len(parts) >= 2 {
				return strings.Trim(parts[0], "[] \t")
			}
		}
		if m := hyDestHostRegex.FindStringSubmatch(line); len(m) >= 3 {
			return strings.Trim(m[1], "[]")
		}
		return ""
	}

	// Pre-compute connID→clientIP map for sing-box two-line log format.
	connIDToIP := make(map[string]string)
	for _, l := range lines {
		if m := sbFromIPLineRegex.FindStringSubmatch(l); len(m) >= 3 {
			connIDToIP[m[1]] = m[2]
		}
	}

	resolveMatch := func(line string) (string, string, string) {
		e, p, tag := extractInfo(line)
		if e == "" {
			return "", "", ""
		}
		if p == "" || p == clientIP {
			if m := sbConnIDLineRegex.FindStringSubmatch(line); len(m) >= 2 {
				if cachedIP, ok := connIDToIP[m[1]]; ok {
					p = cachedIP
				}
			}
		}
		return e, p, tag
	}

	type xrayDomainCandidate struct {
		host  string
		email string
		ip    string
		tag   string
	}
	var domainCandidates []xrayDomainCandidate

	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		t := ParseXrayTimestamp(line)
		if !checkAge(t, maxAgeSec) {
			continue
		}

		if !containsPortToken(line, dstPortStr) {
			continue
		}

		// Verify clientIP early so domain candidates also respect clientIP filters.
		if clientIP != "" {
			matchClient := containsIPToken(line, strings.Trim(clientIP, "[]"))
			if !matchClient {
				if m := sbConnIDLineRegex.FindStringSubmatch(line); len(m) >= 2 {
					if cachedIP, ok := connIDToIP[m[1]]; ok && cachedIP == clientIP {
						matchClient = true
					}
				}
			}
			if !matchClient {
				continue
			}
		}

		// Verify dstIP strictly if specified; collect recent domain entries as fallback.
		if dstIP != "" {
			destHost := extractDestHost(line)
			cleanDstIP := strings.Trim(dstIP, "[]")
			if destHost != "" {
				if !hostsMatchIP(destHost, cleanDstIP) {
					if isDomainHost(destHost) {
						if e, p, tag := resolveMatch(line); e != "" {
							domainCandidates = append(domainCandidates, xrayDomainCandidate{
								host:  destHost,
								email: e,
								ip:    p,
								tag:   tag,
							})
						}
					}
					continue
				}
			} else if !containsIPToken(line, cleanDstIP) {
				continue
			}
		}

		if e, p, tag := resolveMatch(line); e != "" {
			return e, p, tag
		}
	}

	if dstIP != "" && len(domainCandidates) > 0 {
		cleanDstIP := strings.Trim(dstIP, "[]")
		checkedDomains := make(map[string]bool)
		for _, cand := range domainCandidates {
			key := strings.ToLower(strings.TrimSpace(cand.host))
			if !checkedDomains[key] {
				if len(checkedDomains) >= maxDomainCandidatesPerSearch {
					continue
				}
				checkedDomains[key] = true
			}
			if domainResolvesToIP(cand.host, cleanDstIP) {
				return cand.email, cand.ip, cand.tag
			}
		}
	}

	return "", "", ""
}
