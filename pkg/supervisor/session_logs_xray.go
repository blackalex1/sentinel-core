package supervisor

import (
	"regexp"
	"strings"
)

var (
	xrayAcceptedPattern = regexp.MustCompile(`(?:from\s+)?(?:tcp:|udp:)?(?:\[([0-9a-fA-F:]+)\]|([0-9a-fA-F.:]+))(?::\d+)?\s+accepted`)
	xrayEmailPattern    = regexp.MustCompile(`email:\s+([^\s,\]]+)`)
)

func (st *SessionTracker) processXrayLine(line string, now int64, nowStr string) {
	if !strings.Contains(line, "accepted") || !strings.Contains(line, "email:") {
		return
	}
	// Internal Hysteria -> Xray bridge inbounds (inbound-*-socks) are accounted on Hysteria, not as Xray clients.
	if strings.Contains(line, "inbound-") && (strings.Contains(line, "-socks ->") || strings.Contains(line, "-socks >>")) {
		return
	}

	var srcIP, email string
	if m := xrayAcceptedPattern.FindStringSubmatch(line); len(m) > 1 {
		for _, g := range m[1:] {
			if g != "" {
				srcIP = parseCleanIP(g)
				break
			}
		}
	}
	if m := xrayEmailPattern.FindStringSubmatch(line); len(m) > 1 {
		email = strings.TrimSpace(m[1])
	}

	if srcIP != "" && email != "" {
		st.registerConnect("xray", email, srcIP, now, nowStr)
	}
}
