package supervisor

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

var (
	hyTCPRegex    = regexp.MustCompile(`\[(?:TCP|UDP)\]\s+(\[[a-fA-F0-9:]+\]|[^:\s]+):\d+\s+->\s+\S+\s+\(user:\s*([^\s\)]+)\)`)
	hyAuthAsRegex = regexp.MustCompile(`(?:client\s+)?authenticated as\s+([^\s(]+)(?:\s+\(?(\[[a-fA-F0-9:]+\]|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[a-fA-F0-9:]{3,39})(?::\d+)?\)?)?`)
)

func (st *SessionTracker) processHysteriaLine(line string, now int64, nowStr string) {
	lowerLine := strings.ToLower(line)

	// 1. JSON format (Hysteria 2 structured logs)
	if idx := strings.Index(line, "{"); idx != -1 {
		var obj struct {
			ID       string `json:"id"`
			Auth     string `json:"auth"`
			User     string `json:"user"`
			Addr     string `json:"addr"`
			ClientIP string `json:"client_ip"`
			Client   string `json:"client"`
		}
		if err := json.Unmarshal([]byte(line[idx:]), &obj); err == nil {
			email := common.FirstNonEmpty(obj.ID, obj.Auth, obj.User)
			addr := common.FirstNonEmpty(obj.Addr, obj.ClientIP, obj.Client)

			if email != "" && addr != "" {
				srcIP := parseCleanIP(addr)
				if srcIP != "" {
					if strings.Contains(lowerLine, "client disconnected") || strings.Contains(lowerLine, "disconnect") {
						st.registerDisconnect("hysteria2", email, srcIP, now, nowStr)
						return
					}
					if strings.Contains(lowerLine, "client connected") || strings.Contains(lowerLine, "authenticated") {
						st.registerConnect("hysteria2", email, srcIP, now, nowStr)
						return
					}
					st.touchSession("hysteria2", email, srcIP, now)
					return
				}
			}
		}
	}

	// 2. [TCP]/[UDP] format: [TCP] 1.2.3.4:5678 -> target:443 (user: alice)
	if m := hyTCPRegex.FindStringSubmatch(line); len(m) >= 3 {
		srcIP := parseCleanIP(m[1])
		email := strings.TrimSpace(m[2])
		if srcIP != "" && email != "" {
			st.registerConnect("hysteria2", email, srcIP, now, nowStr)
			return
		}
	}

	// 3. "authenticated as <email> (<ip>)"
	if m := hyAuthAsRegex.FindStringSubmatch(line); len(m) >= 2 {
		email := strings.TrimSpace(m[1])
		var srcIP string
		if len(m) >= 3 && m[2] != "" {
			srcIP = parseCleanIP(m[2])
		}
		if srcIP == "" {
			parts := strings.Fields(line)
			for _, p := range parts {
				cleanP := strings.Trim(p, "():[],")
				if (strings.Contains(cleanP, ".") || strings.Contains(cleanP, ":")) && !strings.Contains(cleanP, "@") {
					if testIP := parseCleanIP(cleanP); net.ParseIP(testIP) != nil {
						srcIP = testIP
						break
					}
				}
			}
		}
		if email != "" && srcIP != "" {
			if strings.Contains(lowerLine, "disconnect") {
				st.registerDisconnect("hysteria2", email, srcIP, now, nowStr)
			} else {
				st.registerConnect("hysteria2", email, srcIP, now, nowStr)
			}
			return
		}
	}

	// 4. Key=value format (auth_user=..., client_ip=...)
	if strings.Contains(line, "auth_user=") || strings.Contains(line, "auth=") {
		var email, srcIP string
		parts := strings.Fields(line)
		for _, p := range parts {
			if strings.HasPrefix(p, "auth_user=") {
				email = strings.TrimPrefix(p, "auth_user=")
			} else if strings.HasPrefix(p, "auth=") {
				email = strings.TrimPrefix(p, "auth=")
			} else if strings.HasPrefix(p, "client_ip=") || strings.HasPrefix(p, "client=") || strings.HasPrefix(p, "addr=") {
				val := strings.Split(p, "=")[1]
				srcIP = parseCleanIP(val)
			}
		}
		if email != "" && srcIP != "" {
			if strings.Contains(lowerLine, "disconnect") {
				st.registerDisconnect("hysteria2", email, srcIP, now, nowStr)
			} else {
				st.registerConnect("hysteria2", email, srcIP, now, nowStr)
			}
		}
	}
}
