package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// CheckXrayStatus checks if the Xray-core process is active.
func CheckXrayStatus() bool {
	return GetProcessManager().IsRunning("xray")
}

func findXrayBinary() string {
	pm := GetProcessManager()
	if p := pm.GetBinaryPath("xray"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	searchPaths := []string{
		"/app/bin/xray", "/app/bin/xray.exe",
		"bin/xray.exe", "bin/xray",
		"backend/bin/xray.exe", "backend/bin/xray",
		"../bin/xray.exe", "../bin/xray",
		"../../bin/xray.exe", "../../bin/xray",
		"/usr/local/bin/xray", "/usr/bin/xray",
	}
	if envBin := os.Getenv("SENTINEL_BIN_DIR"); envBin != "" {
		searchPaths = append([]string{filepath.Join(envBin, "xray.exe"), filepath.Join(envBin, "xray")}, searchPaths...)
	}

	for _, sp := range searchPaths {
		if _, err := os.Stat(sp); err == nil {
			if abs, err := filepath.Abs(sp); err == nil {
				return abs
			}
			return sp
		}
	}
	return "xray"
}

// QueryXrayStats queries Xray-core stats gRPC API via CLI tool.
func QueryXrayStats(statsAddr string) (map[string]ClientTraffic, error) {
	result := make(map[string]ClientTraffic)
	if statsAddr == "" {
		statsAddr = "127.0.0.1:10085"
	}

	if strings.HasPrefix(statsAddr, "-") || strings.ContainsAny(statsAddr, " \t\r\n'\"`;&|$(){}") {
		return result, fmt.Errorf("invalid statsAddr: %q", statsAddr)
	}

	probeConn, dialErr := net.DialTimeout("tcp", statsAddr, 80*time.Millisecond)
	if dialErr != nil {
		return result, dialErr
	}
	_ = probeConn.Close()

	xrayBin := filepath.Clean(findXrayBinary())
	if strings.ContainsAny(xrayBin, "\x00\r\n`|;&$") {
		return result, fmt.Errorf("invalid xray binary: %q", xrayBin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, xrayBin, "api", "statsquery", "--server="+statsAddr)
	sysproc.HideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return result, err
	}

	var data struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}

	if err := json.Unmarshal(out, &data); err != nil {
		return result, err
	}

	for _, item := range data.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) >= 4 {
			metricType := parts[0]
			target := parts[1]
			direction := parts[3]

			if metricType == "user" {
				entry := result[target]
				entry.Email = target
				if direction == "uplink" {
					entry.UpBytes = item.Value
				} else if direction == "downlink" {
					entry.DownBytes = item.Value
				}
				result[target] = entry
			} else if metricType == "outbound" {
				outboundKey := "outbound:" + target
				entry := result[outboundKey]
				entry.Email = outboundKey
				if direction == "uplink" {
					entry.UpBytes = item.Value
				} else if direction == "downlink" {
					entry.DownBytes = item.Value
				}
				result[outboundKey] = entry
			}
		}
	}

	return result, nil
}

// FetchXrayTraffic queries Xray-core stats (via stats API and in-memory log aggregation).
func FetchXrayTraffic(statsAddr string) (map[string]ClientTraffic, error) {
	result := make(map[string]ClientTraffic)

	// 1. Fetch exact bytes from Xray Stats API if available
	if statsAddr == "" {
		statsAddr = "127.0.0.1:10085"
	}
	if stats, err := QueryXrayStats(statsAddr); err == nil {
		for email, t := range stats {
			result[email] = t
		}
	}

	// 2. Scan recent in-memory log buffer for Xray connections & IPs
	lines := defaultBroadcaster.GetHistory("xray", 500)
	if len(lines) == 0 {
		return result, nil
	}

	ipSetByUser := make(map[string]map[string]bool)

	for _, line := range lines {
		if !strings.Contains(line, "accepted") || !strings.Contains(line, "email: ") {
			continue
		}
		// Internal Hysteria -> Xray bridge inbounds (inbound-*-socks) should not create phantom Xray client sessions.
		if strings.Contains(line, "inbound-") && (strings.Contains(line, "-socks ->") || strings.Contains(line, "-socks >>")) {
			continue
		}
		parts := strings.Split(line, "email: ")
		if len(parts) < 2 {
			continue
		}
		email := strings.TrimSpace(parts[1])
		if email == "" {
			continue
		}

		// Extract IP
		var clientIP string
		if idxFrom := strings.Index(line, "from "); idxFrom != -1 {
			sub := line[idxFrom+5:]
			if strings.HasPrefix(sub, "[") {
				if endIdx := strings.Index(sub, "]"); endIdx != -1 {
					clientIP = sub[1:endIdx]
				}
			} else {
				if endIdx := strings.IndexAny(sub, " :\t\r\n"); endIdx != -1 {
					candidate := sub[:endIdx]
					candidate = strings.TrimPrefix(candidate, "tcp:")
					candidate = strings.TrimPrefix(candidate, "udp:")
					clientIP = candidate
				}
			}
		}

		entry := result[email]
		entry.Email = email
		entry.Online = true
		entry.Connections++
		result[email] = entry

		if clientIP != "" {
			if ipSetByUser[email] == nil {
				ipSetByUser[email] = make(map[string]bool)
			}
			ipSetByUser[email][clientIP] = true
		}
	}

	for email, ips := range ipSetByUser {
		entry := result[email]
		for ip := range ips {
			if !slices.Contains(entry.ActiveIPs, ip) {
				entry.ActiveIPs = append(entry.ActiveIPs, ip)
			}
		}
		result[email] = entry
	}

	return result, nil
}

func queryXrayInboundTags(xrayBin, apiAddr string) []string {
	defaults := []string{"vless-in", "vmess-in", "trojan-in", "shadowsocks-in"}
	if strings.HasPrefix(apiAddr, "-") || strings.ContainsAny(apiAddr, " \t\r\n'\"`;&|$(){}") {
		return defaults
	}
	cleanBin := filepath.Clean(xrayBin)
	if cleanBin == "" || strings.ContainsAny(cleanBin, "\x00\r\n`|;&$") {
		return defaults
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, cleanBin, "api", "lsi", "--server="+apiAddr, "--isOnlyTags=true")
	sysproc.HideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return defaults
	}

	var data struct {
		Inbounds []struct {
			Tag string `json:"tag"`
		} `json:"inbounds"`
	}
	var tags []string
	if json.Unmarshal(out, &data) == nil && len(data.Inbounds) > 0 {
		for _, ib := range data.Inbounds {
			if ib.Tag != "" && ib.Tag != "api" {
				tags = append(tags, ib.Tag)
			}
		}
	} else {
		for _, line := range strings.Split(string(out), "\n") {
			t := strings.TrimSpace(strings.Trim(line, `",[]{} `))
			if t != "" && t != "api" && !strings.Contains(t, "{") && !strings.Contains(t, ":") {
				tags = append(tags, t)
			}
		}
	}
	if len(tags) == 0 {
		return defaults
	}
	return tags
}

// KickXrayClient removes the user from Xray inbound via HandlerService API.
func KickXrayClient(apiAddr string, inboundTags []string, email string) error {
	if email == "" {
		return fmt.Errorf("email cannot be empty")
	}
	if apiAddr == "" {
		apiAddr = "127.0.0.1:10085"
	}
	if strings.HasPrefix(apiAddr, "-") || strings.ContainsAny(apiAddr, " \t\r\n'\"`;&|$(){}") {
		return fmt.Errorf("invalid apiAddr: %q", apiAddr)
	}
	if strings.HasPrefix(email, "-") || strings.ContainsAny(email, "\x00\r\n`|;&$") {
		return fmt.Errorf("invalid email for xray api kick")
	}

	xrayBin := findXrayBinary()
	if len(inboundTags) == 0 {
		inboundTags = queryXrayInboundTags(xrayBin, apiAddr)
	}

	var lastErr error
	succeeded := false
	for _, tag := range inboundTags {
		if tag == "" || strings.HasPrefix(tag, "-") || strings.ContainsAny(tag, "\x00\r\n`|;&$") {
			continue
		}
		if err := execXrayAPI(xrayBin, apiAddr, tag, email); err == nil {
			succeeded = true
		} else {
			lastErr = err
		}
	}

	if !succeeded && lastErr != nil {
		return lastErr
	}
	return nil
}

func execXrayAPI(xrayPath, apiAddr, tag, email string) error {
	cleanBin := filepath.Clean(xrayPath)
	if cleanBin == "" || strings.ContainsAny(cleanBin, "\x00\r\n`|;&$") {
		return fmt.Errorf("invalid xray binary: %q", xrayPath)
	}
	if strings.HasPrefix(apiAddr, "-") || strings.ContainsAny(apiAddr, " \t\r\n'\"`;&|$(){}") {
		return fmt.Errorf("invalid apiAddr: %q", apiAddr)
	}
	if tag == "" || email == "" {
		return fmt.Errorf("inbound tag and email are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, cleanBin, "api", "rmu", "--server="+apiAddr, "-tag="+tag, email)
	sysproc.HideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("xray api rmu failed (tag=%s): %w: %s", tag, err, strings.TrimSpace(string(out)))
	}
	return nil
}
