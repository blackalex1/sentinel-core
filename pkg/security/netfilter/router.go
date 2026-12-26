package netfilter

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/common"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

var (
	routerConntrackSrcRegex   = regexp.MustCompile(`src=([^\s]+)`)
	routerConntrackDstRegex   = regexp.MustCompile(`dst=([^\s]+)`)
	routerConntrackProtoRegex = regexp.MustCompile(`(?i)\b(tcp|udp)\b`)
	routerConntrackSptRegex   = regexp.MustCompile(`sport=(\d+)`)
	routerConntrackDptRegex   = regexp.MustCompile(`dport=(\d+)`)

	routerIptablesSrcRegex   = regexp.MustCompile(`SRC=([^\s]+)`)
	routerIptablesDstRegex   = regexp.MustCompile(`DST=([^\s]+)`)
	routerIptablesProtoRegex = regexp.MustCompile(`PROTO=([^\s]+)`)
	routerIptablesSptRegex   = regexp.MustCompile(`SPT=(\d+)`)
	routerIptablesDptRegex   = regexp.MustCompile(`DPT=(\d+)`)

	// Sensitive ports monitored by default
	defaultSensitivePorts = map[int]bool{
		22:   true, // SSH
		8006: true, // Proxmox VE Web GUI
		2222: true, // Alt SSH / Direct Admin
		3389: true, // RDP
	}

	// Known malware / exploit / worm ports
	dangerousExploitPorts = map[int]string{
		23:   "NF_ROUTER_PORT_23",
		2323: "Mirai Telnet",
		445:  "SMB (EternalBlue / WannaCry)",
		135:  "MS RPC Exploit",
		139:  "NetBIOS Session",
		1433: "MS SQL Brute-Force",
		5555: "ADB Backdoor / Miner",
	}
)

func exploitPortDescription(port int) string {
	val, ok := dangerousExploitPorts[port]
	if !ok {
		return ""
	}
	if strings.HasPrefix(val, "NF_") {
		return i18n.TGlobal(val)
	}
	return val
}

// RouterConnectionRecord stores an individual connection event for behavioral evaluation.
type RouterConnectionRecord struct {
	Timestamp time.Time
	DstHost   string
	DstPort   int
	Proto     string
}

// RouterThreatDetector implements behavioral IDS/IPS analysis in pure Go with zero whitelists.
type RouterThreatDetector struct {
	mu               sync.Mutex
	history          map[string][]RouterConnectionRecord // srcIP -> records
	window           time.Duration                       // default 10 min
	scanLimit        int                                 // default 3 distinct target IPs
	burstLimit1m     int                                 // default 10 connections / min to single target
	burstLimit3m     int                                 // default 15 connections / 3 min to single target
	targetBruteLimit int                                 // default 5 connections in window to the same target IP
	sensitivePorts   map[int]bool                        // dynamic set of sensitive ports
	gatewayIPs       map[string]bool                     // configurable router/gateway IPs
}

func getEnvInt(key string, def int) int {
	if val := os.Getenv(key); val != "" {
		if i, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && i > 0 {
			return i
		}
	}
	return def
}

func getEnvDurationMinutes(key string, defMinutes int) time.Duration {
	mins := getEnvInt(key, defMinutes)
	return time.Duration(mins) * time.Minute
}

func getEnvSensitivePorts(key string, def map[int]bool) map[int]bool {
	res := make(map[int]bool)
	for k, v := range def {
		res[k] = v
	}
	if val := os.Getenv(key); val != "" {
		for _, part := range strings.Split(val, ",") {
			p, err := strconv.Atoi(strings.TrimSpace(part))
			if err == nil && p > 0 && p <= 65535 {
				res[p] = true
			}
		}
	}
	return res
}

var (
	defaultDetectorOnce sync.Once
	defaultDetector     *RouterThreatDetector
)

// GetDefaultRouterThreatDetector returns the singleton in-memory threat detector instance.
func GetDefaultRouterThreatDetector() *RouterThreatDetector {
	defaultDetectorOnce.Do(func() {
		defaultDetector = &RouterThreatDetector{
			history:          make(map[string][]RouterConnectionRecord),
			window:           getEnvDurationMinutes("ROUTER_WINDOW_MINUTES", 10),
			scanLimit:        getEnvInt("ROUTER_SCAN_LIMIT", getEnvInt("ROUTER_MAX_VIOLATIONS", 3)),
			burstLimit1m:     getEnvInt("ROUTER_BURST_LIMIT_1M", 10),
			burstLimit3m:     getEnvInt("ROUTER_BURST_LIMIT_3M", 15),
			targetBruteLimit: getEnvInt("ROUTER_MAX_ATTEMPTS_PER_TARGET", getEnvInt("ROUTER_BURST_LIMIT_TARGET", 5)),
			sensitivePorts:   getEnvSensitivePorts("ROUTER_SENSITIVE_PORTS", defaultSensitivePorts),
			gatewayIPs:       map[string]bool{"192.168.1.1": true, "127.0.0.1": true, "::1": true},
		}
	})
	return defaultDetector
}

// Configure updates the threat detection thresholds, sliding window, and sensitive ports dynamically.
func (d *RouterThreatDetector) Configure(scanLimit, burst1m, burst3m, targetLimit int, window time.Duration, extraPorts []int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if scanLimit > 0 {
		d.scanLimit = scanLimit
	}
	if burst1m > 0 {
		d.burstLimit1m = burst1m
	}
	if burst3m > 0 {
		d.burstLimit3m = burst3m
	}
	if targetLimit > 0 {
		d.targetBruteLimit = targetLimit
	}
	if window > 0 {
		d.window = window
	}
	if len(extraPorts) > 0 {
		if d.sensitivePorts == nil {
			d.sensitivePorts = make(map[int]bool)
			for k, v := range defaultSensitivePorts {
				d.sensitivePorts[k] = v
			}
		}
		for _, p := range extraPorts {
			if p > 0 && p <= 65535 {
				d.sensitivePorts[p] = true
			}
		}
	}
}

// SetSensitivePorts replaces the list of sensitive ports.
func (d *RouterThreatDetector) SetSensitivePorts(ports []int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sensitivePorts = make(map[int]bool)
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			d.sensitivePorts[p] = true
		}
	}
}

// SetGatewayIPs replaces the set of gateway IP addresses recognized as router targets.
func (d *RouterThreatDetector) SetGatewayIPs(ips []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := map[string]bool{"127.0.0.1": true, "::1": true}
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip != "" {
			next[ip] = true
		}
	}
	d.gatewayIPs = next
}

func (d *RouterThreatDetector) isGatewayIP(host string) bool {
	if len(d.gatewayIPs) > 0 {
		return d.gatewayIPs[host]
	}
	return host == "192.168.1.1" || host == "127.0.0.1" || host == "::1"
}

// IsSensitivePort checks whether a port is classified as sensitive.
func (d *RouterThreatDetector) IsSensitivePort(port int) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sensitivePorts != nil && d.sensitivePorts[port] {
		return true
	}
	return defaultSensitivePorts[port]
}

// RouterEvent represents a connection event parsed from router conntrack or iptables logs.
type RouterEvent struct {
	SrcIP         string `json:"src_ip"`
	DstHost       string `json:"dst_host"`
	Proto         string `json:"proto"`
	SrcPort       int    `json:"src_port"`
	DstPort       int    `json:"dst_port"`
	Action        string `json:"action,omitempty"`
	Direction     string `json:"direction,omitempty"`
	Interface     string `json:"interface,omitempty"`
	IsThreat      bool   `json:"is_threat"`
	ShouldAutoBan bool   `json:"should_autoban"`
	ThreatType    string `json:"threat_type,omitempty"` // "exploit_port", "horizontal_scan", "vertical_bruteforce", "gateway_attack", ""
	Reason        string `json:"reason,omitempty"`
	DistinctHosts int    `json:"distinct_hosts,omitempty"`
	BurstRate1m   int    `json:"burst_rate_1m,omitempty"`
	RawLine       string `json:"raw_line,omitempty"`
}

// IsPrivateOrLocalIP checks if an IP string is an RFC 1918 private address or loopback.
func IsPrivateOrLocalIP(ipStr string) bool {
	return common.IsPrivateOrLocalIP(ipStr, common.IPCheckOptions{})
}

// Evaluate performs behavioral analysis on the connection event without relying on static whitelists.
func (d *RouterThreatDetector) Evaluate(ev *RouterEvent) {
	if ev == nil {
		return
	}
	if IsIgnoredBroadcastOrMulticast(ev.DstHost) {
		ev.IsThreat = false
		ev.ShouldAutoBan = false
		return
	}

	// Fast-Path: 99.9% of traffic is normal (ports 80, 443, 53, etc.) and not directed to local gateway
	desc, isExploit := dangerousExploitPorts[ev.DstPort]
	isSensitive := d.IsSensitivePort(ev.DstPort)
	d.mu.Lock()
	defer d.mu.Unlock()
	isGatewayTarget := (d.isGatewayIP(ev.DstHost) || strings.HasPrefix(ev.DstHost, "192.168.")) && (isSensitive || isExploit)

	if !isExploit && !isSensitive && !isGatewayTarget {
		ev.IsThreat = false
		ev.ShouldAutoBan = false
		return
	}

	now := time.Now()
	// Record event
	d.history[ev.SrcIP] = append(d.history[ev.SrcIP], RouterConnectionRecord{
		Timestamp: now,
		DstHost:   ev.DstHost,
		DstPort:   ev.DstPort,
		Proto:     ev.Proto,
	})

	// Prune old entries outside sliding window in-place to avoid GC memory allocations
	cutoff := now.Add(-d.window)
	history := d.history[ev.SrcIP]
	n := 0
	for _, rec := range history {
		if rec.Timestamp.After(cutoff) {
			history[n] = rec
			n++
		}
	}
	history = history[:n]
	if len(history) == 0 {
		delete(d.history, ev.SrcIP)
	} else {
		d.history[ev.SrcIP] = history
	}

	// Periodic cleanup of stale IPs to prevent unbounded memory growth
	if len(d.history) > 1000 {
		for ip, recs := range d.history {
			if len(recs) == 0 || now.Sub(recs[len(recs)-1].Timestamp) > d.window {
				delete(d.history, ip)
			}
		}
	}

	// 1. Check dangerous exploit ports (Telnet, SMB, Mirai, ADB)
	if isExploit {
		exploitCount := 0
		for _, rec := range history {
			if _, ok := dangerousExploitPorts[rec.DstPort]; ok {
				exploitCount++
			}
		}
		ev.IsThreat = true
		ev.ThreatType = "exploit_port"
		descStr := exploitPortDescription(ev.DstPort)
		if descStr == "" {
			descStr = desc
		}
		if exploitCount >= 3 {
			ev.ShouldAutoBan = true
			ev.Reason = i18n.TGlobal("NF_ROUTER_EXPLOIT_ACTIVE", ev.DstPort, descStr)
		} else {
			ev.ShouldAutoBan = false
			ev.Reason = i18n.TGlobal("NF_ROUTER_EXPLOIT_ATTEMPT", ev.DstPort, descStr)
		}
		return
	}

	// 2. Check if destination is the local router / gateway
	if isGatewayTarget {
		gatewayCount := 0
		for _, rec := range history {
			if d.isGatewayIP(rec.DstHost) && (d.sensitivePorts[rec.DstPort] || defaultSensitivePorts[rec.DstPort] || dangerousExploitPorts[rec.DstPort] != "") {
				gatewayCount++
			}
		}
		if gatewayCount >= 3 {
			ev.IsThreat = true
			ev.ShouldAutoBan = true
			ev.ThreatType = "gateway_attack"
			ev.Reason = i18n.TGlobal("NF_ROUTER_GATEWAY_ATTACK", ev.DstPort, ev.Proto)
			return
		}
	}

	// 3. Sensitive port analysis (SSH, RDP, Proxmox VE, Custom Sensitive Ports)
	if isSensitive {
		distinctMap := make(map[string]bool)
		sameTargetTotal := 0
		sameTarget1m := 0
		sameTarget3m := 0
		cutoff1m := now.Add(-1 * time.Minute)
		cutoff3m := now.Add(-3 * time.Minute)

		for _, rec := range history {
			if rec.DstPort == ev.DstPort {
				distinctMap[rec.DstHost] = true
				if rec.DstHost == ev.DstHost {
					sameTargetTotal++
					if rec.Timestamp.After(cutoff1m) {
						sameTarget1m++
					}
					if rec.Timestamp.After(cutoff3m) {
						sameTarget3m++
					}
				}
			}
		}

		ev.DistinctHosts = len(distinctMap)
		ev.BurstRate1m = sameTarget1m

		// Horizontal scan: N+ distinct destination IPs on the SAME sensitive port in window
		if len(distinctMap) >= d.scanLimit {
			ev.IsThreat = true
			ev.ShouldAutoBan = true
			ev.ThreatType = "horizontal_scan"
			ev.Reason = i18n.TGlobal("NF_ROUTER_SCAN", len(distinctMap), ev.DstPort)
			return
		}

		// Vertical brute-force: N+ conns/min or N+ conns/3min to single target
		if sameTarget1m >= d.burstLimit1m {
			ev.IsThreat = true
			ev.ShouldAutoBan = true
			ev.ThreatType = "vertical_bruteforce"
			ev.Reason = i18n.TGlobal("NF_ROUTER_BRUTE_1M", sameTarget1m, ev.DstHost, ev.DstPort)
			return
		}
		if sameTarget3m >= d.burstLimit3m {
			ev.IsThreat = true
			ev.ShouldAutoBan = true
			ev.ThreatType = "vertical_bruteforce"
			ev.Reason = i18n.TGlobal("NF_ROUTER_BRUTE_3M", sameTarget3m, ev.DstHost, ev.DstPort)
			return
		}

		// Per-target brute force limit across the entire sliding window (e.g. 5+ attempts to same target IP)
		if d.targetBruteLimit > 0 && sameTargetTotal >= d.targetBruteLimit {
			ev.IsThreat = true
			ev.ShouldAutoBan = true
			ev.ThreatType = "vertical_bruteforce"
			ev.Reason = i18n.TGlobal("NF_ROUTER_BRUTE_TOTAL", sameTargetTotal, ev.DstHost, ev.DstPort)
			return
		}

		// Single sensitive port access: Flag as threat for alerting/monitoring (so user sees even single connection), but do not autoban
		ev.IsThreat = true
		ev.ShouldAutoBan = false
		ev.ThreatType = "sensitive_port"
		ev.Reason = i18n.TGlobal("NF_ROUTER_SENSITIVE", ev.DstPort, ev.Proto)
		return
	}

	// 4. Normal non-sensitive single-host traffic (80, 443, 53, etc.): Not a threat
	ev.IsThreat = false
	ev.ShouldAutoBan = false
}

func parseRouterThreatLine(line, marker string, srcRe, dstRe, protoRe, sptRe, dptRe *regexp.Regexp) *RouterEvent {
	if !strings.Contains(line, marker) {
		return nil
	}

	srcM := srcRe.FindStringSubmatch(line)
	dstM := dstRe.FindStringSubmatch(line)
	protoM := protoRe.FindStringSubmatch(line)
	sptM := sptRe.FindStringSubmatch(line)
	dptM := dptRe.FindStringSubmatch(line)

	if len(srcM) < 2 || len(dstM) < 2 || len(protoM) < 2 || len(sptM) < 2 || len(dptM) < 2 {
		return nil
	}

	spt, _ := strconv.Atoi(sptM[1])
	dpt, _ := strconv.Atoi(dptM[1])

	ev := &RouterEvent{
		SrcIP:   srcM[1],
		DstHost: dstM[1],
		Proto:   strings.ToUpper(protoM[1]),
		SrcPort: spt,
		DstPort: dpt,
		RawLine: strings.TrimSpace(line),
	}

	GetDefaultRouterThreatDetector().Evaluate(ev)
	return ev
}

// ParseRouterConntrackLine parses a router conntrack event line containing "[NEW]" and performs threat evaluation.
func ParseRouterConntrackLine(line string) *RouterEvent {
	return parseRouterThreatLine(
		line,
		"[NEW]",
		routerConntrackSrcRegex,
		routerConntrackDstRegex,
		routerConntrackProtoRegex,
		routerConntrackSptRegex,
		routerConntrackDptRegex,
	)
}

// ParseRouterIptablesLine parses a router iptables/nftables log line containing "ROUTER-IPS:" and performs threat evaluation.
func ParseRouterIptablesLine(line string) *RouterEvent {
	return parseRouterThreatLine(
		line,
		"ROUTER-IPS:",
		routerIptablesSrcRegex,
		routerIptablesDstRegex,
		routerIptablesProtoRegex,
		routerIptablesSptRegex,
		routerIptablesDptRegex,
	)
}

