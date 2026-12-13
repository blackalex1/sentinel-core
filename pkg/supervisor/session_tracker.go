package supervisor

import (
	"encoding/json"
	"log"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// SessionInfo represents an active client connection tracked by sentinel-core.
type SessionInfo struct {
	Email       string `json:"email"`
	IP          string `json:"ip"`
	InboundTag  string `json:"inbound_tag,omitempty"`
	Core        string `json:"core"`
	StartedAt   int64  `json:"started_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
	ConnectedAt string `json:"connected_at"`
}

// SessionEvent represents a connect or disconnect event.
type SessionEvent struct {
	ID        string `json:"id"`
	Action    string `json:"action"` // "connect" or "disconnect"
	Core      string `json:"core"`
	Email     string `json:"email"`
	IP        string `json:"ip"`
	Timestamp int64  `json:"timestamp"`
	TimeStr   string `json:"time_str"`
	Duration  string `json:"duration,omitempty"`
}

// SessionTracker coordinates session tracking and log parsing across all VPN cores.
type SessionTracker struct {
	mu               sync.RWMutex
	sessions         map[string]*SessionInfo // key: "core:email:ip"
	singboxConns     map[string]string       // connID -> srcAddr (IP:Port or IP)
	singboxAddrUsers map[string]string       // "srcIP:srcPort" -> email
	singboxIPUsers   map[string]string       // "srcIP" -> email
	singboxLastUser  string
	events           []*SessionEvent
	maxEvents        int
	stopOnce         sync.Once
	stopCh           chan struct{}
	doneCh           chan struct{}
}

var (
	defaultTracker     *SessionTracker
	defaultTrackerOnce sync.Once
	ipCandidatePattern = regexp.MustCompile(`\[?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[0-9a-fA-F:]{3,39})\]?(?::\d+)?`)
	ansiRegex          = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]|\x1b\([a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[0-9]`)
)

// NewSessionTracker creates a SessionTracker with a stoppable background cleanup loop.
func NewSessionTracker() *SessionTracker {
	st := &SessionTracker{
		sessions:         make(map[string]*SessionInfo),
		singboxConns:     make(map[string]string),
		singboxAddrUsers: make(map[string]string),
		singboxIPUsers:   make(map[string]string),
		events:           make([]*SessionEvent, 0, 1000),
		maxEvents:        1000,
		stopCh:           make(chan struct{}),
		doneCh:           make(chan struct{}),
	}
	go st.inactivityCleanerLoop()
	return st
}

// GetSessionTracker returns the global session tracker singleton.
func GetSessionTracker() *SessionTracker {
	defaultTrackerOnce.Do(func() {
		defaultTracker = NewSessionTracker()
	})
	return defaultTracker
}

// Stop gracefully terminates the background inactivity cleanup goroutine and waits for exit.
func (st *SessionTracker) Stop() {
	if st == nil || st.stopCh == nil {
		return
	}
	st.stopOnce.Do(func() {
		close(st.stopCh)
	})
	if st.doneCh != nil {
		<-st.doneCh
	}
}

func extractAnyNonLoopbackIP(line string) string {
	matches := ipCandidatePattern.FindAllStringSubmatch(line, -1)
	for _, m := range matches {
		if len(m) > 1 {
			ipStr := strings.Trim(m[1], "[]")
			if strings.Count(ipStr, ":") < 2 && strings.Count(ipStr, ".") != 3 {
				continue
			}
			ip := net.ParseIP(ipStr)
			if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				return ipStr
			}
		}
	}
	return ""
}

func parseCleanIP(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "'\"()")
	if strings.HasPrefix(raw, "tcp:") || strings.HasPrefix(raw, "udp:") {
		raw = strings.TrimPrefix(strings.TrimPrefix(raw, "tcp:"), "udp:")
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]")
	}
	raw = strings.Trim(raw, "[]")
	if ip := net.ParseIP(raw); ip != nil {
		return raw
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]")
	}
	return raw
}

func stripANSI(str string) string {
	if !strings.Contains(str, "\x1b") {
		return str
	}
	return ansiRegex.ReplaceAllString(str, "")
}

// ProcessLogLine parses a raw log line from a core and updates session tracking.
func (st *SessionTracker) ProcessLogLine(coreName, line string) {
	normCore := normalizeCoreName(coreName)
	cleanLine := stripANSI(line)
	now := time.Now().Unix()
	nowStr := time.Now().Format("2006-01-02 15:04:05")

	switch normCore {
	case "sing-box", "singbox":
		st.processSingBoxLine(cleanLine, now, nowStr)
	case "xray":
		st.processXrayLine(cleanLine, now, nowStr)
	case "hysteria", "hysteria2":
		st.processHysteriaLine(cleanLine, now, nowStr)
	}
}

func (st *SessionTracker) touchSession(core, email, ip string, now int64) {
	normEmail := strings.ToLower(email)
	key := core + ":" + normEmail + ":" + ip
	st.mu.Lock()
	defer st.mu.Unlock()

	if sess, exists := st.sessions[key]; exists {
		sess.LastSeenAt = now
	}
}

func (st *SessionTracker) registerDisconnect(core, email, ip string, now int64, nowStr string) {
	normEmail := strings.ToLower(email)
	key := core + ":" + normEmail + ":" + ip
	st.mu.Lock()
	defer st.mu.Unlock()

	sess, exists := st.sessions[key]
	if !exists {
		for k, s := range st.sessions {
			if s.Core == core && strings.ToLower(s.Email) == normEmail {
				key = k
				sess = s
				exists = true
				break
			}
		}
	}

	if exists {
		durSec := now - sess.StartedAt
		durStr := formatDuration(durSec)
		st.events = append(st.events, &SessionEvent{
			Action:    "disconnect",
			Core:      core,
			Email:     sess.Email,
			IP:        sess.IP,
			Timestamp: now,
			TimeStr:   nowStr,
			Duration:  durStr,
		})
		if len(st.events) > st.maxEvents {
			st.events = st.events[len(st.events)-st.maxEvents:]
		}
		delete(st.sessions, key)
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SESSION_DISCONNECTED", core, sess.Email, sess.IP, durStr))
	}
}

// RegisterExternalConnect allows external callers (e.g. Hysteria HTTP Auth) to register connections.
func (st *SessionTracker) RegisterExternalConnect(core, email, ip string) {
	if email == "" || ip == "" {
		return
	}
	now := time.Now().Unix()
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	st.registerConnect(core, email, parseCleanIP(ip), now, nowStr)
}

func formatDuration(durSec int64) string {
	if durSec <= 0 {
		return i18n.TGlobal("DUR_SEC_ONE")
	}
	if durSec < 60 {
		return i18n.TGlobal("DUR_SEC", durSec)
	}
	if durSec < 3600 {
		mins := durSec / 60
		secs := durSec % 60
		if secs > 0 {
			return i18n.TGlobal("DUR_MIN_SEC", mins, secs)
		}
		return i18n.TGlobal("DUR_MIN", mins)
	}
	hours := durSec / 3600
	mins := (durSec % 3600) / 60
	if mins > 0 {
		return i18n.TGlobal("DUR_HOUR_MIN", hours, mins)
	}
	return i18n.TGlobal("DUR_HOUR", hours)
}

func (st *SessionTracker) registerConnect(core, email, ip string, now int64, nowStr string) {
	normEmail := strings.ToLower(email)
	key := core + ":" + normEmail + ":" + ip
	st.mu.Lock()
	defer st.mu.Unlock()

	sess, exists := st.sessions[key]
	if !exists {
		for oldKey, oldSess := range st.sessions {
			if oldSess.Core == core && strings.ToLower(oldSess.Email) == normEmail && oldSess.IP != ip {
				durSec := now - oldSess.StartedAt
				durStr := formatDuration(durSec)
				st.events = append(st.events, &SessionEvent{
					Action:    "disconnect",
					Core:      oldSess.Core,
					Email:     oldSess.Email,
					IP:        oldSess.IP,
					Timestamp: now,
					TimeStr:   nowStr,
					Duration:  durStr,
				})
				delete(st.sessions, oldKey)
				log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SESSION_DISCONNECTED", oldSess.Core, oldSess.Email, oldSess.IP, durStr))
			}
		}

		st.sessions[key] = &SessionInfo{
			Email:       email,
			IP:          ip,
			Core:        core,
			StartedAt:   now,
			LastSeenAt:  now,
			ConnectedAt: nowStr,
		}
		event := &SessionEvent{
			Action:    "connect",
			Core:      core,
			Email:     email,
			IP:        ip,
			Timestamp: now,
			TimeStr:   nowStr,
		}
		st.events = append(st.events, event)
		if len(st.events) > st.maxEvents {
			st.events = st.events[len(st.events)-st.maxEvents:]
		}
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SESSION_CONNECTED", core, email, ip))
	} else {
		sess.LastSeenAt = now
	}
}

// GetActiveSessions returns a snapshot of all currently active sessions across all cores.
func (st *SessionTracker) GetActiveSessions() []*SessionInfo {
	st.mu.RLock()
	defer st.mu.RUnlock()

	res := make([]*SessionInfo, 0, len(st.sessions))
	for _, s := range st.sessions {
		copySess := *s
		res = append(res, &copySess)
	}
	return res
}

// FindClientByIP searches active sessions for an email associated with the given client IP.
func (st *SessionTracker) FindClientByIP(ip string) string {
	if ip == "" {
		return ""
	}
	cleanIP := parseCleanIP(ip)
	st.mu.RLock()
	defer st.mu.RUnlock()

	for _, s := range st.sessions {
		if s.IP == cleanIP || s.IP == ip || strings.Trim(s.IP, "[]") == strings.Trim(cleanIP, "[]") {
			return s.Email
		}
	}
	return ""
}

// GetOnlineEmails returns a list of distinct active emails currently online.
func (st *SessionTracker) GetOnlineEmails() []string {
	st.mu.RLock()
	defer st.mu.RUnlock()

	emailSet := make(map[string]bool)
	for _, s := range st.sessions {
		if s.Email != "" {
			emailSet[s.Email] = true
		}
	}

	result := make([]string, 0, len(emailSet))
	for e := range emailSet {
		result = append(result, e)
	}
	return result
}

// GetRecentEvents returns the recent connect/disconnect events since a given timestamp in chronological order.
func (st *SessionTracker) GetRecentEvents(sinceTimestamp int64, limit int) []*SessionEvent {
	st.mu.RLock()
	defer st.mu.RUnlock()

	if limit <= 0 || limit > len(st.events) {
		limit = len(st.events)
	}

	res := make([]*SessionEvent, 0, limit)
	startIdx := len(st.events) - limit
	if startIdx < 0 {
		startIdx = 0
	}
	for i := startIdx; i < len(st.events); i++ {
		ev := st.events[i]
		if sinceTimestamp <= 0 || ev.Timestamp >= sinceTimestamp {
			res = append(res, ev)
		}
	}
	return res
}

// Clear resets all active sessions, tracked connections, and event history.
func (st *SessionTracker) Clear() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sessions = make(map[string]*SessionInfo)
	st.singboxConns = make(map[string]string)
	st.singboxAddrUsers = make(map[string]string)
	st.singboxIPUsers = make(map[string]string)
	st.singboxLastUser = ""
	st.events = make([]*SessionEvent, 0, st.maxEvents)
}

func (st *SessionTracker) inactivityCleanerLoop() {
	if st.doneCh != nil {
		defer close(st.doneCh)
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-st.stopCh:
			return
		case <-ticker.C:
			st.sweepInactiveSessions()
		}
	}
}

func (st *SessionTracker) sweepInactiveSessions() {
	now := time.Now().Unix()
	nowStr := time.Now().Format("2006-01-02 15:04:05")

	activeTraffic, err := GetController().GetUnifiedTraffic()
	if err != nil {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SESSION_QUERY_TRAFFIC_ERR", err))
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	if err == nil && activeTraffic != nil {
		for _, sess := range st.sessions {
			normEmail := strings.ToLower(sess.Email)
			for em, ct := range activeTraffic {
				if strings.ToLower(em) == normEmail {
					if ct.Online || ct.Connections > 0 {
						sess.LastSeenAt = now
					}
					break
				}
			}
		}
	}

	for key, sess := range st.sessions {
		if now-sess.LastSeenAt > 180 {
			durSec := now - sess.StartedAt
			durStr := formatDuration(durSec)

			event := &SessionEvent{
				Action:    "disconnect",
				Core:      sess.Core,
				Email:     sess.Email,
				IP:        sess.IP,
				Timestamp: now,
				TimeStr:   nowStr,
				Duration:  durStr,
			}
			st.events = append(st.events, event)
			if len(st.events) > st.maxEvents {
				st.events = st.events[len(st.events)-st.maxEvents:]
			}
			delete(st.sessions, key)
			log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SESSION_DISCONNECTED", sess.Core, sess.Email, sess.IP, durStr))
		}
	}
}

// GetActiveSessionsJSON returns the active sessions formatted as JSON.
func (st *SessionTracker) GetActiveSessionsJSON() string {
	sessions := st.GetActiveSessions()
	data, _ := json.Marshal(sessions)
	return string(data)
}

// GetRecentEventsJSON returns recent events formatted as JSON.
func (st *SessionTracker) GetRecentEventsJSON(since int64, limit int) string {
	events := st.GetRecentEvents(since, limit)
	data, _ := json.Marshal(events)
	return string(data)
}
