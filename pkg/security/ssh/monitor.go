package ssh

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/events"
	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// JournalLogger defines the interface for recording SSH events into the threat journal.
type JournalLogger interface {
	LogIncident(
		eventType string,
		category string,
		clientID string,
		aliases []string,
		score int,
		status string,
		target string,
		reason string,
		actionTaken string,
	) error
}

// SSHMonitor manages real-time tracking of SSH logins, logouts, and brute-force attempts.
type SSHMonitor struct {
	mu             sync.RWMutex
	activeSessions map[int]*SSHSession    // Keyed by SSHD PID (unscoped compat)
	scopedSessions map[string]*SSHSession // Keyed by "scope|pid"
	recentCloses   map[string]time.Time   // Deduplication cache -> timestamp
	recentSudo     map[string]time.Time   // Sudo deduplication cache -> timestamp
	failedAttempts map[string]int         // IP (or scope|IP) -> failed attempts count
	eventBus       *events.EventBus
	journal        JournalLogger
	onEventHooks   []func(event SSHEvent)
}

var defaultSSHMonitor = NewSSHMonitor(nil)

// GetDefaultSSHMonitor returns the process-wide default SSHMonitor singleton.
func GetDefaultSSHMonitor() *SSHMonitor {
	return defaultSSHMonitor
}

// NewSSHMonitor creates a new SSH activity monitor.
func NewSSHMonitor(journal JournalLogger) *SSHMonitor {
	return &SSHMonitor{
		activeSessions: make(map[int]*SSHSession),
		scopedSessions: make(map[string]*SSHSession),
		recentCloses:   make(map[string]time.Time),
		recentSudo:     make(map[string]time.Time),
		failedAttempts: make(map[string]int),
		eventBus:       events.GetGlobalBus(),
		journal:        journal,
		onEventHooks:   make([]func(event SSHEvent), 0),
	}
}

// OnEvent registers a listener for SSH events.
func (m *SSHMonitor) OnEvent(fn func(event SSHEvent)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onEventHooks = append(m.onEventHooks, fn)
}

// ProcessLogLine processes a single log line from auth.log / secure / journalctl.
func (m *SSHMonitor) ProcessLogLine(line string) (*SSHEvent, bool) {
	ev, accepted := m.ProcessScopedLineDetailed("", line)
	if !accepted || ev == nil {
		return nil, false
	}
	return ev, true
}

// ResetScope clears cached session, dedup, and attempt state for a given node scope (or all scopes if empty).
func (m *SSHMonitor) ResetScope(scope string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if scope == "" {
		m.activeSessions = make(map[int]*SSHSession)
		m.scopedSessions = make(map[string]*SSHSession)
		m.recentCloses = make(map[string]time.Time)
		m.recentSudo = make(map[string]time.Time)
		m.failedAttempts = make(map[string]int)
		return
	}
	prefix := scope + "|"
	for k := range m.scopedSessions {
		if strings.HasPrefix(k, prefix) {
			delete(m.scopedSessions, k)
		}
	}
	for k := range m.recentCloses {
		if strings.HasPrefix(k, prefix) {
			delete(m.recentCloses, k)
		}
	}
	for k := range m.recentSudo {
		if strings.HasPrefix(k, prefix) {
			delete(m.recentSudo, k)
		}
	}
	for k := range m.failedAttempts {
		if strings.HasPrefix(k, prefix) {
			delete(m.failedAttempts, k)
		}
	}
}

// ProcessScopedLineDetailed processes a single log line within a host/container scope, returning the event even when IsDuplicate is true.
func (m *SSHMonitor) ProcessScopedLineDetailed(scope, line string) (*SSHEvent, bool) {
	event, ok := ParseAuthLine(line)
	if !ok || event == nil {
		return nil, false
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	scopePrefix := ""
	if scope != "" {
		scopePrefix = scope + "|"
	}

	switch event.Type {
	case EventSSHLogin:
		// Register active session
		sess := &SSHSession{
			PID:            event.PID,
			User:           event.User,
			SourceIP:       event.SourceIP,
			Port:           event.Port,
			AuthMethod:     event.AuthMethod,
			KeyFingerprint: event.KeyFingerprint,
			LoginTime:      now,
		}
		if event.PID > 0 {
			if scope == "" {
				m.activeSessions[event.PID] = sess
			} else {
				m.scopedSessions[fmt.Sprintf("%s%d", scopePrefix, event.PID)] = sess
			}
		}
		// Reset failed attempts for this IP on success
		delete(m.failedAttempts, scopePrefix+event.SourceIP)

		// Record in journal
		if m.journal != nil {
			_ = m.journal.LogIncident(
				"SSH_LOGIN",
				"AUTH_AUDIT",
				event.User,
				[]string{event.SourceIP, event.KeyFingerprint},
				0,
				"CLEAN",
				fmt.Sprintf("sshd[%d]", event.PID),
				fmt.Sprintf("SSH login via %s from %s:%d", event.AuthMethod, event.SourceIP, event.Port),
				"AUTHORIZED",
			)
		}

	case EventSSHLogout:
		candidateKeys := make([]string, 0, 4)
		if event.PID > 0 {
			candidateKeys = append(candidateKeys, fmt.Sprintf("%spid:%d", scopePrefix, event.PID))
			candidateKeys = append(candidateKeys, fmt.Sprintf("%s%d:%s", scopePrefix, event.PID, event.User))
		}
		if event.User != "" && event.User != "root" {
			candidateKeys = append(candidateKeys, fmt.Sprintf("%suser:%s", scopePrefix, event.User))
		}
		if event.SourceIP != "" {
			candidateKeys = append(candidateKeys, fmt.Sprintf("%sip:%s", scopePrefix, event.SourceIP))
		}
		for _, k := range candidateKeys {
			if lastClose, exists := m.recentCloses[k]; exists && now.Sub(lastClose) < 3*time.Second {
				event.IsDuplicate = true
				return event, false
			}
		}
		for _, k := range candidateKeys {
			m.recentCloses[k] = now
		}

		// Calculate session duration if session was tracked
		var sess *SSHSession
		var exists bool
		sessKey := fmt.Sprintf("%s%d", scopePrefix, event.PID)
		if scope == "" {
			sess, exists = m.activeSessions[event.PID]
			if exists {
				delete(m.activeSessions, event.PID)
			}
		} else {
			sess, exists = m.scopedSessions[sessKey]
			if exists {
				delete(m.scopedSessions, sessKey)
			}
		}
		if exists && sess != nil {
			dur := now.Sub(sess.LoginTime)
			event.DurationSec = int64(dur.Seconds())
			event.Duration = formatDuration(dur)
			if event.SourceIP == "" {
				event.SourceIP = sess.SourceIP
			}
			if event.User == "" {
				event.User = sess.User
			}
		}

		// Record in journal
		if m.journal != nil {
			_ = m.journal.LogIncident(
				"SSH_LOGOUT",
				"AUTH_AUDIT",
				event.User,
				[]string{event.SourceIP},
				0,
				"CLEAN",
				fmt.Sprintf("sshd[%d]", event.PID),
				fmt.Sprintf("SSH session closed (duration: %s)", event.Duration),
				"CLOSED",
			)
		}

	case EventSudoExec:
		sudoKey := scopePrefix + "sudo|" + event.RawLine
		if lastTS, exists := m.recentSudo[sudoKey]; exists && now.Sub(lastTS) < 2*time.Second {
			event.IsDuplicate = true
			return event, false
		}
		m.recentSudo[sudoKey] = now
		if len(m.recentSudo) > 1000 {
			for k, tSudo := range m.recentSudo {
				if now.Sub(tSudo) > 10*time.Second {
					delete(m.recentSudo, k)
				}
			}
		}

	case EventSSHFailedAuth:
		failKey := scopePrefix + event.SourceIP
		m.failedAttempts[failKey]++
		count := m.failedAttempts[failKey]
		event.FailedCount = count

		// Record escalation in internal journal if configured
		if count >= 5 && m.journal != nil {
			_ = m.journal.LogIncident(
				"SSH_BRUTE_FORCE",
				"AUTH_ATTACK",
				event.User,
				[]string{event.SourceIP},
				50,
				"SUSPICIOUS",
				fmt.Sprintf("sshd port %d", event.Port),
				fmt.Sprintf("Repeated SSH auth failures (%d attempts) from %s", count, event.SourceIP),
				"FLAGGED",
			)
		}
	}

	// Memory safety: Prune recentCloses if capacity exceeds 1000
	if len(m.recentCloses) > 1000 {
		for k, tClose := range m.recentCloses {
			if now.Sub(tClose) > time.Minute {
				delete(m.recentCloses, k)
			}
		}
	}

	// Memory safety: Prune failedAttempts under high-volume scanning
	if len(m.failedAttempts) > 5000 {
		for ip := range m.failedAttempts {
			delete(m.failedAttempts, ip)
			if len(m.failedAttempts) <= 2500 {
				break
			}
		}
	}

	// Trigger registered event callbacks
	for _, fn := range m.onEventHooks {
		fn(*event)
	}

	return event, true
}

// GetActiveSessions returns snapshots of all currently open SSH sessions.
func (m *SSHMonitor) GetActiveSessions() []SSHSession {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var sessions []SSHSession
	for _, s := range m.activeSessions {
		sessions = append(sessions, *s)
	}
	return sessions
}

// KillSSHSession forcibly terminates a specific SSH session by PID.
func (m *SSHMonitor) KillSSHSession(pid int) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to kill invalid or system PID %d", pid)
	}

	m.mu.Lock()
	delete(m.activeSessions, pid)
	m.mu.Unlock()

	if runtime.GOOS == "windows" {
		cmd := exec.Command("taskkill", "/F", "/PID", strconv.Itoa(pid))
		sysproc.HideWindow(cmd)
		return cmd.Run()
	}
	return exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
}

// DetectAuthLogPath returns standard auth log location on Linux.
func DetectAuthLogPath() string {
	candidates := []string{
		"/var/log/auth.log",
		"/var/log/secure",
		"/var/log/messages",
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second

	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}
