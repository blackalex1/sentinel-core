package ssh

import (
	"fmt"
	"testing"
	"time"
)

type mockJournal struct {
	loggedEvents []string
}

func (m *mockJournal) LogIncident(
	eventType string,
	category string,
	clientID string,
	aliases []string,
	score int,
	status string,
	target string,
	reason string,
	actionTaken string,
) error {
	m.loggedEvents = append(m.loggedEvents, eventType+":"+clientID+":"+actionTaken)
	return nil
}

func TestSSHMonitor_Lifecycle(t *testing.T) {
	journal := &mockJournal{}
	monitor := NewSSHMonitor(journal)

	// 1. Test Login
	loginLine := "Aug 16 01:30:00 server sshd[12345]: Accepted publickey for root from 198.51.100.42 port 54321 ssh2: RSA SHA256:abcd1234efgh"
	ev, ok := monitor.ProcessLogLine(loginLine)
	if !ok || ev == nil {
		t.Fatalf("expected login event to be parsed")
	}

	if ev.Type != EventSSHLogin || ev.User != "root" || ev.SourceIP != "198.51.100.42" || ev.PID != 12345 {
		t.Fatalf("unexpected login event fields: %+v", ev)
	}

	if ev.KeyFingerprint != "SHA256:abcd1234efgh" {
		t.Fatalf("expected key fingerprint SHA256:abcd1234efgh, got: %s", ev.KeyFingerprint)
	}

	sessions := monitor.GetActiveSessions()
	if len(sessions) != 1 || sessions[0].PID != 12345 {
		t.Fatalf("expected 1 active session with PID 12345, got: %+v", sessions)
	}

	// 2. Test Logout (Connection Closed)
	time.Sleep(10 * time.Millisecond)
	closeLine := "Aug 16 01:30:05 server sshd[12345]: Connection closed by user root 198.51.100.42 port 54321"
	evClose, okClose := monitor.ProcessLogLine(closeLine)
	if !okClose || evClose == nil {
		t.Fatalf("expected close event to be parsed")
	}

	if evClose.Type != EventSSHLogout || evClose.User != "root" {
		t.Fatalf("unexpected logout event: %+v", evClose)
	}

	sessionsAfter := monitor.GetActiveSessions()
	if len(sessionsAfter) != 0 {
		t.Fatalf("expected 0 active sessions after logout, got %d", len(sessionsAfter))
	}

	// 3. Test Deduplication
	dupLine := "Aug 16 01:30:05 server sshd[12345]: pam_unix(sshd:session): session closed for user root"
	_, okDup := monitor.ProcessLogLine(dupLine)
	if okDup {
		t.Fatalf("expected duplicate close within 3s to be suppressed")
	}
}

func TestSSHParser_FailedAuthAndSudo(t *testing.T) {
	// 1. Failed password
	failLine := "Aug 16 01:31:00 server sshd[9999]: Failed password for invalid user admin from 203.0.113.10 port 44444 ssh2"
	evFail, okFail := ParseAuthLine(failLine)
	if !okFail || evFail.Type != EventSSHFailedAuth || evFail.User != "admin" || evFail.SourceIP != "203.0.113.10" {
		t.Fatalf("expected failed auth for admin, got: %+v", evFail)
	}

	// 2. Sudo execution (classic syslog format)
	sudoLine := "Aug 16 01:32:00 server sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/bin/systemctl restart sing-box"
	evSudo, okSudo := ParseAuthLine(sudoLine)
	if !okSudo || evSudo.Type != EventSudoExec || evSudo.User != "ubuntu" || evSudo.RunAs != "root" || evSudo.Reason != "" {
		t.Fatalf("expected sudo event, got: %+v", evSudo)
	}

	// 3. Sudo execution with [PID] (journalctl format) and without TTY
	sudoPidLine := "Dec 17 21:00:00 vps1 sudo[12345]:  ansible : PWD=/home/ansible ; USER=root ; COMMAND=/usr/bin/apt-get update"
	evSudoPid, okSudoPid := ParseAuthLine(sudoPidLine)
	if !okSudoPid || evSudoPid.Type != EventSudoExec || evSudoPid.User != "ansible" || evSudoPid.RunAs != "root" || evSudoPid.Command != "/usr/bin/apt-get update" {
		t.Fatalf("expected sudo[PID] event, got: %+v", evSudoPid)
	}

	// 4. Sudoedit and denied sudo attempt
	sudoDeniedLine := "Dec 17 21:01:00 vps1 sudo[999]:   mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/su"
	evDenied, okDenied := ParseAuthLine(sudoDeniedLine)
	if !okDenied || evDenied.Type != EventSudoExec || evDenied.User != "mallory" || evDenied.Reason != "user NOT in sudoers" {
		t.Fatalf("expected denied sudo event, got: %+v", evDenied)
	}

	sudoeditLine := "Dec 17 21:02:00 vps1 sudoedit[42]:   alex : TTY=pts/0 ; PWD=/home/alex ; USER=root ; COMMAND=/etc/nginx/nginx.conf"
	evEdit, okEdit := ParseAuthLine(sudoeditLine)
	if !okEdit || evEdit.Type != EventSudoExec || evEdit.User != "alex" || evEdit.Command != "/etc/nginx/nginx.conf" {
		t.Fatalf("expected sudoedit event, got: %+v", evEdit)
	}

	// 5. PAM sudo authentication failure without COMMAND=
	sudoPamLine := "Dec 20 17:00:00 vps1 sudo[1234]: pam_unix(sudo:auth): authentication failure; logname=ubuntu uid=1000 euid=0 tty=/dev/pts/0 ruser=ubuntu rhost=  user=ubuntu"
	evPam, okPam := ParseAuthLine(sudoPamLine)
	if !okPam || evPam.Type != EventSudoExec || evPam.User != "ubuntu" || evPam.Reason != "authentication failure" || evPam.Command != "(PAM authentication)" {
		t.Fatalf("expected PAM sudo auth failure event, got: %+v", evPam)
	}

	// 6. FAILED SU and doas escalation attempts
	suFailLine := "Dec 20 17:01:00 pve1 su[555]: FAILED SU (to root) bob on pts/1"
	evSu, okSu := ParseAuthLine(suFailLine)
	if !okSu || evSu.Type != EventSudoExec || evSu.User != "bob" || evSu.RunAs != "root" || evSu.Reason != "authentication failure" {
		t.Fatalf("expected FAILED SU event, got: %+v", evSu)
	}

	doasLine := "Dec 20 17:02:00 vps1 doas[777]: alice ran command /usr/bin/id as root from /home/alice"
	evDoas, okDoas := ParseAuthLine(doasLine)
	if !okDoas || evDoas.Type != EventSudoExec || evDoas.User != "alice" || evDoas.RunAs != "root" || evDoas.Command != "/usr/bin/id" {
		t.Fatalf("expected doas event, got: %+v", evDoas)
	}
}

func TestSSHMonitor_KillInvalidPID(t *testing.T) {
	monitor := NewSSHMonitor(nil)

	// Refuse killing PID 0, -1, 1
	if err := monitor.KillSSHSession(0); err == nil {
		t.Fatalf("expected error refusing to kill PID 0")
	}
	if err := monitor.KillSSHSession(-1); err == nil {
		t.Fatalf("expected error refusing to kill PID -1")
	}
	if err := monitor.KillSSHSession(1); err == nil {
		t.Fatalf("expected error refusing to kill PID 1 (init)")
	}
}

func TestSSHMonitor_MemoryPruning(t *testing.T) {
	monitor := NewSSHMonitor(nil)

	// Simulate brute-force from 5500 distinct IPs
	for i := 0; i < 5500; i++ {
		fakeIP := fmt.Sprintf("198.51.%d.%d", (i/256)%256, i%256)
		monitor.mu.Lock()
		monitor.failedAttempts[fakeIP] = 1
		monitor.mu.Unlock()
	}

	// Process one more failed auth to trigger pruning check
	line := "Aug 16 01:31:00 server sshd[9999]: Failed password for invalid user admin from 203.0.113.10 port 44444 ssh2"
	monitor.ProcessLogLine(line)

	monitor.mu.Lock()
	count := len(monitor.failedAttempts)
	monitor.mu.Unlock()

	if count > 5000 {
		t.Fatalf("expected failedAttempts to be pruned below 5000, got %d", count)
	}
}

func TestSSHMonitor_ScopedCloseAndSudoDedup(t *testing.T) {
	monitor := NewSSHMonitor(nil)

	sudoLine := "Dec 17 21:00:00 eu-relay-1 sudo[4512]:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/bin/systemctl restart xray"
	ev1, ok1 := monitor.ProcessScopedLineDetailed("vps:198.51.100.50", sudoLine)
	if !ok1 || ev1 == nil || ev1.IsDuplicate {
		t.Fatalf("expected first sudo event to pass, got ok=%v ev=%+v", ok1, ev1)
	}

	// Duplicate in same scope within 2s
	evDup, okDup := monitor.ProcessScopedLineDetailed("vps:198.51.100.50", sudoLine)
	if okDup || evDup == nil || !evDup.IsDuplicate {
		t.Fatalf("expected second sudo event in same scope to be flagged duplicate, got ok=%v ev=%+v", okDup, evDup)
	}

	// Different scope should NOT be suppressed
	evOther, okOther := monitor.ProcessScopedLineDetailed("vps:198.51.100.51", sudoLine)
	if !okOther || evOther == nil || evOther.IsDuplicate {
		t.Fatalf("expected different scope sudo event not to be suppressed, got ok=%v ev=%+v", okOther, evOther)
	}

	// Reset scope clears state cleanly
	monitor.ResetScope("vps:198.51.100.50")
	evAfterReset, okAfterReset := monitor.ProcessScopedLineDetailed("vps:198.51.100.50", sudoLine)
	if !okAfterReset || evAfterReset == nil || evAfterReset.IsDuplicate {
		t.Fatalf("expected event after ResetScope to pass, got ok=%v ev=%+v", okAfterReset, evAfterReset)
	}
}


