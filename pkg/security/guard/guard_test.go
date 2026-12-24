package guard

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestProcessWhitelist(t *testing.T) {
	wl := NewProcessWhitelist([]string{"my_custom_daemon"}, []string{"192.168.1.50"})

	// Self PID protection
	if !wl.IsProcessProtected("random_proc", os.Getpid()) {
		t.Fatalf("expected own PID to be protected")
	}

	// Critical core process names
	if !wl.IsProcessProtected("sentinel-core", 9999) {
		t.Fatalf("expected sentinel-core to be protected")
	}
	if !wl.IsProcessProtected("sing-box", 9999) {
		t.Fatalf("expected sing-box to be protected")
	}
	if !wl.IsProcessProtected("hysteria.exe", 9999) {
		t.Fatalf("expected hysteria.exe to be protected")
	}
	if !wl.IsProcessProtected("/usr/local/bin/xray", 9999) {
		t.Fatalf("expected wrapped xray path to be protected")
	}
	if !wl.IsProcessProtected("my_custom_daemon", 9999) {
		t.Fatalf("expected custom daemon to be protected")
	}

	// Unprotected malware
	if wl.IsProcessProtected("xmrig", 9999) {
		t.Fatalf("expected xmrig to be unprotected")
	}

	// IP checks
	if !wl.IsIPProtected("127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 to be protected")
	}
	if !wl.IsIPProtected("192.168.1.50") {
		t.Fatalf("expected custom IP to be protected")
	}
	if wl.IsIPProtected("198.51.100.1") {
		t.Fatalf("expected external IP to NOT be protected")
	}
}

func TestRateLimiter(t *testing.T) {
	wl := NewProcessWhitelist(nil, nil)
	// RPS = 2, Burst = 3, banThreshold = 3
	rl := NewRateLimiter(true, 2.0, 3, 3, 1, wl)
	defer rl.Stop()

	client := "203.0.113.10"

	// Initial burst of 3 should be allowed
	for i := 0; i < 3; i++ {
		if !rl.Allow(client) {
			t.Fatalf("expected burst request %d to be allowed", i+1)
		}
	}

	// 4th immediate request should be denied
	if rl.Allow(client) {
		t.Fatalf("expected 4th immediate request to exceed rate limit")
	}

	// Whitelisted IP should never be rate limited
	wlIP := "127.0.0.1"
	for i := 0; i < 20; i++ {
		if !rl.Allow(wlIP) {
			t.Fatalf("expected whitelisted IP to never be blocked")
		}
	}
}

func TestSensitivePortScanDetection(t *testing.T) {
	wl := NewProcessWhitelist(nil, nil)
	ports := []int{22, 3389, 8006, 5432, 3306}
	monitor := NewSensitivePortMonitor(true, ports, "block", 3, 5, true, wl)

	attacker := "198.51.100.5"

	// 1. Probe 1 (Port 22) -> Blocked (single port violation)
	blocked, isScan, _ := monitor.CheckPortAccess(attacker, 22)
	if !blocked || isScan {
		t.Fatalf("expected probe 1 to be blocked but not yet flagged as full scan")
	}

	// 2. Probe 2 (Port 3389)
	blocked, isScan, _ = monitor.CheckPortAccess(attacker, 3389)
	if !blocked || isScan {
		t.Fatalf("expected probe 2 to be blocked")
	}

	// 3. Probe 3 (Port 8006) -> Threshold of 3 reached, flagged as port scan and auto-banned
	blocked, isScan, reason := monitor.CheckPortAccess(attacker, 8006)
	if !blocked || !isScan {
		t.Fatalf("expected probe 3 to trigger port scan detection, got isScan=%v", isScan)
	}
	if reason == "" {
		t.Fatalf("expected descriptive scan reason")
	}

	// Normal benign port should now also be blocked due to auto-ban
	blocked, _, _ = monitor.CheckPortAccess(attacker, 80)
	if !blocked {
		t.Fatalf("expected attacker to be banned from all access")
	}
}

func TestGuardCoordination(t *testing.T) {
	g := New(
		true,
		[]int{22, 3389},
		"block",
		3,
		5,
		true,
		10.0,
		10,
		5,
		300,
		nil,
		nil,
	)
	defer g.Stop()

	// Safe traffic
	allowed, _ := g.CheckInbound("192.168.1.100", 8080)
	if !allowed {
		t.Fatalf("expected normal port 8080 traffic to be allowed")
	}

	// Sensitive port traffic
	allowed, reason := g.CheckInbound("192.168.1.100", 22)
	if allowed {
		t.Fatalf("expected SSH port 22 access to be denied")
	}
	if reason == "" {
		t.Fatalf("expected reason for blocking sensitive port")
	}
}

func TestProcessWhitelist_NoSubstringBypass(t *testing.T) {
	wl := NewProcessWhitelist(nil, nil)

	// Malicious binaries with substrings of allowed names must NOT be protected
	dangerous := []string{
		"evil_xray",
		"xray_miner",
		"xray_exploit.exe",
		"malicious_sshd",
		"sshd_backdoor",
		"fake_hysteria.exe",
		"sing-box-stealer",
		"dockerd_rootkit",
	}

	for _, d := range dangerous {
		if wl.IsProcessProtected(d, 9999) {
			t.Fatalf("vulnerability: process %q was falsely whitelisted due to substring match!", d)
		}
	}

	// Legitimate path-wrapped names should still be protected
	legitimate := []string{
		"/usr/bin/xray",
		"/usr/local/bin/sing-box",
		`C:\Program Files\Sentinel\sentinel-core.exe`,
		"/usr/sbin/sshd",
	}
	for _, l := range legitimate {
		if !wl.IsProcessProtected(l, 9999) {
			t.Fatalf("expected legitimate path %q to be protected", l)
		}
	}
}

func TestSensitivePortMonitor_BoundedMemory(t *testing.T) {
	ports := []int{22, 3389}
	monitor := NewSensitivePortMonitor(true, ports, "block", 3, 5, true, nil)

	// Simulate 12,000 distinct IPs probing port 22 in a short burst
	for i := 0; i < 12000; i++ {
		fakeIP := fmt.Sprintf("198.51.%d.%d", (i/256)%256, i%256)
		monitor.CheckPortAccess(fakeIP, 22)
	}

	monitor.mu.Lock()
	probeCount := len(monitor.ipProbes)
	monitor.mu.Unlock()

	// Must be bounded below 11000 due to hard upper bound eviction
	if probeCount > 10500 {
		t.Fatalf("expected ipProbes to be bounded under 10500, got %d", probeCount)
	}
}

func TestAlertThrottleManager_CooldownAndStorm(t *testing.T) {
	mgr := NewAlertThrottleManager()
	fakeNow := time.Unix(1000, 0)
	mgr.nowFunc = func() time.Time { return fakeNow }

	// 1. Storm threshold 3, cooldown 30s, different alertKeys -> 1..3 allowed, 4th triggers storm, 5th suppressed silently
	for i := 1; i <= 5; i++ {
		res := mgr.Evaluate("remote", fmt.Sprintf("k%d", i), "vps1", 30, 30, 3)
		if i <= 3 && !res.Allowed {
			t.Fatalf("event %d should be allowed, got %+v", i, res)
		}
		if i == 4 && (!res.SuppressedByStorm || !res.StormTriggered) {
			t.Fatalf("event 4 should trigger storm summary, got %+v", res)
		}
		if i == 5 && (!res.SuppressedByStorm || res.StormTriggered) {
			t.Fatalf("event 5 should be silently suppressed by storm, got %+v", res)
		}
	}

	// 2. Cooldown on identical alertKey
	r1 := mgr.Evaluate("pve", "same_key", "", 15, 0, 0)
	r2 := mgr.Evaluate("pve", "same_key", "", 15, 0, 0)
	if !r1.Allowed || r2.Allowed || !r2.SuppressedByCooldown {
		t.Fatalf("expected cooldown suppression on second identical key, got r1=%+v r2=%+v", r1, r2)
	}

	fakeNow = fakeNow.Add(16 * time.Second)
	r3 := mgr.Evaluate("pve", "same_key", "", 15, 0, 0)
	if !r3.Allowed {
		t.Fatalf("expected alert to be allowed after cooldown elapsed, got %+v", r3)
	}
}


