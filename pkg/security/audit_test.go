package security

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestUnifiedSecurityEngine_ThresholdBlockMode(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	// Configure Threshold Block Policy with 3 attempts limit
	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeThresholdBlock,
		BlockThreshold: 3,
		ProtectedPorts: []int{22, 445, 3389},
	})

	req := SecurityAuditRequest{
		CallerID:      "test-agent",
		DestinationIP: "198.51.100.22",
		Port:          22,
		Protocol:      "TCP",
		Platform:      "windows",
	}

	// Attempt 1: Threat detected, but NOT blocked yet (alert only)
	v1 := engine.AuditConnection(req)
	if !v1.ThreatDetected || v1.IsBlocked || v1.Action != "ALERT" || v1.AttemptCount != 1 {
		t.Fatalf("expected attempt 1 to ALERT without block, got: %+v", v1)
	}

	// Attempt 2: Threat detected, still ALERT
	v2 := engine.AuditConnection(req)
	if !v2.ThreatDetected || v2.IsBlocked || v2.Action != "ALERT" || v2.AttemptCount != 2 {
		t.Fatalf("expected attempt 2 to ALERT without block, got: %+v", v2)
	}

	// Attempt 3: Threshold reached -> MUST BLOCK!
	v3 := engine.AuditConnection(req)
	if !v3.ThreatDetected || !v3.IsBlocked || v3.Action != "BLOCK" || v3.AttemptCount != 3 {
		t.Fatalf("expected attempt 3 to BLOCK, got: %+v", v3)
	}
}

func TestUnifiedSecurityEngine_StrictBlockMode(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeStrictBlock,
		ProtectedPorts: []int{22, 445},
	})

	req := SecurityAuditRequest{
		CallerID:      "test-agent",
		DestinationIP: "198.51.100.22",
		Port:          22,
		Protocol:      "TCP",
		Platform:      "windows",
	}

	// Strict mode: MUST BLOCK immediately on 1st attempt
	v := engine.AuditConnection(req)
	if !v.ThreatDetected || !v.IsBlocked || v.Action != "BLOCK" {
		t.Fatalf("expected strict mode to block on 1st attempt, got: %+v", v)
	}
}

func TestUnifiedSecurityEngine_AlertOnlyMode(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeAlertOnly,
		ProtectedPorts: []int{22, 445},
	})

	req := SecurityAuditRequest{
		CallerID:      "test-agent",
		DestinationIP: "198.51.100.22",
		Port:          22,
		Protocol:      "TCP",
		Platform:      "windows",
	}

	for i := 1; i <= 5; i++ {
		v := engine.AuditConnection(req)
		if !v.ThreatDetected || v.IsBlocked || v.Action != "ALERT" {
			t.Fatalf("expected alert_only mode to never block, attempt %d got: %+v", i, v)
		}
	}
}

func TestUnifiedSecurityEngine_SSRFProtection(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	v := engine.AuditConnection(SecurityAuditRequest{
		CallerID:        "malicious-app",
		DestinationIP:   "169.254.169.254",
		DestinationHost: "metadata.google.internal",
		Port:            80,
		Protocol:        "TCP",
	})
	if !v.ThreatDetected || !v.IsBlocked || v.ThreatType != ThreatSSRFProbe {
		t.Fatalf("expected SSRF probe to be blocked, got: %+v", v)
	}
}

func TestUnifiedSecurityEngine_SafeTrafficWhitelist(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	// Port 53 DNS
	vDNS := engine.AuditConnection(SecurityAuditRequest{
		CallerID:      "system-resolver",
		DestinationIP: "8.8.8.8",
		Port:          53,
		Protocol:      "UDP",
		AuditPorts:    []int{22, 445, 3389},
	})
	if vDNS.ThreatDetected || vDNS.IsBlocked {
		t.Fatalf("expected safe DNS traffic to pass without threat alert, got: %+v", vDNS)
	}

	// Port 443 HTTPS
	vWeb := engine.AuditConnection(SecurityAuditRequest{
		CallerID:      "chrome",
		DestinationIP: "198.51.100.46",
		Port:          443,
		Protocol:      "TCP",
		AuditPorts:    []int{22, 445, 3389},
	})
	if vWeb.ThreatDetected || vWeb.IsBlocked {
		t.Fatalf("expected safe HTTPS traffic to pass without threat alert, got: %+v", vWeb)
	}
}

func TestUnifiedSecurityEngine_PortScanDetection(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	ports := []int{21, 25, 110, 143, 993, 995}
	var lastV SecurityAuditVerdict
	for _, p := range ports {
		lastV = engine.AuditConnection(SecurityAuditRequest{
			CallerID:      "nmap-scanner",
			DestinationIP: "192.0.2.10",
			Port:          p,
			Protocol:      "TCP",
		})
	}

	if !lastV.ThreatDetected || lastV.ThreatType != ThreatPortScan {
		t.Fatalf("expected port scan to be detected after 5+ distinct ports, got: %+v", lastV)
	}
}

func TestGetPortShieldCatalog(t *testing.T) {
	catalogRU := GetPortShieldCatalog("ru")
	if len(catalogRU) == 0 {
		t.Fatalf("expected non-empty RU port catalog")
	}

	foundSSH := false
	for _, item := range catalogRU {
		if item.Port == 22 {
			foundSSH = true
			if item.Name == "" || item.ThreatRisk == "" {
				t.Errorf("expected localized name and risk for SSH port 22")
			}
		}
	}
	if !foundSSH {
		t.Fatalf("expected SSH port 22 in catalog")
	}

	catalogEN := GetPortShieldCatalog("en")
	if catalogEN == nil || len(catalogEN) != len(catalogRU) {
		t.Errorf("expected same length for EN and RU catalog")
	}
}

func TestUnifiedSecurityEngine_QuarantineAndUnblock(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeThresholdBlock,
		BlockThreshold: 2,
		ProtectedPorts: []int{22, 445},
	})

	req := SecurityAuditRequest{
		CallerID:      "bad_process.exe",
		DestinationIP: "198.51.100.22",
		Port:          22,
		Protocol:      "TCP",
		Platform:      "windows",
	}

	// Attempt 1: Alert
	v1 := engine.AuditConnection(req)
	if v1.IsBlocked || engine.IsEntityBlocked("bad_process.exe") {
		t.Fatalf("attempt 1 should not block or quarantine")
	}

	// Attempt 2: Block & Quarantine
	v2 := engine.AuditConnection(req)
	if !v2.IsBlocked || !engine.IsEntityBlocked("bad_process.exe") {
		t.Fatalf("attempt 2 should block and quarantine bad_process.exe")
	}

	blocked := engine.GetBlockedEntities()
	if len(blocked) != 1 || blocked[0].CallerID != "bad_process.exe" {
		t.Fatalf("expected 1 quarantined entity, got: %+v", blocked)
	}

	// Attempt 3 on safe web port 80: must still be blocked due to Zero Trust isolation!
	v3 := engine.AuditConnection(SecurityAuditRequest{
		CallerID:      "bad_process.exe",
		DestinationIP: "198.51.100.34",
		Port:          80,
		Protocol:      "TCP",
	})
	if !v3.IsBlocked || v3.ThreatType != ThreatCoreBlocked {
		t.Fatalf("quarantined process should be blocked even on web ports, got: %+v", v3)
	}

	// Unblock entity
	engine.UnblockEntity("bad_process.exe")
	if engine.IsEntityBlocked("bad_process.exe") {
		t.Fatalf("expected entity to be unblocked")
	}
	if len(engine.GetBlockedEntities()) != 0 {
		t.Fatalf("expected 0 blocked entities after unblock")
	}
}

func TestUnifiedSecurityEngine_PcapSessionAndIngest(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:            ModeThresholdBlock,
		BlockThreshold:  1,
		AutoPcapCapture: true,
		PcapDirectory:   t.TempDir(),
		ProtectedPorts:  []int{445},
	})

	// 1. Process discovery log line
	line1 := "INFO [112233 0ms] router: found process path: C:\\Tools\\smb_scanner.exe"
	_ = engine.IngestCoreLog(line1)

	// 2. Inbound connection on shielded port 445
	line2 := "INFO [112233 0ms] inbound/tun[tun-in]: inbound connection to 192.168.1.50:445"
	v := engine.IngestCoreLog(line2)

	if v == nil {
		t.Fatalf("expected verdict from IngestCoreLog")
	}
	if !v.ThreatDetected || !v.IsBlocked || !v.PcapCaptured {
		t.Fatalf("expected threat blocked and PCAP captured, got: %+v", v)
	}

	// 3. Verify active PCAP session
	status := engine.GetPcapStatus()
	if !status.IsActive || status.FilePath == "" {
		t.Fatalf("expected active PCAP session status, got: %+v", status)
	}

	engine.StopPcapSession()
	statusAfter := engine.GetPcapStatus()
	if statusAfter.IsActive {
		t.Fatalf("expected PCAP session to be inactive after stop")
	}
}

func TestUnifiedSecurityEngine_SinglePcapFileForContinuousSession(t *testing.T) {
	tempDir := t.TempDir()
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:            ModeStrictBlock,
		BlockThreshold:  1,
		AutoPcapCapture: true,
		PcapDirectory:   tempDir,
		ProtectedPorts:  []int{22, 445, 3389},
	})

	// Fire 10 blocked attempts rapidly
	for i := 0; i < 10; i++ {
		v := engine.AuditConnection(SecurityAuditRequest{
			CallerID:      "ssh_client.exe",
			DestinationIP: "198.51.100.14",
			Port:          22,
			Protocol:      "TCP",
			Platform:      "windows",
		})
		if !v.IsBlocked || !v.PcapCaptured {
			t.Fatalf("attempt %d should be blocked with PCAP captured", i+1)
		}
	}

	// Verify that ONLY ONE file was created in tempDir
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatalf("failed to read temp dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected exactly 1 PCAP file for continuous session, found %d: %+v", len(entries), entries)
	}

	info, err := entries[0].Info()
	if err != nil {
		t.Fatalf("failed to get entry info: %v", err)
	}
	// File should contain header (24 bytes) + 10 packets (~100-200 bytes each)
	if info.Size() < 24+10*50 {
		t.Fatalf("PCAP file size is too small (%d bytes), expected >500 bytes for 10 packets", info.Size())
	}
}

func TestUnifiedSecurityEngine_MasqueradingDetection(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:            ModeThresholdBlock,
		BlockThreshold:  3,
		AutoPcapCapture: true,
		PcapDirectory:   t.TempDir(),
		ProtectedPorts:  []int{22, 445},
	})

	// 1. Legitimate Windows svchost.exe in System32
	legitVerdict := engine.AuditConnection(SecurityAuditRequest{
		CallerID:       "svchost.exe",
		ExecutablePath: "C:\\Windows\\System32\\svchost.exe",
		DestinationIP:  "198.51.100.137",
		Port:           443,
		Protocol:       "TCP",
		Platform:       "windows",
	})
	if legitVerdict.IsBlocked || legitVerdict.ThreatDetected {
		t.Fatalf("legitimate System32 svchost.exe should not be blocked: %+v", legitVerdict)
	}

	// 2. Fake svchost.exe in Temp folder (MITRE T1036 Masquerading)
	fakeVerdict := engine.AuditConnection(SecurityAuditRequest{
		CallerID:       "svchost.exe",
		ExecutablePath: "C:\\Users\\tester\\AppData\\Local\\Temp\\svchost.exe",
		DestinationIP:  "198.51.100.50",
		Port:           443,
		Protocol:       "TCP",
		Platform:       "windows",
	})
	if !fakeVerdict.IsBlocked || !fakeVerdict.ThreatDetected || fakeVerdict.ThreatType != ThreatMasquerade {
		t.Fatalf("fake svchost in Temp should be blocked immediately as MASQUERADED_PROCESS: %+v", fakeVerdict)
	}

	// 3. Verify that the fake process is quarantined
	if !engine.IsEntityBlocked("svchost.exe") {
		t.Fatalf("fake svchost.exe should be in quarantine registry")
	}
}

func TestUnifiedSecurityEngine_HotspotClientIsolation(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeStrictBlock,
		BlockThreshold: 1,
		ProtectedPorts: []int{22, 445, 3389},
	})

	hotspotClientIP := "192.168.43.88"
	localAppPkg := "com.android.chrome"

	// 1. Hotspot client connects to sensitive port 22 -> Gets blocked and quarantined
	hotspotVerdict := engine.AuditConnection(SecurityAuditRequest{
		CallerID:      hotspotClientIP,
		DestinationIP: "198.51.100.22",
		Port:          22,
		Protocol:      "TCP",
		Platform:      "android",
	})
	if !hotspotVerdict.IsBlocked || !hotspotVerdict.ThreatDetected {
		t.Fatalf("hotspot client should be blocked on port 22: %+v", hotspotVerdict)
	}

	if !engine.IsEntityBlocked(hotspotClientIP) {
		t.Fatalf("hotspot client IP %s should be quarantined", hotspotClientIP)
	}

	// 2. Local Android phone app (e.g. Chrome) connects to web (443) or permitted ports -> MUST NOT BE BLOCKED!
	localAppVerdict := engine.AuditConnection(SecurityAuditRequest{
		CallerID:      localAppPkg,
		DestinationIP: "198.51.100.46",
		Port:          443,
		Protocol:      "TCP",
		Platform:      "android",
	})
	if localAppVerdict.IsBlocked || localAppVerdict.ThreatDetected {
		t.Fatalf("local app should NOT be blocked despite hotspot client being quarantined: %+v", localAppVerdict)
	}

	if engine.IsEntityBlocked(localAppPkg) {
		t.Fatalf("local app %s should NOT be in quarantine", localAppPkg)
	}
}

func TestUnifiedSecurityEngine_AuxiliaryMethods(t *testing.T) {
	// 1. GetDefaultSecurityEngine
	defaultEngine := GetDefaultSecurityEngine()
	if defaultEngine == nil {
		t.Fatalf("expected non-nil default engine")
	}

	// 2. sanitizeFilename
	if sanitizeFilename("app:bad*name?1") != "app_bad_name_1" {
		t.Errorf("unexpected sanitized filename: %s", sanitizeFilename("app:bad*name?1"))
	}
	if sanitizeFilename("") != "entity" {
		t.Errorf("unexpected empty sanitize result: %s", sanitizeFilename(""))
	}

	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	// 3. SetPcapConfig & GetPolicy
	engine.SetPcapConfig("test/pcaps", 5)
	p := engine.GetPolicy()
	if p.PcapDirectory != "test/pcaps" || p.PcapThreshold != 5 || !p.AutoPcapCapture {
		t.Errorf("unexpected policy after SetPcapConfig: %+v", p)
	}

	// 4. StartPcapSession
	engine.StartPcapSession("manual forensic", 2*time.Second)
	status := engine.GetPcapStatus()
	if !status.IsActive {
		t.Errorf("expected active PCAP session after StartPcapSession")
	}

	// 5. BanEntity & UnblockAllEntities
	engine.BanEntity("entity1", ThreatSSRFProbe, "SSRF attempt")
	engine.BanEntity("entity2", ThreatPortScan, "Scan attempt")
	if !engine.IsEntityBlocked("entity1") || !engine.IsEntityBlocked("entity2") {
		t.Errorf("expected entity1 and entity2 to be blocked")
	}
	engine.UnblockAllEntities()
	if engine.IsEntityBlocked("entity1") || engine.IsEntityBlocked("entity2") {
		t.Errorf("expected all entities to be unblocked after UnblockAllEntities")
	}

	// 6. ParseSecurityPolicy
	validJSON := `{"mode":"strict_block","block_threshold":5,"auto_pcap_capture":false}`
	parsed, err := ParseSecurityPolicy(validJSON)
	if err != nil || parsed.Mode != ModeStrictBlock || parsed.BlockThreshold != 5 {
		t.Errorf("failed to parse valid security policy: %v, %+v", err, parsed)
	}
	_, err = ParseSecurityPolicy("invalid-json{")
	if err == nil {
		t.Errorf("expected error parsing invalid json")
	}
}

func TestUnifiedSecurityEngine_RegressionFixes(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	// Repeated Stop() calls must be idempotent and never panic
	defer func() {
		engine.Stop()
		engine.Stop()
	}()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeStrictBlock,
		ProtectedPorts: []int{22},
	})

	// DefaultEntity must not bypass security rules
	v := engine.AuditConnection(SecurityAuditRequest{
		CallerID:      "DefaultEntity",
		DestinationIP: "198.51.100.5",
		Port:          22,
		Protocol:      "TCP",
		Platform:      "windows",
	})
	if !v.IsBlocked || v.Action != "BLOCK" {
		t.Errorf("expected DefaultEntity to be blocked on protected port 22, got: %+v", v)
	}
	engine.mu.RLock()
	_, defBanned := engine.bannedEntities["DefaultEntity"]
	engine.mu.RUnlock()
	if defBanned {
		t.Errorf("expected DefaultEntity not to be globally banned while still blocked per connection")
	}

	// Threshold boundary >= MaxThreshold (2 attempts with MaxThreshold=2 must block on attempt 2)
	engine2 := NewUnifiedSecurityEngine(0)
	defer engine2.Stop()
	engine2.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeThresholdBlock,
		BlockThreshold: 5,
		ProtectedPorts: []int{22},
	})
	req := SecurityAuditRequest{
		CallerID:      "threshold-client",
		DestinationIP: "198.51.100.6",
		Port:          22,
		MaxThreshold:  2,
	}
	v1 := engine2.AuditConnection(req)
	v2 := engine2.AuditConnection(req)
	if v1.IsBlocked {
		t.Errorf("expected 1st attempt (< MaxThreshold=2) to be allowed, got: %+v", v1)
	}
	if !v2.IsBlocked || v2.Action != "BLOCK" {
		t.Errorf("expected 2nd attempt (>= MaxThreshold=2) to be blocked, got: %+v", v2)
	}
}

func TestUnifiedSecurityEngine_StructuredVerdictContext(t *testing.T) {
	engine := NewUnifiedSecurityEngine(0)
	defer engine.Stop()

	engine.ConfigurePolicy(SecurityPolicyConfig{
		Mode:           ModeStrictBlock,
		ProtectedPorts: []int{445},
	})

	_ = engine.IngestCoreLog(`INFO [12345 0ms] router: found process path: C:\Tools\nmap.exe`)
	v := engine.IngestCoreLog(`INFO [12345 2ms] inbound/tun[tun-in]: inbound connection to bad.example.org:445`)
	if v == nil {
		t.Fatalf("expected non-nil verdict from Sing-box correlated connection log")
	}
	if !v.ThreatDetected || v.Port != 445 || v.DestinationHost != "bad.example.org" {
		t.Fatalf("expected structured verdict fields (port=445, host=bad.example.org, threat_detected), got: %+v", *v)
	}
	if !strings.Contains(strings.ToLower(v.CallerID), "nmap.exe") {
		t.Fatalf("expected caller_id to carry correlated nmap.exe process, got: %q", v.CallerID)
	}
}


