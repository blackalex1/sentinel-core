package security

import (
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var safeFilenameRegex = regexp.MustCompile(`[^a-zA-Z0-9_\.-]`)

func sanitizeFilename(s string) string {
	clean := safeFilenameRegex.ReplaceAllString(s, "_")
	if clean == "" {
		return "entity"
	}
	return clean
}

func (e *UnifiedSecurityEngine) recordSafePcapIfActive(req SecurityAuditRequest, v *SecurityAuditVerdict, now time.Time, nowMs int64) {
	e.mu.RLock()
	activePcap := now.Before(e.pcapActiveUntil)
	pcapFile := e.pcapActiveFile
	e.mu.RUnlock()

	if activePcap && pcapFile != "" {
		srcIP := "127.0.0.1"
		if req.Platform == "android" {
			srcIP = "10.0.0.2"
		}
		_ = SynthesizeAndRecordThreatPcap(pcapFile, req.Protocol, srcIP, 54321, req.DestinationIP, req.Port, "TRAFFIC", nowMs)
		v.PcapCaptured = true
		v.PcapFilePath = pcapFile
	}
}

func (e *UnifiedSecurityEngine) recordAuditPcapLocked(profile *entitySecurityProfile, verdict *SecurityAuditVerdict, req SecurityAuditRequest, now time.Time, nowMs int64) {
	if now.Before(e.pcapActiveUntil) && e.pcapActiveFile != "" {
		srcIP := "127.0.0.1"
		if req.Platform == "android" {
			srcIP = "10.0.0.2"
		}
		_ = os.MkdirAll(filepath.Dir(e.pcapActiveFile), 0755)
		err := SynthesizeAndRecordThreatPcap(e.pcapActiveFile, req.Protocol, srcIP, 54321, req.DestinationIP, req.Port, string(verdict.ThreatType), nowMs)
		if err == nil {
			verdict.PcapCaptured = true
			verdict.PcapFilePath = e.pcapActiveFile
			profile.PcapCaptured = true
			profile.PcapFilePath = e.pcapActiveFile
		}
	}
}

func (e *UnifiedSecurityEngine) handlePcapAndProfile(caller string, v *SecurityAuditVerdict, req SecurityAuditRequest, policy SecurityPolicyConfig, now time.Time, nowMs int64) {
	e.mu.Lock()
	defer e.mu.Unlock()

	profile, exists := e.profiles[caller]
	if !exists {
		profile = &entitySecurityProfile{
			CallerID: caller,
			LastSeen: now,
		}
		e.profiles[caller] = profile
	}
	profile.ThreatCount++
	profile.RiskScore = 100

	if v.ShouldBlock && !isProtectedSystemEntity(caller, req.ExecutablePath) {
		e.bannedEntities[caller] = &BannedEntity{
			CallerID:  caller,
			BlockedAt: now,
			Reason:    v.Description,
			RiskScore: 100,
		}
		e.EnsureActivePcapSession(v.Description, policy, now)
	}

	e.recordAuditPcapLocked(profile, v, req, now, nowMs)
}
