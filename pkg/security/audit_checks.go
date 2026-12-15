package security

import (
	"fmt"
	"strings"
	"time"
)

// AuditConnection executes comprehensive threat auditing on any incoming socket or log event.
func (e *UnifiedSecurityEngine) AuditConnection(req SecurityAuditRequest) SecurityAuditVerdict {
	now := time.Now()
	nowMs := now.UnixMilli()

	caller := resolveCallerID(req)
	isSystem := caller != "DefaultEntity" && isProtectedSystemEntity(caller, req.ExecutablePath)

	e.mu.RLock()
	policy := e.policy
	e.mu.RUnlock()
	if req.PolicyOverride != nil {
		policy = *req.PolicyOverride
	}

	windowDuration := time.Duration(policy.WindowSeconds) * time.Second
	if windowDuration <= 0 {
		windowDuration = 30 * time.Second
	}

	if v, handled := e.checkPreAuditVerdicts(caller, req, policy, now, nowMs); handled {
		return withAuditContext(v, caller, req)
	}

	isSensitive := isSensitiveAuditPort(req, policy)

	if req.IsExplicitBlock && !isSensitive {
		return withAuditContext(SecurityAuditVerdict{
			IsBlocked:      true,
			ShouldBlock:    false,
			ThreatDetected: false,
			ThreatType:     ThreatNone,
			Description:    fmt.Sprintf("Filtered connection to %s:%d dropped by routing rule", req.DestinationIP, req.Port),
			Action:         "DROP",
			RiskScore:      0,
			Timestamp:      nowMs,
		}, caller, req)
	}

	if !isSensitive && IsSafeSystemTraffic(req.DestinationIP, req.DestinationHost, req.Port) {
		v := SecurityAuditVerdict{
			IsBlocked:      false,
			ShouldBlock:    false,
			ThreatDetected: false,
			ThreatType:     ThreatNone,
			Description:    "Standard safe network traffic",
			Action:         "ALLOW",
			RiskScore:      0,
			Timestamp:      nowMs,
		}
		e.recordSafePcapIfActive(req, &v, now, nowMs)
		return withAuditContext(v, caller, req)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	caller, isSystem, profile := e.getOrInitProfileLocked(caller, isSystem, req, now, windowDuration)
	verdict := evaluateProfileVerdict(profile, caller, isSystem, isSensitive, req, policy, nowMs)

	if verdict.ShouldBlock && !isSystem && caller != "DefaultEntity" {
		e.bannedEntities[caller] = &BannedEntity{
			CallerID:  caller,
			BlockedAt: now,
			Reason:    verdict.Description,
			RiskScore: verdict.RiskScore,
		}
	}

	if verdict.ThreatDetected && policy.AutoPcapCapture {
		if verdict.ShouldBlock || verdict.IsBlocked || verdict.ThreatType == ThreatPortScan || verdict.ThreatType == ThreatSSRFProbe {
			e.EnsureActivePcapSession(verdict.Description, policy, now)
		}
	}

	e.recordAuditPcapLocked(profile, &verdict, req, now, nowMs)
	return withAuditContext(verdict, caller, req)
}

func withAuditContext(v SecurityAuditVerdict, caller string, req SecurityAuditRequest) SecurityAuditVerdict {
	if caller != "" {
		v.CallerID = caller
	}
	host := strings.TrimSpace(req.DestinationHost)
	if host == "" {
		host = strings.TrimSpace(req.DestinationIP)
	}
	if host != "" {
		v.DestinationHost = host
	}
	if req.Port > 0 {
		v.Port = req.Port
	}
	return v
}

func resolveCallerID(req SecurityAuditRequest) string {
	caller := strings.TrimSpace(req.CallerID)
	if caller == "" {
		caller = strings.TrimSpace(req.PackageName)
	}
	if caller == "" {
		caller = strings.TrimSpace(req.AppName)
	}
	if caller == "" {
		return "DefaultEntity"
	}
	return caller
}

func (e *UnifiedSecurityEngine) checkPreAuditVerdicts(caller string, req SecurityAuditRequest, policy SecurityPolicyConfig, now time.Time, nowMs int64) (SecurityAuditVerdict, bool) {
	if e.IsEntityBlocked(caller) {
		v := SecurityAuditVerdict{
			IsBlocked:       true,
			ShouldBlock:     false,
			IsSystemFlagged: false,
			ThreatDetected:  true,
			ThreatType:      ThreatCoreBlocked,
			Description:     fmt.Sprintf("Process '%s' is in Zero Trust isolation", caller),
			Action:          "BLOCK",
			RiskScore:       100,
			AttemptCount:    1,
			AttemptsCount:   1,
			Timestamp:       nowMs,
		}
		e.handlePcapAndProfile(caller, &v, req, policy, now, nowMs)
		return v, true
	}

	if isMasq, masqReason := IsMasqueradedSystemProcess(caller, req.ExecutablePath); isMasq {
		v := SecurityAuditVerdict{
			IsBlocked:      true,
			ShouldBlock:    true,
			ThreatDetected: true,
			ThreatType:     ThreatMasquerade,
			Description:    masqReason,
			Action:         "BLOCK",
			RiskScore:      100,
			Timestamp:      nowMs,
		}
		e.handlePcapAndProfile(caller, &v, req, policy, now, nowMs)
		return v, true
	}

	if IsCloudMetadataEndpoint(req.DestinationIP, req.DestinationHost) {
		v := SecurityAuditVerdict{
			IsBlocked:      true,
			ShouldBlock:    true,
			ThreatDetected: true,
			ThreatType:     ThreatSSRFProbe,
			Description:    "Blocked unauthorized cloud metadata / SSRF access attempt (169.254.169.254)",
			Action:         "BLOCK",
			RiskScore:      100,
			Timestamp:      nowMs,
		}
		e.handlePcapAndProfile(caller, &v, req, policy, now, nowMs)
		return v, true
	}

	return SecurityAuditVerdict{}, false
}

func isSensitiveAuditPort(req SecurityAuditRequest, policy SecurityPolicyConfig) bool {
	auditPorts := req.AuditPorts
	if len(auditPorts) == 0 {
		auditPorts = policy.ProtectedPorts
	}
	for _, p := range auditPorts {
		if p == req.Port && p > 0 {
			return true
		}
	}
	return false
}

func (e *UnifiedSecurityEngine) getOrInitProfileLocked(caller string, isSystem bool, req SecurityAuditRequest, now time.Time, windowDuration time.Duration) (string, bool, *entitySecurityProfile) {
	profile, exists := e.profiles[caller]
	if !exists {
		if len(e.profiles) >= 10000 {
			for k, p := range e.profiles {
				if now.Sub(p.LastSeen) > 1*time.Minute {
					delete(e.profiles, k)
				}
			}
			if len(e.profiles) >= 10000 {
				caller = "DefaultEntity"
				isSystem = false
				profile = e.profiles[caller]
			}
		}
		if profile == nil {
			profile = &entitySecurityProfile{
				CallerID:       caller,
				RiskScore:      0,
				ThreatCount:    0,
				LastSeen:       now,
				ProbedPorts:    make(map[int]time.Time),
				RecentAttempts: make([]entityConnEntry, 0, 10),
			}
			e.profiles[caller] = profile
		}
	}

	profile.LastSeen = now
	if req.Port > 0 && !IsSafeSystemTraffic("", "", req.Port) {
		profile.ProbedPorts[req.Port] = now
	}

	var recent []entityConnEntry
	for _, a := range profile.RecentAttempts {
		if now.Sub(a.Timestamp) < 1*time.Minute {
			recent = append(recent, a)
		}
	}
	recent = append(recent, entityConnEntry{
		Timestamp:     now,
		DestinationIP: req.DestinationIP,
		Port:          req.Port,
	})
	if len(recent) > 100 {
		recent = recent[len(recent)-100:]
	}
	profile.RecentAttempts = recent

	for p, t := range profile.ProbedPorts {
		if now.Sub(t) > windowDuration {
			delete(profile.ProbedPorts, p)
		}
	}

	return caller, isSystem, profile
}

func evaluateProfileVerdict(profile *entitySecurityProfile, caller string, isSystem, isSensitive bool, req SecurityAuditRequest, policy SecurityPolicyConfig, nowMs int64) SecurityAuditVerdict {
	if isSensitive {
		profile.ThreatCount++
		profile.RiskScore += 25
		if profile.RiskScore > 100 {
			profile.RiskScore = 100
		}

		attemptCount := profile.ThreatCount
		blockLimit := policy.BlockThreshold
		if req.MaxThreshold > 0 {
			blockLimit = req.MaxThreshold
		}
		if blockLimit <= 0 {
			blockLimit = 3
		}

		isExceeded := attemptCount >= blockLimit
		if policy.Mode == ModeStrictBlock {
			isExceeded = true
		} else if policy.Mode == ModeAlertOnly {
			isExceeded = false
		}

		shouldBlock := isExceeded && !isSystem
		isSystemFlagged := isSystem && isExceeded
		action := "ALERT"
		if shouldBlock {
			action = "BLOCK"
		} else if isSystemFlagged {
			action = "FLAG_SYSTEM"
		}

		var desc string
		if shouldBlock {
			desc = fmt.Sprintf("Shielded sensitive port %d blocked (policy %s: attempt %d/%d)", req.Port, policy.Mode, attemptCount, blockLimit)
		} else if isSystemFlagged {
			desc = fmt.Sprintf("System entity '%s' probed sensitive port %d (flagged)", caller, req.Port)
		} else {
			desc = fmt.Sprintf("Shielded sensitive port %d probe detected (attempt %d/%d)", req.Port, attemptCount, blockLimit)
		}

		threatType := ThreatSensitivePort
		if isSystemFlagged {
			threatType = ThreatHighFrequency
		}

		return SecurityAuditVerdict{
			IsBlocked:       shouldBlock,
			ShouldBlock:     shouldBlock,
			IsSystemFlagged: isSystemFlagged,
			ThreatDetected:  true,
			ThreatType:      threatType,
			Description:     desc,
			Action:          action,
			RiskScore:       profile.RiskScore,
			AttemptCount:    attemptCount,
			AttemptsCount:   attemptCount,
			Threshold:       blockLimit,
			Timestamp:       nowMs,
		}
	}

	if len(profile.ProbedPorts) >= policy.PortScanThreshold && policy.PortScanThreshold > 0 {
		profile.ThreatCount++
		profile.RiskScore += 40
		if profile.RiskScore > 100 {
			profile.RiskScore = 100
		}

		shouldScanBlock := policy.Mode == ModeStrictBlock && !isSystem
		scanAction := "ALERT"
		if shouldScanBlock {
			scanAction = "BLOCK"
		}
		return SecurityAuditVerdict{
			IsBlocked:      shouldScanBlock,
			ShouldBlock:    shouldScanBlock,
			ThreatDetected: true,
			ThreatType:     ThreatPortScan,
			Description:    fmt.Sprintf("Entity '%s' performed port scan across %d distinct ports", caller, len(profile.ProbedPorts)),
			Action:         scanAction,
			RiskScore:      profile.RiskScore,
			AttemptCount:   len(profile.ProbedPorts),
			Threshold:      policy.PortScanThreshold,
			Timestamp:      nowMs,
		}
	}

	return SecurityAuditVerdict{
		IsBlocked:      false,
		ShouldBlock:    false,
		ThreatDetected: false,
		ThreatType:     ThreatNone,
		Description:    "Normal network connection",
		Action:         "ALLOW",
		RiskScore:      profile.RiskScore,
		Timestamp:      nowMs,
	}
}
