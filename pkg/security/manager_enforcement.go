package security

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"net"
	"sync/atomic"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/events"
	"github.com/blackalex1/sentinel-core/pkg/security/detector"
	"github.com/blackalex1/sentinel-core/pkg/security/integrity"
	"github.com/blackalex1/sentinel-core/pkg/security/killswitch"
	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

// CompileSecurityRouting applies security blocking rules into an AST RoutingSpec for Sing-box / Xray / Hysteria configs.
func (sm *SecurityManager) CompileSecurityRouting(baseRouting *ast.RoutingSpec) *ast.RoutingSpec {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	quarantined := sm.riskTracker.GetQuarantinedClients()
	return InjectSecurityRules(baseRouting, sm.cfg, quarantined)
}

// AuditLogLine processes a single log line from any core and flags potential attacks.
func (sm *SecurityManager) AuditLogLine(coreName, line string) {
	if sm.logAuditor != nil {
		sm.logAuditor.AuditLogLine(coreName, line)
	}
}

// AuditActiveConnections analyzes active proxy connections and flags compromised clients.
func (sm *SecurityManager) AuditActiveConnections(conns []detector.ActiveConnection) detector.ConnectionAuditReport {
	if sm.connAuditor != nil {
		return sm.connAuditor.AuditConnections(conns)
	}
	return detector.ConnectionAuditReport{}
}

// GetQuarantinedClients returns all currently isolated user IDs.
func (sm *SecurityManager) GetQuarantinedClients() []string {
	if sm.riskTracker != nil {
		return sm.riskTracker.GetQuarantinedClients()
	}
	return nil
}

// RegisterClient registers cross-core aliases for a subscriber (UUID for Sing-box/Xray, Username for Hysteria 2).
func (sm *SecurityManager) RegisterClient(primaryID, uuid, hysteriaUser, sourceIP string) {
	if sm.logAuditor != nil && sm.logAuditor.Registry() != nil {
		sm.logAuditor.Registry().RegisterClient(primaryID, uuid, hysteriaUser, sourceIP)
	}
}

// GetQuarantinedAliases returns all known UUIDs, emails, and Hysteria usernames for quarantined clients.
func (sm *SecurityManager) GetQuarantinedAliases() []string {
	if sm.riskTracker == nil {
		return nil
	}
	quarantined := sm.riskTracker.GetQuarantinedClients()
	if sm.logAuditor == nil || sm.logAuditor.Registry() == nil {
		return quarantined
	}
	reg := sm.logAuditor.Registry()
	var all []string
	for _, q := range quarantined {
		all = append(all, reg.GetAllAliases(q)...)
	}
	return all
}

// InspectOutbound evaluates if an outbound connection to targetHost:targetPort is safe and permitted.
func (sm *SecurityManager) InspectOutbound(targetHost string, targetPort int, isIPv6 bool, isDNS bool) (bool, string) {
	atomic.AddUint64(&sm.statOutbound, 1)

	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if !sm.cfg.Enabled {
		return true, ""
	}

	if err := sm.sanitizer.AuditEndpoint(targetHost, targetPort); err != nil {
		atomic.AddUint64(&sm.statThreats, 1)
		sm.emitThreatBlocked("SSRF_VIOLATION", targetHost, err.Error())
		return false, err.Error()
	}

	match := sm.threatEngine.CheckHost(targetHost)
	if match.Blocked {
		atomic.AddUint64(&sm.statThreats, 1)
		sm.emitThreatBlocked(string(match.Category), targetHost, match.Reason)
		return false, match.Reason
	}

	parsedIP := net.ParseIP(targetHost)
	decision := sm.killSwitch.EvaluatePacket(parsedIP, targetPort, isIPv6, isDNS)
	if decision == killswitch.DecisionDrop {
		atomic.AddUint64(&sm.statKSDrops, 1)
		reason := "Blocked by Kill-Switch (VPN disconnected or leak prevented)"
		sm.emitThreatBlocked("KILL_SWITCH_DROP", targetHost, reason)
		return false, reason
	}

	return true, ""
}

// InspectInbound evaluates if an inbound connection from remoteIP to targetPort is permitted.
func (sm *SecurityManager) InspectInbound(remoteIP string, targetPort int) (bool, string) {
	atomic.AddUint64(&sm.statInbound, 1)

	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if !sm.cfg.Enabled {
		return true, ""
	}

	allowed, reason := sm.guard.CheckInbound(remoteIP, targetPort)
	if !allowed {
		if sm.guard.PortMonitor().IsSensitivePort(targetPort) {
			atomic.AddUint64(&sm.statPortBlocks, 1)
		} else {
			atomic.AddUint64(&sm.statRateDrops, 1)
		}
		sm.emitThreatBlocked("INBOUND_GUARD_BLOCKED", remoteIP, reason)
		return false, reason
	}

	return true, ""
}

// AuditConfig checks and sanitizes a proxy configuration JSON payload.
func (sm *SecurityManager) AuditConfig(jsonBytes []byte) error {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if !sm.cfg.Integrity.SanitizeConfigs {
		return nil
	}
	return sm.sanitizer.SanitizeJSONConfig(jsonBytes)
}

// AuditURI checks and sanitizes a raw proxy connection string (e.g. vless://, hy2://).
func (sm *SecurityManager) AuditURI(rawURI string) error {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if !sm.cfg.Integrity.SanitizeConfigs {
		return nil
	}
	return sm.sanitizer.AuditURI(rawURI)
}

// VerifySignature validates an Ed25519 signature on configuration or preset data.
func (sm *SecurityManager) VerifySignature(payload []byte, sigB64 string, pubKeyB64 string) error {
	return integrity.VerifyPayloadEd25519(payload, sigB64, pubKeyB64)
}

// ZeroizeMemory wipes sensitive crypto bytes from RAM.
func (sm *SecurityManager) ZeroizeMemory(secret []byte) {
	if sm.cfg.Integrity.ZeroizeOnDrop {
		integrity.ZeroizeBytes(secret)
	}
}

// QuarantineClient forcibly quarantines a client across all cores and records it in the journal.
func (sm *SecurityManager) QuarantineClient(clientID, reason string) {
	sm.riskTracker.RecordIncident(
		clientID,
		"MANUAL_QUARANTINE",
		"ADMIN_ACTION",
		reason,
		100,
	)
}

// UnquarantineClient resets a client's risk score and unblocks them.
func (sm *SecurityManager) UnquarantineClient(clientID string) {
	if sm.riskTracker != nil {
		sm.riskTracker.ResetClientScore(clientID)
	}

	sm.mu.RLock()
	j := sm.journal
	sm.mu.RUnlock()

	if j != nil {
		_ = j.LogIncident("UNQUARANTINED", "ADMIN_ACTION", clientID, nil, 0, detector.StatusClean, "", "Client manually unquarantined", "UNBLOCKED")
	}

	sm.mu.RLock()
	hook := sm.onQuarantineReload
	sm.mu.RUnlock()
	if hook != nil {
		go hook(clientID)
	}
}

// GetNodeSecuritySummary generates a structured status report for remote master queries.
func (sm *SecurityManager) GetNodeSecuritySummary(nodeID string) NodeSecuritySummary {
	quarantined := sm.GetQuarantinedClients()
	profiles := sm.riskTracker.GetAllProfiles()

	var suspicious []SuspiciousClientEntry
	for _, p := range profiles {
		if p.Status == detector.StatusSuspicious || p.Status == detector.StatusCompromised {
			suspicious = append(suspicious, SuspiciousClientEntry{
				ClientID:  p.ClientID,
				RiskScore: p.RiskScore,
				Status:    string(p.Status),
			})
		}
	}

	return NodeSecuritySummary{
		NodeID:             nodeID,
		QuarantinedClients: quarantined,
		SuspiciousClients:  suspicious,
		Stats:              sm.GetStats(),
		Timestamp:          time.Now().Unix(),
	}
}

// SetOnQuarantineReload registers a callback to rebuild configs and gracefully reload/restart cores on client compromise.
func (sm *SecurityManager) SetOnQuarantineReload(hook func(clientID string)) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.onQuarantineReload = hook
}

func (sm *SecurityManager) handleAutoKick(clientID string) {
	go func(id string) {
		ctrl := supervisor.GetController()
		_ = ctrl.KickClient(id)
	}(clientID)

	sm.mu.RLock()
	j := sm.journal
	aliases := sm.GetQuarantinedAliases()
	sm.mu.RUnlock()

	if j != nil {
		_ = j.LogIncident(
			"COMPROMISED",
			"CLIENT_COMPROMISE",
			clientID,
			aliases,
			100,
			detector.StatusCompromised,
			"",
			"Client risk score exceeded threshold, auto-kick executed",
			"KICKED_AND_ISOLATED",
		)
	}

	sm.mu.RLock()
	hook := sm.onQuarantineReload
	sm.mu.RUnlock()
	if hook != nil {
		go hook(clientID)
	}
}

func (sm *SecurityManager) emitThreatBlocked(threatType, target, reason string) {
	if sm.eventBus == nil {
		return
	}
	sm.eventBus.Publish(events.SentinelEvent{
		Category:        events.CategoryThreatBlocked,
		Severity:        events.SeverityWarn,
		Code:            events.CodeThreatAppIsolated,
		Message:         i18n.TGlobal("SEC_THREAT_BLOCKED_EVENT", threatType, target, reason),
		Timestamp:       time.Now().Unix(),
		SuggestedAction: events.ActionNone,
	})
}
