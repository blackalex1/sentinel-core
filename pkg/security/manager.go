package security

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/events"
	"github.com/blackalex1/sentinel-core/pkg/security/detector"
	"github.com/blackalex1/sentinel-core/pkg/security/filter"
	"github.com/blackalex1/sentinel-core/pkg/security/guard"
	"github.com/blackalex1/sentinel-core/pkg/security/integrity"
	"github.com/blackalex1/sentinel-core/pkg/security/killswitch"
	"github.com/blackalex1/sentinel-core/pkg/security/ssh"
)

// SecurityStats contains real-time counters of security operations.
type SecurityStats struct {
	TotalInspectedOutbound uint64 `json:"total_inspected_outbound"`
	TotalInspectedInbound  uint64 `json:"total_inspected_inbound"`
	TotalThreatsBlocked    uint64 `json:"total_threats_blocked"`
	TotalPortBlocks        uint64 `json:"total_port_blocks"`
	TotalRateLimitDrops    uint64 `json:"total_rate_limit_drops"`
	TotalKillSwitchDrops   uint64 `json:"total_kill_switch_drops"`
	TotalCompromisedKicks  uint64 `json:"total_compromised_kicks"`
}

// SecurityManager is the top-level orchestrator for threat detection and proxy security.
type SecurityManager struct {
	mu           sync.RWMutex
	cfg          SecurityConfig
	killSwitch   *killswitch.KillSwitch
	guard        *guard.Guard
	sanitizer    *integrity.Sanitizer
	threatEngine *filter.ThreatEngine
	riskTracker  *detector.ClientRiskTracker
	logAuditor   *detector.LogAuditor
	connAuditor  *detector.ConnectionAuditor
	sshMonitor   *ssh.SSHMonitor
	eventBus     *events.EventBus

	// Atomic stats counters
	statOutbound    uint64
	statInbound     uint64
	statThreats     uint64
	statPortBlocks  uint64
	statRateDrops   uint64
	statKSDrops     uint64
	statCompromised uint64

	journal            *ThreatJournal
	onQuarantineReload func(clientID string)
}

// NewSecurityManager initializes all security sub-modules using the provided config.
func NewSecurityManager(cfg SecurityConfig) (*SecurityManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid security config: %w", err)
	}

	ks := killswitch.New(
		cfg.KillSwitch.Enabled,
		cfg.KillSwitch.BlockIPv6,
		cfg.KillSwitch.AllowLocalLAN,
		cfg.KillSwitch.StrictDNS,
		cfg.KillSwitch.AllowedSubnets,
	)

	g := guard.New(
		cfg.PortGuard.Enabled,
		cfg.PortGuard.SensitivePorts,
		string(cfg.PortGuard.Action),
		cfg.PortGuard.ScanThreshold,
		cfg.PortGuard.ScanWindowSeconds,
		cfg.PortGuard.AutoBanScanner,
		cfg.RateLimiter.RequestsPerSecond,
		cfg.RateLimiter.Burst,
		cfg.RateLimiter.BanThresholdViolations,
		cfg.RateLimiter.BanDurationSeconds,
		cfg.Whitelist.Processes,
		cfg.Whitelist.IPs,
	)

	san := integrity.NewSanitizer(cfg.Integrity.BlockCloudMetadata)

	thr := filter.NewThreatEngine(
		cfg.Filter.Enabled,
		cfg.Filter.BlockMalware,
		cfg.Filter.BlockPhishing,
		cfg.Filter.BlockMiners,
		cfg.Filter.BlockAds,
		cfg.Filter.CustomBlockedDomains,
		cfg.Filter.CustomAllowedDomains,
		cfg.Filter.CustomBlockedIPs,
	)

	riskCfg := detector.DefaultRiskScorerConfig()
	riskCfg.QuarantineDuration = time.Duration(cfg.RateLimiter.BanDurationSeconds) * time.Second
	riskTracker := detector.NewClientRiskTracker(riskCfg, append(cfg.Whitelist.Processes, cfg.Whitelist.IPs...))

	registry := detector.NewClientRegistry()
	logAuditor := detector.NewLogAuditor(riskTracker, registry, cfg.PortGuard.SensitivePorts)
	connAuditor := detector.NewConnectionAuditor(riskTracker, registry, thr, cfg.PortGuard.SensitivePorts, 200)
	sshMon := ssh.NewSSHMonitor(nil)

	sm := &SecurityManager{
		cfg:          cfg,
		killSwitch:   ks,
		guard:        g,
		sanitizer:    san,
		threatEngine: thr,
		riskTracker:  riskTracker,
		logAuditor:   logAuditor,
		connAuditor:  connAuditor,
		sshMonitor:   sshMon,
		eventBus:     events.GetGlobalBus(),
	}

	riskTracker.OnCompromised(func(client *detector.ClientRiskProfile, incident detector.ThreatIncident) {
		atomic.AddUint64(&sm.statCompromised, 1)
		sm.handleAutoKick(client.ClientID)
	})

	return sm, nil
}

// SSHMonitor returns the SSH/Host authentication monitor.
func (sm *SecurityManager) SSHMonitor() *ssh.SSHMonitor {
	return sm.sshMonitor
}

// ProcessAuthLogLine parses an auth/secure log line and tracks SSH logins/logouts.
func (sm *SecurityManager) ProcessAuthLogLine(line string) (*ssh.SSHEvent, bool) {
	if sm.sshMonitor != nil {
		return sm.sshMonitor.ProcessLogLine(line)
	}
	return nil, false
}

// GetClientProfile retrieves the risk scoring profile of a client.
func (sm *SecurityManager) GetClientProfile(clientID string) (*detector.ClientRiskProfile, bool) {
	if sm.riskTracker != nil {
		return sm.riskTracker.GetProfile(clientID)
	}
	return nil, false
}

// RiskTracker returns the underlying ClientRiskTracker.
func (sm *SecurityManager) RiskTracker() *detector.ClientRiskTracker {
	return sm.riskTracker
}

// SetVPNActive informs the KillSwitch about the tunnel state.
func (sm *SecurityManager) SetVPNActive(active bool) {
	sm.killSwitch.SetVPNActive(active)
}

// GetStats returns snapshot of security statistics.
func (sm *SecurityManager) GetStats() SecurityStats {
	return SecurityStats{
		TotalInspectedOutbound: atomic.LoadUint64(&sm.statOutbound),
		TotalInspectedInbound:  atomic.LoadUint64(&sm.statInbound),
		TotalThreatsBlocked:    atomic.LoadUint64(&sm.statThreats),
		TotalPortBlocks:        atomic.LoadUint64(&sm.statPortBlocks),
		TotalRateLimitDrops:    atomic.LoadUint64(&sm.statRateDrops),
		TotalKillSwitchDrops:   atomic.LoadUint64(&sm.statKSDrops),
		TotalCompromisedKicks:  atomic.LoadUint64(&sm.statCompromised),
	}
}

// GetConfig returns the current configuration.
func (sm *SecurityManager) GetConfig() SecurityConfig {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.cfg
}

// Stop cleanly terminates all running routines.
func (sm *SecurityManager) Stop() {
	if sm.guard != nil {
		sm.guard.Stop()
	}
	if sm.riskTracker != nil {
		sm.riskTracker.Stop()
	}
}

// SetThreatJournal configures the structured threat-only journal.
func (sm *SecurityManager) SetThreatJournal(j *ThreatJournal) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.journal = j
}

// GetThreatJournal returns the configured ThreatJournal.
func (sm *SecurityManager) GetThreatJournal() *ThreatJournal {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.journal
}
