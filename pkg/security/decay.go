package security

import (
	"time"
)

// Stop halts background tasks safely and idempotently.
func (e *UnifiedSecurityEngine) Stop() {
	e.stopOnce.Do(func() {
		if e.decayTicker != nil {
			e.decayTicker.Stop()
		}
		close(e.stopChan)
	})
}

func (e *UnifiedSecurityEngine) decayWorker() {
	var ch <-chan time.Time
	if e.decayTicker != nil {
		ch = e.decayTicker.C
	} else {
		fallbackTicker := time.NewTicker(10 * time.Second)
		defer fallbackTicker.Stop()
		ch = fallbackTicker.C
	}

	for {
		select {
		case <-ch:
			e.runDecayStep(time.Now())
		case <-e.stopChan:
			return
		}
	}
}

func (e *UnifiedSecurityEngine) runDecayStep(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// 1. Auto-unblock TTL check for quarantined entities
	if e.policy.AutoUnblockMinutes > 0 {
		ttl := time.Duration(e.policy.AutoUnblockMinutes) * time.Minute
		for id, b := range e.bannedEntities {
			if now.Sub(b.BlockedAt) > ttl {
				delete(e.bannedEntities, id)
				if p, exists := e.profiles[id]; exists && p != nil {
					p.RiskScore = 0
					p.ThreatCount = 0
					p.RecentAttempts = nil
				}
			}
		}
	}

	// 2. Risk profile decay
	for id, p := range e.profiles {
		if now.Sub(p.LastSeen) > 10*time.Minute {
			delete(e.profiles, id)
			continue
		}
		if p.RiskScore > 0 {
			p.RiskScore -= 20
			if p.RiskScore < 0 {
				p.RiskScore = 0
			}
		}
		if p.ThreatCount > 0 {
			p.ThreatCount--
		}
	}
}
