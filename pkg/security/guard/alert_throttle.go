package guard

import (
	"strings"
	"sync"
	"time"
)

// AlertThrottleResult describes whether an alert is permitted, throttled by cooldown, or suppressed by storm protection.
type AlertThrottleResult struct {
	Allowed              bool `json:"allowed"`
	SuppressedByCooldown bool `json:"suppressed_by_cooldown,omitempty"`
	SuppressedByStorm    bool `json:"suppressed_by_storm,omitempty"`
	StormTriggered       bool `json:"storm_triggered,omitempty"`
	StormCount           int  `json:"storm_count,omitempty"`
}

type stormState struct {
	count       int
	windowStart time.Time
}

// AlertThrottleManager centralizes per-key cooldowns and bounded anti-storm suppression across alerts.
type AlertThrottleManager struct {
	mu          sync.Mutex
	cooldowns   map[string]time.Time
	storms      map[string]stormState
	maxEntries  int
	cooldownTTL time.Duration
	nowFunc     func() time.Time
}

var defaultAlertThrottleManager = NewAlertThrottleManager()

// GetDefaultAlertThrottleManager returns the singleton alert throttle manager.
func GetDefaultAlertThrottleManager() *AlertThrottleManager {
	return defaultAlertThrottleManager
}

// NewAlertThrottleManager constructs a bounded alert throttle & anti-storm manager.
func NewAlertThrottleManager() *AlertThrottleManager {
	return &AlertThrottleManager{
		cooldowns:   make(map[string]time.Time),
		storms:      make(map[string]stormState),
		maxEntries:  2000,
		cooldownTTL: 300 * time.Second,
		nowFunc:     time.Now,
	}
}

func (m *AlertThrottleManager) pruneLocked(now time.Time) {
	if len(m.cooldowns) > m.maxEntries {
		cutoff := now.Add(-m.cooldownTTL)
		for k, ts := range m.cooldowns {
			if ts.Before(cutoff) {
				delete(m.cooldowns, k)
			}
		}
		for len(m.cooldowns) > m.maxEntries {
			for k := range m.cooldowns {
				delete(m.cooldowns, k)
				break
			}
		}
	}
	if len(m.storms) > m.maxEntries {
		cutoff := now.Add(-m.cooldownTTL)
		for k, st := range m.storms {
			if st.windowStart.Before(cutoff) {
				delete(m.storms, k)
			}
		}
		for len(m.storms) > m.maxEntries {
			for k := range m.storms {
				delete(m.storms, k)
				break
			}
		}
	}
}

// Evaluate checks storm limits first (if stormKey/stormWindowSec/stormLimit > 0), then alertKey cooldown.
func (m *AlertThrottleManager) Evaluate(
	namespace string,
	alertKey string,
	stormKey string,
	cooldownSec int,
	stormWindowSec int,
	stormLimit int,
) AlertThrottleResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFunc()
	m.pruneLocked(now)
	prefix := namespace + "|"

	stormCount := 0
	if stormKey != "" && stormWindowSec > 0 && stormLimit > 0 {
		fullStormKey := prefix + "storm|" + stormKey
		winDur := time.Duration(stormWindowSec) * time.Second
		st, exists := m.storms[fullStormKey]
		if !exists || now.Sub(st.windowStart) > winDur {
			st = stormState{count: 1, windowStart: now}
		} else {
			st.count++
		}
		m.storms[fullStormKey] = st
		stormCount = st.count
		if st.count > stormLimit {
			return AlertThrottleResult{
				Allowed:           false,
				SuppressedByStorm: true,
				StormTriggered:    st.count == stormLimit+1,
				StormCount:        st.count,
			}
		}
	}

	if alertKey != "" && cooldownSec > 0 {
		fullAlertKey := prefix + "cd|" + alertKey
		cdDur := time.Duration(cooldownSec) * time.Second
		if lastTS, exists := m.cooldowns[fullAlertKey]; exists && now.Sub(lastTS) < cdDur {
			return AlertThrottleResult{
				Allowed:              false,
				SuppressedByCooldown: true,
				StormCount:           stormCount,
			}
		}
		m.cooldowns[fullAlertKey] = now
	}

	return AlertThrottleResult{
		Allowed:    true,
		StormCount: stormCount,
	}
}

// Reset clears cached throttle state for a namespace (or all namespaces if empty).
func (m *AlertThrottleManager) Reset(namespace string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if namespace == "" {
		m.cooldowns = make(map[string]time.Time)
		m.storms = make(map[string]stormState)
		return
	}
	prefix := namespace + "|"
	for k := range m.cooldowns {
		if strings.HasPrefix(k, prefix) {
			delete(m.cooldowns, k)
		}
	}
	for k := range m.storms {
		if strings.HasPrefix(k, prefix) {
			delete(m.storms, k)
		}
	}
}
