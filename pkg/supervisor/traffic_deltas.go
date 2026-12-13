package supervisor

import (
	"sort"
	"strings"
	"time"
)

// ClientTrafficDelta represents a wrap-safe incremental traffic update computed natively in Go.
type ClientTrafficDelta struct {
	Key         string   `json:"key"`
	Kind        string   `json:"kind"` // "client" or "outbound"
	Email       string   `json:"email,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
	UpDelta     int64    `json:"upDelta"`
	DownDelta   int64    `json:"downDelta"`
	UpTotal     int64    `json:"upTotal"`
	DownTotal   int64    `json:"downTotal"`
	ActiveCore  string   `json:"activeCore,omitempty"` // canonical: "xray", "singbox", "hysteria", or ""
	ActiveIPs   []string `json:"activeIps,omitempty"`
	Online      bool     `json:"online"`
}

// UnifiedTrafficDeltasResult contains wrap-safe client/outbound deltas plus active non-loopback session IPs.
type UnifiedTrafficDeltasResult struct {
	Success       bool                        `json:"success"`
	TimestampUnix int64                       `json:"timestampUnix"`
	Deltas        []ClientTrafficDelta        `json:"deltas"`
	SessionIPs    map[string]map[string]int64 `json:"sessionIps,omitempty"`
	Error         string                      `json:"error,omitempty"`
}

// CanonicalCoreName normalizes any core identifier string to "singbox", "hysteria", or "xray".
func CanonicalCoreName(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case low == "":
		return ""
	case strings.Contains(low, "sing"):
		return "singbox"
	case strings.Contains(low, "hysteria") || low == "hy2":
		return "hysteria"
	default:
		return "xray"
	}
}

// ResetTrafficBaseline clears stored cumulative traffic baselines (used after DB/core full reset).
func (c *Controller) ResetTrafficBaseline() {
	c.trafficDeltaMu.Lock()
	defer c.trafficDeltaMu.Unlock()
	c.lastTrafficBaseline = nil
}

// SyncClientTrafficBaseline updates the baseline for one client key from live unified traffic without discarding other clients' pending deltas.
func (c *Controller) SyncClientTrafficBaseline(clientKey string) {
	key := strings.TrimSpace(clientKey)
	if key == "" {
		return
	}
	snapshot, err := c.GetUnifiedTraffic()
	if err != nil || len(snapshot) == 0 {
		return
	}
	matchedKey := ""
	var st ClientTraffic
	if exact, ok := snapshot[key]; ok {
		matchedKey = key
		st = exact
	} else {
		for k, v := range snapshot {
			if strings.EqualFold(k, key) {
				matchedKey = k
				st = v
				break
			}
		}
	}
	if matchedKey == "" {
		return
	}
	c.SetClientTrafficBaseline(matchedKey, st.UpBytes, st.DownBytes)
}

// SetClientTrafficBaseline stores cumulative up/down counters for a single key in lastTrafficBaseline.
func (c *Controller) SetClientTrafficBaseline(key string, upBytes, downBytes int64) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	if upBytes < 0 {
		upBytes = 0
	}
	if downBytes < 0 {
		downBytes = 0
	}
	c.trafficDeltaMu.Lock()
	defer c.trafficDeltaMu.Unlock()
	if c.lastTrafficBaseline == nil {
		c.lastTrafficBaseline = make(map[string][2]int64)
	}
	c.lastTrafficBaseline[key] = [2]int64{upBytes, downBytes}
}

// ComputeTrafficDeltas computes wrap-safe upload/download deltas against prior snapshots and enriches canonical core attribution.
func (c *Controller) ComputeTrafficDeltas(snapshot map[string]ClientTraffic, sessions []*SessionInfo) *UnifiedTrafficDeltasResult {
	nowUnix := time.Now().Unix()
	res := &UnifiedTrafficDeltasResult{
		Success:       true,
		TimestampUnix: nowUnix,
		Deltas:        []ClientTrafficDelta{},
		SessionIPs:    make(map[string]map[string]int64),
	}

	activeCoreByEmail := make(map[string]string, len(sessions))
	for _, s := range sessions {
		if s == nil {
			continue
		}
		email := strings.TrimSpace(s.Email)
		if email == "" {
			continue
		}
		if core := CanonicalCoreName(s.Core); core != "" {
			activeCoreByEmail[email] = core
		}
		ip := strings.TrimSpace(s.IP)
		if ip != "" && ip != "127.0.0.1" && ip != "::1" {
			ipMap := res.SessionIPs[email]
			if ipMap == nil {
				ipMap = make(map[string]int64)
				res.SessionIPs[email] = ipMap
			}
			ts := s.LastSeenAt
			if ts <= 0 {
				ts = nowUnix
			}
			ipMap[ip] = ts
		}
	}

	if len(snapshot) == 0 {
		return res
	}

	c.trafficDeltaMu.Lock()
	defer c.trafficDeltaMu.Unlock()
	if c.lastTrafficBaseline == nil {
		c.lastTrafficBaseline = make(map[string][2]int64, len(snapshot))
	}

	keys := make([]string, 0, len(snapshot))
	for k := range snapshot {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		st := snapshot[key]
		up := st.UpBytes
		if up < 0 {
			up = 0
		}
		down := st.DownBytes
		if down < 0 {
			down = 0
		}

		prev := c.lastTrafficBaseline[key]
		prevUp, prevDown := prev[0], prev[1]
		upDelta := up - prevUp
		if up < prevUp {
			upDelta = up
		}
		downDelta := down - prevDown
		if down < prevDown {
			downDelta = down
		}
		c.lastTrafficBaseline[key] = [2]int64{up, down}

		if upDelta <= 0 && downDelta <= 0 {
			continue
		}

		entry := ClientTrafficDelta{
			Key:        key,
			Kind:       "client",
			UpDelta:    upDelta,
			DownDelta:  downDelta,
			UpTotal:    up,
			DownTotal:  down,
			ActiveIPs:  append([]string(nil), st.ActiveIPs...),
			Online:     st.Online,
			ActiveCore: activeCoreByEmail[key],
		}
		if strings.HasPrefix(key, "outbound:") {
			entry.Kind = "outbound"
			entry.OutboundTag = strings.TrimSpace(strings.TrimPrefix(key, "outbound:"))
		} else {
			entry.Email = key
		}
		res.Deltas = append(res.Deltas, entry)
	}

	return res
}

// GetUnifiedTrafficDeltas polls unified traffic across all cores and returns wrap-safe incremental deltas.
func (c *Controller) GetUnifiedTrafficDeltas() (*UnifiedTrafficDeltasResult, error) {
	snapshot, err := c.GetUnifiedTraffic()
	if err != nil {
		return &UnifiedTrafficDeltasResult{
			Success:       false,
			TimestampUnix: time.Now().Unix(),
			Deltas:        []ClientTrafficDelta{},
			Error:         err.Error(),
		}, err
	}
	sessions := GetSessionTracker().GetActiveSessions()
	return c.ComputeTrafficDeltas(snapshot, sessions), nil
}
