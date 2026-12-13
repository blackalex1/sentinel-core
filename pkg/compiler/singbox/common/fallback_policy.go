package common

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/matrix"
)

const (
	DefaultSingboxProbeURL      = "https://www.gstatic.com/generate_204"
	DefaultSingboxProbeInterval = 30
	DefaultSingboxToleranceMs   = 50
)

// IsStrictPriorityStrategy reports whether strategy requests strict primary-first failover.
func IsStrictPriorityStrategy(strategy string) bool {
	s := strings.ToLower(strings.TrimSpace(strategy))
	return s == "" || s == "priority" || s == "primary" || s == "fallback"
}

// IsRoundRobinStrategy reports whether strategy requests round-robin or random balancing.
func IsRoundRobinStrategy(strategy string) bool {
	s := strings.ToLower(strings.TrimSpace(strategy))
	return s == "load_balance" || s == "round_robin" || s == "random"
}

// NormalizeProbeInterval clamps interval into [5, 3600] seconds, defaulting to 30s.
func NormalizeProbeInterval(probeInterval int) int {
	if probeInterval <= 0 {
		return DefaultSingboxProbeInterval
	}
	if probeInterval < 5 {
		return 5
	}
	if probeInterval > 3600 {
		return 3600
	}
	return probeInterval
}

// CollectFallbackStrategyWarnings returns compatibility warnings when Sing-box adapts a failover strategy.
func CollectFallbackStrategyWarnings(strategy string, clashManaged bool) []matrix.NegotiationWarning {
	var warnings []matrix.NegotiationWarning
	if IsRoundRobinStrategy(strategy) {
		warnings = append(warnings, matrix.NegotiationWarning{
			Feature: matrix.Feature("fallback_strategy:" + strings.TrimSpace(strategy)),
			Message: "sing-box does not natively support round-robin/random outbound groups; using least-latency urltest with 50ms tolerance",
			Action:  "downgrade_to_urltest_least_ping",
		})
	} else if IsStrictPriorityStrategy(strategy) && !clashManaged {
		warnings = append(warnings, matrix.NegotiationWarning{
			Feature: matrix.Feature("fallback_strategy:priority"),
			Message: "strict priority without Clash API controller falls back to urltest with 50ms tolerance",
			Action:  "downgrade_to_urltest",
		})
	}
	return warnings
}

// ExtractFallbackSettings parses and extracts fallback parameters from settings map.
func ExtractFallbackSettings(sMap map[string]interface{}, tag string) ([]string, string, int, string) {
	var validBackups []string
	probeURL := DefaultSingboxProbeURL
	probeInt := DefaultSingboxProbeInterval
	fallbackStrat := "priority"

	if sMap == nil {
		return validBackups, probeURL, probeInt, fallbackStrat
	}

	if bkRaw, ok := sMap["backup_outbounds"].([]interface{}); ok {
		for _, b := range bkRaw {
			if bStr, ok := b.(string); ok && bStr != "" && bStr != tag {
				validBackups = append(validBackups, bStr)
			}
		}
	} else if bkRaw, ok := sMap["backup_outbounds"].([]string); ok {
		for _, bStr := range bkRaw {
			if bStr != "" && bStr != tag {
				validBackups = append(validBackups, bStr)
			}
		}
	}

	if bkStr, ok := sMap["fallback_outbound"].(string); ok && bkStr != "" && bkStr != tag {
		found := false
		for _, vb := range validBackups {
			if vb == bkStr {
				found = true
				break
			}
		}
		if !found {
			validBackups = append(validBackups, bkStr)
		}
	}

	if u, ok := sMap["health_check_url"].(string); ok && u != "" {
		probeURL = u
	}

	if i, ok := sMap["health_check_interval"].(float64); ok && i > 0 {
		probeInt = int(i)
	} else if i, ok := sMap["health_check_interval"].(int); ok && i > 0 {
		probeInt = i
	}

	if s, ok := sMap["fallback_strategy"].(string); ok && s != "" {
		fallbackStrat = s
	}

	return validBackups, probeURL, probeInt, fallbackStrat
}

// CalculateTolerance determines urltest tolerance in ms according to strategy.
// A 50ms hysteresis threshold avoids both 1ms jitter flapping (0ms) and backup lock-in (5000ms).
func CalculateTolerance(strategy string) int {
	return DefaultSingboxToleranceMs
}
