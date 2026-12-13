package outbounds

import (
	"fmt"
	"strings"
)

// ExtractFallbackSettings extracts backup nodes, probe URL, interval, and strategy.
func ExtractFallbackSettings(settingsMap map[string]interface{}, tag string) ([]string, string, string, string) {
	var backups []string
	seen := map[string]bool{tag: true, "": true}
	probeURL := "https://www.gstatic.com/generate_204"
	probeInterval := "15s"
	strategy := "priority"

	if settingsMap == nil {
		return backups, probeURL, probeInterval, strategy
	}

	addBackup := func(b string) {
		trimmed := strings.TrimSpace(b)
		if !seen[trimmed] {
			seen[trimmed] = true
			backups = append(backups, trimmed)
		}
	}

	if fbStr, ok := settingsMap["fallback_outbound"].(string); ok && fbStr != "" {
		addBackup(fbStr)
	}

	if backupsRaw, ok := settingsMap["backup_outbounds"]; ok {
		switch v := backupsRaw.(type) {
		case []interface{}:
			for _, b := range v {
				if bStr, ok := b.(string); ok {
					addBackup(bStr)
				}
			}
		case []string:
			for _, b := range v {
				addBackup(b)
			}
		case string:
			for _, part := range strings.Split(v, ",") {
				addBackup(part)
			}
		}
	}

	if pURL, ok := settingsMap["health_check_url"].(string); ok && pURL != "" {
		probeURL = pURL
	}
	if pInt, ok := settingsMap["health_check_interval"].(float64); ok && pInt > 0 {
		probeInterval = fmt.Sprintf("%ds", int(pInt))
	} else if pInt, ok := settingsMap["health_check_interval"].(int); ok && pInt > 0 {
		probeInterval = fmt.Sprintf("%ds", pInt)
	}

	if s, ok := settingsMap["fallback_strategy"].(string); ok && s != "" {
		strategy = s
	}

	return backups, probeURL, probeInterval, strategy
}

// BuildBalancer creates an Xray balancer object based on strategy.
func BuildBalancer(tag string, balancerTag string, backups []string, strategy string) map[string]interface{} {
	strat := strings.ToLower(strings.TrimSpace(strategy))

	if strat == "least_ping" {
		return map[string]interface{}{
			"tag":      balancerTag,
			"selector": append([]string{tag}, backups...),
			"strategy": map[string]interface{}{
				"type": "leastPing",
			},
		}
	}

	if strat == "round_robin" || strat == "random" || strat == "load_balance" {
		return map[string]interface{}{
			"tag":      balancerTag,
			"selector": append([]string{tag}, backups...),
			"strategy": map[string]interface{}{
				"type": "random",
			},
		}
	}

	// Default: Strict Priority (Primary / Fallback)
	fallbackTag := backups[0]
	return map[string]interface{}{
		"tag":         balancerTag,
		"selector":    []string{tag},
		"fallbackTag": fallbackTag,
		"strategy": map[string]interface{}{
			"type": "leastPing",
		},
	}
}

// BuildObservatory creates a deduplicated observatory config.
func BuildObservatory(subjects []string, probeURL string, probeInterval string) map[string]interface{} {
	seen := make(map[string]bool)
	var uniqueSubjects []string
	for _, s := range subjects {
		if !seen[s] && s != "" {
			seen[s] = true
			uniqueSubjects = append(uniqueSubjects, s)
		}
	}

	if len(uniqueSubjects) == 0 {
		return nil
	}

	return map[string]interface{}{
		"subjectSelector":   uniqueSubjects,
		"probeUrl":          probeURL,
		"probeInterval":     probeInterval,
		"enableConcurrency": true,
	}
}
