package security

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// SecurityFieldSchema represents metadata for the UI Settings Tab in Panel / Desktop / Mobile.
type SecurityFieldSchema struct {
	Key          string                 `json:"key"`
	Type         string                 `json:"type"` // boolean, number, string, select, tags
	Label        string                 `json:"label"`
	Description  string                 `json:"description"`
	DefaultValue interface{}            `json:"default_value"`
	Options      []string               `json:"options,omitempty"`
	Category     string                 `json:"category"`
	Validation   map[string]interface{} `json:"validation,omitempty"`
}

// GenerateSecuritySchema returns a dynamic schema describing the UI fields for panel and client apps.
func GenerateSecuritySchema(lang string) []SecurityFieldSchema {
	clean := strings.ToLower(strings.TrimSpace(lang))
	loc := i18n.GetLocale()
	if clean != "" {
		loc = i18n.Locale(clean)
	}

	defs := []struct {
		key      string
		typ      string
		lblKey   string
		descKey  string
		defVal   interface{}
		options  []string
		category string
	}{
		{"port_guard.enabled", "boolean", "SEC_FIELD_PG_ENABLED_LBL", "SEC_FIELD_PG_ENABLED_DESC", true, nil, "port_guard"},
		{"port_guard.sensitive_ports", "tags", "SEC_FIELD_PG_PORTS_LBL", "SEC_FIELD_PG_PORTS_DESC", []int{22, 3389, 8006, 5432, 3306, 27017, 6379, 2375, 2376}, nil, "port_guard"},
		{"port_guard.action", "select", "SEC_FIELD_PG_ACTION_LBL", "SEC_FIELD_PG_ACTION_DESC", "block", []string{"alert", "block", "kill"}, "port_guard"},
		{"port_guard.scan_threshold", "number", "SEC_FIELD_PG_SCAN_LBL", "SEC_FIELD_PG_SCAN_DESC", 5, nil, "port_guard"},
		{"port_guard.auto_ban_scanner", "boolean", "SEC_FIELD_PG_AUTOBAN_LBL", "SEC_FIELD_PG_AUTOBAN_DESC", true, nil, "port_guard"},
		{"rate_limiter.enabled", "boolean", "SEC_FIELD_RL_ENABLED_LBL", "SEC_FIELD_RL_ENABLED_DESC", true, nil, "rate_limiter"},
		{"rate_limiter.requests_per_second", "number", "SEC_FIELD_RL_RPS_LBL", "SEC_FIELD_RL_RPS_DESC", 50.0, nil, "rate_limiter"},
		{"rate_limiter.burst", "number", "SEC_FIELD_RL_BURST_LBL", "SEC_FIELD_RL_BURST_DESC", 100, nil, "rate_limiter"},
		{"rate_limiter.ban_duration_seconds", "number", "SEC_FIELD_RL_BAN_DUR_LBL", "SEC_FIELD_RL_BAN_DUR_DESC", 300, nil, "rate_limiter"},
		{"kill_switch.enabled", "boolean", "SEC_FIELD_KS_ENABLED_LBL", "SEC_FIELD_KS_ENABLED_DESC", true, nil, "kill_switch"},
		{"kill_switch.strict_dns", "boolean", "SEC_FIELD_KS_DNS_LBL", "SEC_FIELD_KS_DNS_DESC", true, nil, "kill_switch"},
		{"kill_switch.block_ipv6", "boolean", "SEC_FIELD_KS_IPV6_LBL", "SEC_FIELD_KS_IPV6_DESC", true, nil, "kill_switch"},
		{"kill_switch.allow_local_lan", "boolean", "SEC_FIELD_KS_LAN_LBL", "SEC_FIELD_KS_LAN_DESC", true, nil, "kill_switch"},
		{"filter.enabled", "boolean", "SEC_FIELD_FLT_ENABLED_LBL", "SEC_FIELD_FLT_ENABLED_DESC", true, nil, "filter"},
		{"filter.block_malware", "boolean", "SEC_FIELD_FLT_MALWARE_LBL", "SEC_FIELD_FLT_MALWARE_DESC", true, nil, "filter"},
		{"filter.block_phishing", "boolean", "SEC_FIELD_FLT_PHISH_LBL", "SEC_FIELD_FLT_PHISH_DESC", true, nil, "filter"},
		{"filter.block_miners", "boolean", "SEC_FIELD_FLT_MINERS_LBL", "SEC_FIELD_FLT_MINERS_DESC", true, nil, "filter"},
		{"filter.block_ads", "boolean", "SEC_FIELD_FLT_ADS_LBL", "SEC_FIELD_FLT_ADS_DESC", false, nil, "filter"},
		{"integrity.block_cloud_metadata", "boolean", "SEC_FIELD_INT_META_LBL", "SEC_FIELD_INT_META_DESC", true, nil, "integrity"},
		{"integrity.sanitize_configs", "boolean", "SEC_FIELD_INT_SAN_LBL", "SEC_FIELD_INT_SAN_DESC", true, nil, "integrity"},
	}

	out := make([]SecurityFieldSchema, 0, len(defs))
	for _, d := range defs {
		out = append(out, SecurityFieldSchema{
			Key:          d.key,
			Type:         d.typ,
			Label:        i18n.T(loc, d.lblKey),
			Description:  i18n.T(loc, d.descKey),
			DefaultValue: d.defVal,
			Options:      d.options,
			Category:     d.category,
		})
	}
	return out
}
