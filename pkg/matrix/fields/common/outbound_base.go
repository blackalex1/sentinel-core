package common

import (
	"sort"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// OutboundVLESSFlowOptions returns selectable VLESS XTLS flow options.
func OutboundVLESSFlowOptions(lang string) []types.SelectOption {
	loc := i18n.Locale(lang)
	return []types.SelectOption{
		{Value: "", Label: i18n.T(loc, "UI_OPT_NO_FLOW")},
		{Value: "xtls-rprx-vision", Label: "xtls-rprx-vision", SupportedEngines: []string{"xray-core", "sing-box"}},
		{Value: "xtls-rprx-vision-udp443", Label: "xtls-rprx-vision-udp443", SupportedEngines: []string{"xray-core"}},
	}
}

// OutboundVLESSEncryptionOptions returns preset VLESS encryption options.
func OutboundVLESSEncryptionOptions(lang string) []types.SelectOption {
	loc := i18n.Locale(lang)
	return []types.SelectOption{
		{Value: "none", Label: "none (" + i18n.T(loc, "UI_OPT_NO_ENCRYPTION") + ")"},
	}
}

// OutboundFingerprintValues returns the canonical uTLS fingerprint list (no bogus browsers like opera).
func OutboundFingerprintValues() []string {
	return []string{
		"chrome",
		"firefox",
		"safari",
		"ios",
		"android",
		"edge",
		"360",
		"qq",
		"random",
		"randomized",
	}
}

// OutboundFingerprintOptions returns supported uTLS client fingerprint presets.
func OutboundFingerprintOptions() []types.SelectOption {
	labels := map[string]string{
		"chrome":     "Chrome",
		"firefox":    "Firefox",
		"safari":     "Safari",
		"ios":        "iOS",
		"android":    "Android",
		"edge":       "Edge",
		"360":        "360",
		"qq":         "QQ",
		"random":     "Random",
		"randomized": "Randomized",
	}
	vals := OutboundFingerprintValues()
	opts := make([]types.SelectOption, 0, len(vals))
	for _, v := range vals {
		opts = append(opts, types.SelectOption{
			Value:            v,
			Label:            labels[v],
			SupportedEngines: []string{"xray-core", "sing-box"},
		})
	}
	return opts
}

// OutboundALPNOptions returns standard ALPN protocol preset combinations.
func OutboundALPNOptions(lang string) []types.SelectOption {
	loc := i18n.Locale(lang)
	return []types.SelectOption{
		{Value: "", Label: i18n.T(loc, "UI_OPT_AUTO_DEFAULT")},
		{Value: "h2,http/1.1", Label: "h2, http/1.1"},
		{Value: "h2", Label: "h2 (HTTP/2)"},
		{Value: "http/1.1", Label: "http/1.1"},
		{Value: "h3", Label: "h3 (HTTP/3)"},
		{Value: "h3,h2,http/1.1", Label: "h3, h2, http/1.1"},
	}
}

// OutboundHysteriaALPNOptions returns ALPN presets tailored for QUIC / Hysteria 2.
func OutboundHysteriaALPNOptions(lang string) []types.SelectOption {
	loc := i18n.Locale(lang)
	return []types.SelectOption{
		{Value: "", Label: i18n.T(loc, "UI_OPT_AUTO_DEFAULT")},
		{Value: "h3", Label: "h3 (HTTP/3)"},
		{Value: "h3,h2", Label: "h3, h2"},
	}
}

// OutboundTCPHeaderTypeOptions returns TCP header obfuscation presets (Xray-core).
func OutboundTCPHeaderTypeOptions(lang string) []types.SelectOption {
	loc := i18n.Locale(lang)
	return []types.SelectOption{
		{Value: "", Label: i18n.T(loc, "UI_OPT_HEADER_NONE")},
		{Value: "http", Label: i18n.T(loc, "UI_OPT_HEADER_HTTP"), SupportedEngines: []string{"xray-core"}},
	}
}

// OutboundXHTTPModeOptions returns xHTTP/SplitHTTP stream modes supported by Xray-core.
func OutboundXHTTPModeOptions() []types.SelectOption {
	return []types.SelectOption{
		{Value: "auto", Label: "auto", SupportedEngines: []string{"xray-core"}},
		{Value: "packet-up", Label: "packet-up", SupportedEngines: []string{"xray-core"}},
		{Value: "stream-up", Label: "stream-up", SupportedEngines: []string{"xray-core"}},
		{Value: "stream-one", Label: "stream-one", SupportedEngines: []string{"xray-core"}},
	}
}

// OutboundNetworkOptions maps supported transport identifiers to display SelectOptions.
func OutboundNetworkOptions(transports []string) []types.SelectOption {
	return OutboundNetworkOptionsFor(transports, nil)
}

// OutboundNetworkOptionsFor maps supported transport identifiers with optional per-engine tags.
func OutboundNetworkOptionsFor(transports []string, engineTransports map[string][]string) []types.SelectOption {
	labels := map[string]string{
		"tcp":         "TCP",
		"ws":          "WebSocket (WS)",
		"grpc":        "gRPC",
		"httpupgrade": "HTTPUpgrade",
		"xhttp":       "XHTTP / Split-HTTP",
		"splithttp":   "SplitHTTP",
		"h2":          "HTTP/2 (H2)",
		"http":        "HTTP/2 (HTTP)",
		"quic":        "QUIC",
		"kcp":         "mKCP",
		"mkcp":        "mKCP",
		"hysteria":    "Hysteria 2 (Xray)",
		"masque":      "MASQUE",
	}
	opts := make([]types.SelectOption, 0, len(transports))
	for _, t := range transports {
		label, ok := labels[t]
		if !ok {
			label = t
		}
		engines := filterSupportingEngines(t, engineTransports)
		opts = append(opts, types.SelectOption{
			Value:            t,
			Label:            label,
			SupportedEngines: engines,
		})
	}
	return opts
}

// OutboundSecurityOptions builds security select options tagged with SupportedEngines.
func OutboundSecurityOptions(securities []string, engineSecurity map[string][]string, lang string) []types.SelectOption {
	loc := i18n.Locale(lang)
	labels := map[string]string{
		"reality":   "REALITY",
		"tls":       "TLS",
		"shadowtls": "ShadowTLS",
		"none":      "None (" + i18n.T(loc, "UI_OPT_NO_ENCRYPTION") + ")",
	}
	opts := make([]types.SelectOption, 0, len(securities))
	for _, s := range securities {
		label, ok := labels[s]
		if !ok {
			label = s
		}
		engines := filterSupportingEngines(s, engineSecurity)
		opts = append(opts, types.SelectOption{
			Value:            s,
			Label:            label,
			SupportedEngines: engines,
		})
	}
	return opts
}

func filterSupportingEngines(target string, engineMap map[string][]string) []string {
	if len(engineMap) == 0 {
		return nil
	}
	var engines []string
	for eng, list := range engineMap {
		for _, item := range list {
			if item == target {
				engines = append(engines, eng)
				break
			}
		}
	}
	sort.Strings(engines)
	return engines
}

// BuildOutboundPinSHA256Field builds the shared pinnedPeerCertSha256 FormField for Xray/Hysteria2 outbounds.
func BuildOutboundPinSHA256Field(lang string, engines []string, showIf map[string]interface{}) types.FormField {
	loc := i18n.Locale(lang)
	return types.FormField{
		ID:               "ob-pin-sha256",
		TargetField:      "pinnedPeerCertSha256",
		Type:             "text",
		Label:            i18n.T(loc, "UI_FIELD_PIN_SHA256"),
		Placeholder:      "SHA256 Fingerprint",
		SupportedEngines: engines,
		ShowIf:           showIf,
		GridColumn:       "col-6",
	}
}

// BuildOutboundAllowInsecureField builds the shared allowInsecure checkbox FormField scoped to cores that still support it.
func BuildOutboundAllowInsecureField(lang string, engines []string, showIf map[string]interface{}, gridColumn string) types.FormField {
	loc := i18n.Locale(lang)
	if gridColumn == "" {
		gridColumn = "col-6"
	}
	return types.FormField{
		ID:               "ob-insecure",
		TargetField:      "allowInsecure",
		Type:             "checkbox",
		Label:            i18n.T(loc, "UI_FIELD_ALLOW_INSECURE"),
		Default:          false,
		SupportedEngines: engines,
		ShowIf:           showIf,
		GridColumn:       gridColumn,
	}
}

// BuildOutboundFallbackTab returns the standard fallback and failover route tab definition.
func BuildOutboundFallbackTab(lang string) types.TabDefinition {
	loc := i18n.Locale(lang)
	return types.TabDefinition{
		ID:    "fallbacks",
		Title: i18n.T(loc, "UI_TAB_FALLBACKS"),
		Icon:  "fa-shield-halved",
		Groups: []types.FieldGroup{
			{
				ID:          "fallback_group",
				Title:       i18n.T(loc, "UI_GROUP_FALLBACKS"),
				Description: i18n.T(loc, "UI_GROUP_FALLBACKS_DESC"),
				Fields: []types.FormField{
					{
						ID:          "fallback_outbound",
						TargetField: "fallback_outbound",
						Type:        "select",
						Label:       i18n.T(loc, "UI_FIELD_FALLBACK_ROUTE"),
						HelpText:    i18n.T(loc, "UI_HELP_FALLBACK_ROUTE"),
						GridColumn:  "col-12",
					},
					{
						ID:          "backup_outbounds",
						TargetField: "backup_outbounds",
						Type:        "backup_outbounds_list",
						Label:       i18n.T(loc, "UI_FIELD_BACKUP_OUTBOUNDS"),
						HelpText:    i18n.T(loc, "UI_HELP_BACKUP_OUTBOUNDS"),
						GridColumn:  "col-12",
					},
					{
						ID:          "fallback_strategy",
						TargetField: "fallback_strategy",
						Type:        "select",
						Label:       i18n.T(loc, "UI_FIELD_FALLBACK_STRATEGY"),
						HelpText:    i18n.T(loc, "UI_HELP_FALLBACK_STRATEGY"),
						Default:     "priority",
						Options: []types.SelectOption{
							{Value: "priority", Label: i18n.T(loc, "UI_STRATEGY_PRIORITY")},
							{Value: "least_ping", Label: i18n.T(loc, "UI_STRATEGY_LEAST_PING")},
							{Value: "round_robin", Label: i18n.T(loc, "UI_STRATEGY_ROUND_ROBIN")},
						},
						GridColumn: "col-12",
					},
					{
						ID:          "health_check_interval",
						TargetField: "health_check_interval",
						Type:        "number",
						Label:       i18n.T(loc, "UI_FIELD_HEALTH_CHECK_INT"),
						HelpText:    i18n.T(loc, "UI_HELP_HEALTH_CHECK_INT"),
						Default:     30,
						GridColumn:  "col-6",
					},
					{
						ID:          "health_check_url",
						TargetField: "health_check_url",
						Type:        "text",
						Label:       i18n.T(loc, "UI_FIELD_HEALTH_CHECK_URL"),
						Placeholder: "https://www.gstatic.com/generate_204",
						GridColumn:  "col-6",
					},
				},
			},
		},
	}
}
