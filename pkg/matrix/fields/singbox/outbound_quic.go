package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// OutboundTUICCongestionOptions returns congestion control algorithms for TUIC (sing-box).
func OutboundTUICCongestionOptions() []types.SelectOption {
	return []types.SelectOption{
		{Value: "bbr", Label: "BBR", SupportedEngines: []string{"sing-box"}},
		{Value: "cubic", Label: "CUBIC", SupportedEngines: []string{"sing-box"}},
		{Value: "new_reno", Label: "New Reno", SupportedEngines: []string{"sing-box"}},
	}
}

// OutboundTUICUDPRelayOptions returns UDP relay modes for TUIC (sing-box).
func OutboundTUICUDPRelayOptions() []types.SelectOption {
	return []types.SelectOption{
		{Value: "native", Label: "Native", SupportedEngines: []string{"sing-box"}},
		{Value: "quic", Label: "QUIC", SupportedEngines: []string{"sing-box"}},
	}
}

// OutboundShadowTLSVersionOptions returns supported ShadowTLS handshake versions (sing-box).
func OutboundShadowTLSVersionOptions() []types.SelectOption {
	return []types.SelectOption{
		{Value: "3", Label: "v3", SupportedEngines: []string{"sing-box"}},
		{Value: "2", Label: "v2", SupportedEngines: []string{"sing-box"}},
		{Value: "1", Label: "v1", SupportedEngines: []string{"sing-box"}},
	}
}

// BuildOutboundQUICFields returns shared Sing-box QUIC tuning fields for TUIC and Hysteria 2 outbounds.
func BuildOutboundQUICFields(lang string) []types.FormField {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	return []types.FormField{
		{
			ID:               "ob-sb-quic-idle-timeout",
			TargetField:      "quicMaxIdleTimeout",
			Type:             "text",
			Label:            i18n.T(loc, "UI_HY_QUIC_MAX_IDLE_TIMEOUT"),
			Placeholder:      "30s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
		},
		{
			ID:               "ob-sb-quic-keepalive",
			TargetField:      "quicKeepAlivePeriod",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_SB_QUIC_KEEPALIVE"),
			Placeholder:      "10s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
		},
		{
			ID:               "ob-sb-quic-disable-pmtud",
			TargetField:      "disablePathMtuDiscovery",
			Type:             "checkbox",
			Label:            i18n.T(loc, "UI_HY_QUIC_DISABLE_PMTUD"),
			Default:          false,
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
		},
		{
			ID:               "ob-sb-quic-stream-win",
			TargetField:      "quicInitStreamReceiveWindow",
			Type:             "number",
			Label:            i18n.T(loc, "UI_HY_QUIC_INIT_STREAM_WIN"),
			Placeholder:      "8388608",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
		},
		{
			ID:               "ob-sb-quic-conn-win",
			TargetField:      "quicInitConnReceiveWindow",
			Type:             "number",
			Label:            i18n.T(loc, "UI_HY_QUIC_INIT_CONN_WIN"),
			Placeholder:      "20971520",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
		},
	}
}
