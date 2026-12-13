package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetTUICCapability returns TUIC v5 capability matrix definitions for Sing-box 1.14.7.
func GetTUICCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	streamGroups := []types.FieldGroup{
		{
			ID:               "tuic_settings_group",
			Title:            "TUIC v5 Settings",
			SupportedEngines: sbEng,
			Fields: []types.FormField{
				{
					ID:               "tuic_congestion_control",
					TargetField:      "streamSettings.tuic.congestionControl",
					Type:             "select",
					Label:            i18n.T(loc, "UI_FIELD_TUIC_CC"),
					Default:          "bbr",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					Options:          sbfields.OutboundTUICCongestionOptions(),
				},
				{
					ID:               "tuic_zero_rtt",
					TargetField:      "streamSettings.tuic.zeroRttHandshake",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_TUIC_ZERO_RTT"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "tuic_auth_timeout",
					TargetField:      "streamSettings.tuic.authTimeout",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_TUIC_AUTH_TIMEOUT"),
					Placeholder:      "3s",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "tuic_heartbeat",
					TargetField:      "streamSettings.tuic.heartbeat",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_TUIC_HEARTBEAT"),
					Placeholder:      "10s",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
			},
		},
	}
	streamGroups = append(streamGroups, sbfields.BuildInboundTLSGroup(lang)...)
	streamGroups = append(streamGroups, buildInboundQUICOptionsGroup(lang, "tuic_quic", "streamSettings.tuic"))
	streamGroups = append(streamGroups, sbfields.BuildInboundDialerMuxGroup(lang, false)...)

	return types.ProtocolCapability{
		Protocol:            ast.ProtoTUIC,
		DisplayName:         "TUIC v5",
		Description:         i18n.T(loc, "PROTO_TUIC_DESC"),
		DefaultPort:         8443,
		DefaultTransport:    "quic",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"quic"},
		EngineTransports:    map[string][]string{"sing-box": {"quic"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Features:            []string{"tuic_v5"},
		Tabs:                []string{"basic", "stream", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTab(lang, ast.ProtoTUIC, 8443),
			{
				ID:               "stream",
				Title:            i18n.T(loc, "UI_TAB_STREAM"),
				Icon:             "fa-wave-square",
				SupportedEngines: sbEng,
				Groups:           streamGroups,
			},
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}
