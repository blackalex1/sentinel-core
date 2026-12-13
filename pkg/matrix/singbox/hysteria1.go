package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/inbound"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetHysteria1InboundCapability returns the Sing-box Hysteria v1 inbound capability definition.
func GetHysteria1InboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	secTab := inbound.BuildInboundSecurityTab(lang, []string{"tls"}, map[string][]string{"sing-box": {"tls"}}, "tls", false)

	return types.ProtocolCapability{
		Protocol:            ast.ProtoHysteria1,
		DisplayName:         "Hysteria v1",
		Description:         i18n.T(loc, "PROTO_HYSTERIA1_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "quic",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"quic"},
		EngineTransports:    map[string][]string{"sing-box": {"quic"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Tabs:                []string{"basic", "protocol", "security", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTab(lang, ast.ProtoHysteria1, 443),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-bolt",
				SupportedEngines: sbEng,
				Groups: append([]types.FieldGroup{
					{
						ID:               "hy1_settings_group",
						Title:            i18n.T(loc, "UI_GROUP_HYSTERIA1_SETTINGS"),
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "hy1_up_mbps",
								TargetField:      "settings.up_mbps",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_UP_MBPS"),
								Default:          100,
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
							},
							{
								ID:               "hy1_down_mbps",
								TargetField:      "settings.down_mbps",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_DOWN_MBPS"),
								Default:          100,
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
							},
							{
								ID:               "hy1_obfs",
								TargetField:      "settings.obfs",
								Type:             "password",
								Label:            i18n.T(loc, "UI_FIELD_HY1_OBFS"),
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
							},
						},
					},
					buildInboundQUICOptionsGroup(lang, "hy1_quic", "streamSettings.hysteria"),
				}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
			},
			secTab,
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}

// GetOutboundHysteria1Capability returns the Hysteria v1 outbound UI schema capability for Sing-box.
func GetOutboundHysteria1Capability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoHysteria1,
		DisplayName:         "Hysteria v1",
		Description:         i18n.T(loc, "UI_OUTBOUND_HYSTERIA1_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "quic",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"quic"},
		EngineTransports:    map[string][]string{"sing-box": {"quic"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Tabs:                []string{"basic", "security", "fallbacks", "singbox_advanced"},
		TabDefinitions: []types.TabDefinition{
			{
				ID:    "basic",
				Title: i18n.T(loc, "UI_TAB_BASIC"),
				Icon:  "fa-sliders",
				Groups: []types.FieldGroup{
					{
						ID: "basic_group",
						Fields: []types.FormField{
							{ID: "ob-remark", TargetField: "remark", Type: "text", Label: i18n.T(loc, "UI_FIELD_REMARK"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-tag", TargetField: "tag", Type: "text", Label: i18n.T(loc, "UI_FIELD_TAG"), SupportedEngines: sbEng, Placeholder: "hy1-out", GridColumn: "col-6"},
							{ID: "ob-host", TargetField: "host", Type: "text", Label: i18n.T(loc, "UI_FIELD_SERVER_HOST"), SupportedEngines: sbEng, GridColumn: "col-8"},
							{ID: "ob-port", TargetField: "port", Type: "number", Label: i18n.T(loc, "UI_FIELD_PORT"), SupportedEngines: sbEng, Default: 443, GridColumn: "col-4"},
							{ID: "ob-password", TargetField: "password", Type: "password", Label: i18n.T(loc, "UI_FIELD_HY1_AUTH_STR"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-obfs-pass", TargetField: "obfsPassword", Type: "password", Label: i18n.T(loc, "UI_FIELD_HY1_OBFS"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-up-mbps", TargetField: "upMbps", Type: "number", Label: i18n.T(loc, "UI_FIELD_UP_MBPS"), Default: 100, SupportedEngines: sbEng, GridColumn: "col-4"},
							{ID: "ob-down-mbps", TargetField: "downMbps", Type: "number", Label: i18n.T(loc, "UI_FIELD_DOWN_MBPS"), Default: 100, SupportedEngines: sbEng, GridColumn: "col-4"},
							{ID: "ob-port-hopping", TargetField: "portHopping", Type: "text", Label: i18n.T(loc, "UI_FIELD_PORT_HOPPING"), Placeholder: "20000-50000", SupportedEngines: sbEng, GridColumn: "col-4"},
						},
					},
				},
			},
			{
				ID:    "security",
				Title: i18n.T(loc, "UI_TAB_SECURITY"),
				Icon:  "fa-lock",
				Groups: []types.FieldGroup{
					{
						ID: "security_group",
						Fields: append([]types.FormField{
							{ID: "ob-sni", TargetField: "sni", Type: "text", Label: i18n.T(loc, "UI_FIELD_SNI"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-alpn", TargetField: "alpn", Type: "select", Label: i18n.T(loc, "UI_FIELD_ALPN"), Options: common.OutboundHysteriaALPNOptions(lang), SupportedEngines: sbEng, GridColumn: "col-6"},
							common.BuildOutboundAllowInsecureField(lang, sbEng, nil, "col-6"),
						}, sbfields.BuildOutboundTLSExtraFields(lang)...),
					},
				},
			},
			common.BuildOutboundFallbackTab(lang),
			sbfields.BuildOutboundAdvancedTab(lang, false),
		},
	}
}
