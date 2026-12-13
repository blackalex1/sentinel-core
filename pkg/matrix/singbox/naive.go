package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/inbound"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetNaiveInboundCapability returns the Sing-box NaiveProxy inbound capability definition.
func GetNaiveInboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	secTab := inbound.BuildInboundSecurityTab(lang, []string{"tls"}, map[string][]string{"sing-box": {"tls"}}, "tls", false)

	return types.ProtocolCapability{
		Protocol:            ast.ProtoNaive,
		DisplayName:         "NaiveProxy",
		Description:         i18n.T(loc, "PROTO_NAIVE_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp", "quic"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp", "quic"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Tabs:                []string{"basic", "protocol", "security", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTab(lang, ast.ProtoNaive, 443),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-globe",
				SupportedEngines: sbEng,
				Groups: append([]types.FieldGroup{
					{
						ID:               "naive_settings_group",
						Title:            i18n.T(loc, "UI_GROUP_NAIVE_SETTINGS"),
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "naive_network",
								TargetField:      "settings.network",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_NETWORK"),
								Default:          "",
								GridColumn:       "col-6",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "", Label: "TCP + UDP (Auto)", SupportedEngines: sbEng},
									{Value: "tcp", Label: "TCP (HTTP/2)", SupportedEngines: sbEng},
									{Value: "udp", Label: "UDP (QUIC/HTTP3)", SupportedEngines: sbEng},
								},
							},
							{
								ID:               "naive_quic_cc",
								TargetField:      "settings.quic_congestion_control",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_NAIVE_QUIC_CC"),
								Default:          "bbr",
								GridColumn:       "col-6",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "bbr", Label: "BBR", SupportedEngines: sbEng},
									{Value: "cubic", Label: "CUBIC", SupportedEngines: sbEng},
									{Value: "reno", Label: "Reno", SupportedEngines: sbEng},
								},
							},
						},
					},
				}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
			},
			secTab,
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}

// GetOutboundNaiveCapability returns the NaiveProxy outbound UI schema capability for Sing-box.
func GetOutboundNaiveCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoNaive,
		DisplayName:         "NaiveProxy",
		Description:         i18n.T(loc, "UI_OUTBOUND_NAIVE_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp", "quic"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp", "quic"}},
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
							{ID: "ob-tag", TargetField: "tag", Type: "text", Label: i18n.T(loc, "UI_FIELD_TAG"), SupportedEngines: sbEng, Placeholder: "naive-out", GridColumn: "col-6"},
							{ID: "ob-host", TargetField: "host", Type: "text", Label: i18n.T(loc, "UI_FIELD_SERVER_HOST"), SupportedEngines: sbEng, GridColumn: "col-8"},
							{ID: "ob-port", TargetField: "port", Type: "number", Label: i18n.T(loc, "UI_FIELD_PORT"), SupportedEngines: sbEng, Default: 443, GridColumn: "col-4"},
							{ID: "ob-user", TargetField: "user", Type: "text", Label: i18n.T(loc, "UI_FIELD_USERNAME"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-pass", TargetField: "pass", Type: "password", Label: i18n.T(loc, "UI_FIELD_PASSWORD"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-naive-quic", TargetField: "quic", Type: "checkbox", Label: i18n.T(loc, "UI_FIELD_NAIVE_QUIC"), Default: false, SupportedEngines: sbEng, GridColumn: "col-4"},
							{ID: "ob-naive-udp-over-tcp", TargetField: "udpOverTcp", Type: "checkbox", Label: i18n.T(loc, "UI_FIELD_SB_UDP_OVER_TCP"), Default: false, SupportedEngines: sbEng, GridColumn: "col-4"},
							{
								ID:               "ob-naive-quic-cc",
								TargetField:      "quicCongestionControl",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_NAIVE_QUIC_CC"),
								Default:          "bbr",
								SupportedEngines: sbEng,
								GridColumn:       "col-4",
								Options: []types.SelectOption{
									{Value: "bbr", Label: "BBR", SupportedEngines: sbEng},
									{Value: "cubic", Label: "CUBIC", SupportedEngines: sbEng},
									{Value: "reno", Label: "Reno", SupportedEngines: sbEng},
								},
							},
							{ID: "ob-naive-insecure-conc", TargetField: "insecureConcurrency", Type: "number", Label: i18n.T(loc, "UI_FIELD_NAIVE_INSECURE_CONC"), Placeholder: "0", SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-naive-headers", TargetField: "headers", Type: "kv_headers", Label: i18n.T(loc, "UI_FIELD_NAIVE_HEADERS"), SupportedEngines: sbEng, GridColumn: "col-6"},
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
							{ID: "ob-alpn", TargetField: "alpn", Type: "select", Label: i18n.T(loc, "UI_FIELD_ALPN"), Options: common.OutboundALPNOptions(lang), SupportedEngines: sbEng, GridColumn: "col-6"},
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
