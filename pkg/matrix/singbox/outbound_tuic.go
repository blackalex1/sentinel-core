package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetOutboundTUICCapability returns the TUIC v5 outbound UI schema capability (Sing-box only).
func GetOutboundTUICCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoTUIC,
		DisplayName:         "TUIC v5",
		Description:         i18n.T(loc, "UI_OUTBOUND_TUIC_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "quic",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"quic"},
		EngineTransports: map[string][]string{
			"sing-box": {"quic"},
		},
		SupportedSecurity: []string{"tls"},
		EngineSecurity: map[string][]string{
			"sing-box": {"tls"},
		},
		Tabs: []string{"basic", "security", "fallbacks", "singbox_advanced"},
		TabDefinitions: []types.TabDefinition{
			{
				ID:    "basic",
				Title: i18n.T(loc, "UI_TAB_BASIC"),
				Icon:  "fa-sliders",
				Groups: []types.FieldGroup{
					{
						ID: "basic_group",
						Fields: []types.FormField{
							{
								ID:               "ob-remark",
								TargetField:      "remark",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_REMARK"),
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-tag",
								TargetField:      "tag",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_TAG"),
								SupportedEngines: sbEng,
								Placeholder:      "tuic-out",
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-host",
								TargetField:      "host",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SERVER_HOST"),
								SupportedEngines: sbEng,
								GridColumn:       "col-8",
							},
							{
								ID:               "ob-port",
								TargetField:      "port",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_PORT"),
								SupportedEngines: sbEng,
								Default:          443,
								GridColumn:       "col-4",
							},
							{
								ID:               "ob-uuid",
								TargetField:      "uuid",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_UUID"),
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-password",
								TargetField:      "password",
								Type:             "password",
								Label:            i18n.T(loc, "UI_FIELD_PASSWORD"),
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-tuic-cc",
								TargetField:      "congestionControl",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_TUIC_CC"),
								Options:          sbfields.OutboundTUICCongestionOptions(),
								Default:          "bbr",
								SupportedEngines: sbEng,
								GridColumn:       "col-4",
							},
							{
								ID:               "ob-tuic-udp-relay",
								TargetField:      "udpRelayMode",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_TUIC_UDP_RELAY"),
								Options:          sbfields.OutboundTUICUDPRelayOptions(),
								Default:          "native",
								SupportedEngines: sbEng,
								GridColumn:       "col-4",
							},
							{
								ID:               "ob-tuic-heartbeat",
								TargetField:      "heartbeat",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_TUIC_HEARTBEAT"),
								Placeholder:      "10s",
								SupportedEngines: sbEng,
								GridColumn:       "col-4",
							},
							{
								ID:               "ob-tuic-zero-rtt",
								TargetField:      "zeroRttHandshake",
								Type:             "checkbox",
								Label:            i18n.T(loc, "UI_FIELD_TUIC_ZERO_RTT"),
								Default:          false,
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-tuic-udp-over-stream",
								TargetField:      "udpOverStream",
								Type:             "checkbox",
								Label:            i18n.T(loc, "UI_FIELD_TUIC_UDP_OVER_STREAM"),
								Default:          false,
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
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
							{
								ID:               "ob-sni",
								TargetField:      "sni",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SNI"),
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-alpn",
								TargetField:      "alpn",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_ALPN"),
								Options:          common.OutboundHysteriaALPNOptions(lang),
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							common.BuildOutboundAllowInsecureField(lang, sbEng, nil, "col-6"),
						}, append(sbfields.BuildOutboundTLSExtraFields(lang), sbfields.BuildOutboundQUICFields(lang)...)...),
					},
				},
			},
			common.BuildOutboundFallbackTab(lang),
			sbfields.BuildOutboundAdvancedTab(lang, false),
		},
	}
}
