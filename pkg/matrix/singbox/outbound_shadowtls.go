package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetOutboundShadowTLSCapability returns the ShadowTLS outbound UI schema capability (Sing-box only).
func GetOutboundShadowTLSCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoShadowTLS,
		DisplayName:         "ShadowTLS",
		Description:         i18n.T(loc, "UI_OUTBOUND_SHADOWTLS_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp"},
		EngineTransports: map[string][]string{
			"sing-box": {"tcp"},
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
								Placeholder:      "shadowtls-out",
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
								ID:               "ob-shadowtls-version",
								TargetField:      "shadowTlsVersion",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_SHADOWTLS_VERSION"),
								Options:          sbfields.OutboundShadowTLSVersionOptions(),
								Default:          "3",
								SupportedEngines: sbEng,
								GridColumn:       "col-4",
							},
							{
								ID:               "ob-password",
								TargetField:      "password",
								Type:             "password",
								Label:            i18n.T(loc, "UI_FIELD_PASSWORD"),
								SupportedEngines: sbEng,
								GridColumn:       "col-8",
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
								Label:            i18n.T(loc, "UI_FIELD_SHADOWTLS_SNI"),
								Placeholder:      "handshake.example.com",
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-fp",
								TargetField:      "fingerprint",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_FINGERPRINT"),
								Options:          common.OutboundFingerprintOptions(),
								Default:          "chrome",
								SupportedEngines: sbEng,
								GridColumn:       "col-6",
							},
						}, sbfields.BuildOutboundTLSExtraFields(lang)...),
					},
				},
			},
			common.BuildOutboundFallbackTab(lang),
			sbfields.BuildOutboundAdvancedTab(lang, false),
		},
	}
}
