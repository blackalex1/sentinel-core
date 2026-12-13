package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	xrfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/xray"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetOutboundHTTPCapability returns the capability definition for HTTP outbound
func GetOutboundHTTPCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:         "http",
		DisplayName:      "HTTP Proxy",
		Description:      i18n.T(loc, "UI_OUTBOUND_HTTP_DESC"),
		DefaultPort:      8080,
		SupportedEngines: []string{"xray-core", "sing-box"},
		SupportedSecurity:   []string{"none", "tls"},
		EngineSecurity: map[string][]string{
			"xray-core": {"none"},
			"sing-box":  {"none", "tls"},
		},
		Tabs:             []string{"basic", "security", "fallbacks", "xray_advanced", "singbox_advanced"},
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
								ID:          "ob-remark",
								TargetField: "remark",
								Type:        "text",
								Label:       i18n.T(loc, "UI_FIELD_REMARK"),
								Placeholder: "http-proxy",
								GridColumn:  "col-6",
							},
							{
								ID:          "ob-tag",
								TargetField: "tag",
								Type:        "text",
								Label:       i18n.T(loc, "UI_FIELD_TAG"),
								Placeholder: "http-out",
								GridColumn:  "col-6",
							},
							{
								ID:          "ob-host",
								TargetField: "host",
								Type:        "text",
								Label:       i18n.T(loc, "UI_FIELD_SERVER_HOST"),
								Placeholder: "127.0.0.1",
								GridColumn:  "col-8",
							},
							{
								ID:          "ob-port",
								TargetField: "port",
								Type:        "text",
								Label:       i18n.T(loc, "UI_FIELD_PORT"),
								Default:     8080,
								GridColumn:  "col-4",
							},
							{
								ID:          "ob-user",
								TargetField: "user",
								Type:        "text",
								Label:       i18n.T(loc, "UI_FIELD_USERNAME"),
								Placeholder: "user (optional)",
								GridColumn:  "col-6",
							},
							{
								ID:          "ob-pass",
								TargetField: "pass",
								Type:        "password",
								Label:       i18n.T(loc, "UI_FIELD_PASSWORD"),
								Placeholder: "pass (optional)",
								GridColumn:  "col-6",
							},
							{
								ID:               "ob-user-level",
								TargetField:      "userLevel",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_USER_LEVEL"),
								Default:          0,
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-12",
							},
						},
					},
				},
			},
			{
				ID:               "security",
				Title:            i18n.T(loc, "UI_TAB_SECURITY"),
				Icon:             "fa-lock",
				SupportedEngines: []string{"sing-box"},
				Groups: []types.FieldGroup{
					{
						ID:               "security_group",
						SupportedEngines: []string{"sing-box"},
						Fields: append([]types.FormField{
							{
								ID:               "ob-security",
								TargetField:      "security",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_SECURITY"),
								Options:          common.OutboundSecurityOptions([]string{"none", "tls"}, map[string][]string{"sing-box": {"none", "tls"}}, lang),
								Default:          "none",
								SupportedEngines: []string{"sing-box"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-sni",
								TargetField:      "sni",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SNI"),
								SupportedEngines: []string{"sing-box"},
								ShowIf:           map[string]interface{}{"security": "tls"},
								GridColumn:       "col-6",
							},
							common.BuildOutboundAllowInsecureField(lang, []string{"sing-box"}, map[string]interface{}{"security": "tls"}, "col-6"),
						}, sbfields.BuildOutboundTLSExtraFields(lang)...),
					},
				},
			},
			common.BuildOutboundFallbackTab(lang),
			xrfields.BuildOutboundAdvancedTab(lang),
			sbfields.BuildOutboundAdvancedTab(lang, false),
		},
	}
}
