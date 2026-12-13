package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	xrfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/xray"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetOutboundFreedomCapability returns the capability definition for Freedom/Direct outbound
func GetOutboundFreedomCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:         "freedom",
		DisplayName:      "Freedom / Direct (" + i18n.T(loc, "UI_OUTBOUND_DIRECT") + ")",
		Description:      i18n.T(loc, "UI_OUTBOUND_DIRECT_DESC"),
		SupportedEngines: []string{"xray-core", "sing-box"},
		Tabs:             []string{"basic", "xray_advanced", "singbox_advanced"},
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
								Placeholder: "Direct Outbound",
								GridColumn:  "col-6",
							},
							{
								ID:          "ob-tag",
								TargetField: "tag",
								Type:        "text",
								Label:       i18n.T(loc, "UI_FIELD_TAG"),
								Placeholder: "direct",
								Default:     "direct",
								GridColumn:  "col-6",
							},
							{
								ID:          "ob-domain-strategy",
								TargetField: "domainStrategy",
								Type:        "select",
								Label:       i18n.T(loc, "UI_FIELD_DOMAIN_STRATEGY"),
								Default:     "AsIs",
								Options: []types.SelectOption{
									{Value: "AsIs", Label: i18n.T(loc, "UI_OPT_STRATEGY_ASIS")},
									{Value: "UseIP", Label: i18n.T(loc, "UI_OPT_STRATEGY_USEIP")},
									{Value: "UseIPv4", Label: "UseIPv4"},
									{Value: "UseIPv6", Label: "UseIPv6"},
								},
								GridColumn: "col-12",
							},
							{
								ID:               "ob-freedom-redirect",
								TargetField:      "redirect",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_FREEDOM_REDIRECT"),
								Placeholder:      "127.0.0.1:443",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-8",
							},
							{
								ID:               "ob-user-level",
								TargetField:      "userLevel",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_USER_LEVEL"),
								Default:          0,
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-4",
							},
						},
					},
				},
			},
			xrfields.BuildOutboundAdvancedTab(lang),
			sbfields.BuildOutboundAdvancedTab(lang, false),
		},
	}
}

// GetOutboundDirectCapability is an alias for Freedom
func GetOutboundDirectCapability(lang string) types.ProtocolCapability {
	cap := GetOutboundFreedomCapability(lang)
	cap.Protocol = "direct"
	return cap
}
