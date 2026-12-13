package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetOutboundLoopbackCapability returns the capability definition for Loopback outbound (Xray).
func GetOutboundLoopbackCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:         ast.ProtoLoopback,
		DisplayName:      "Loopback",
		Description:      "Loopback re-injection into a matching inbound tag for multi-stage routing",
		SupportedEngines: []string{"xray-core"},
		Tabs:             []string{"basic"},
		TabDefinitions: []types.TabDefinition{
			{
				ID:               "basic",
				Title:            i18n.T(loc, "UI_TAB_BASIC"),
				Icon:             "fa-sliders",
				SupportedEngines: []string{"xray-core"},
				Groups: []types.FieldGroup{
					{
						ID:               "basic_group",
						SupportedEngines: []string{"xray-core"},
						Fields: []types.FormField{
							{
								ID:               "ob-remark",
								TargetField:      "remark",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_REMARK"),
								Placeholder:      "loopback-proxy",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-tag",
								TargetField:      "tag",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_TAG"),
								Placeholder:      "loopback-out",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-inbound-tag",
								TargetField:      "inboundTag",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_INBOUND_TAG"),
								Placeholder:      "target-inbound-tag",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-12",
							},
						},
					},
				},
			},
		},
	}
}

// GetOutboundDNSCapability returns the capability definition for DNS outbound (Xray).
func GetOutboundDNSCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:         ast.ProtoDNS,
		DisplayName:      "DNS Outbound",
		Description:      "Intercept DNS UDP/TCP queries and forward to configured DNS core",
		SupportedEngines: []string{"xray-core"},
		Tabs:             []string{"basic"},
		TabDefinitions: []types.TabDefinition{
			{
				ID:               "basic",
				Title:            i18n.T(loc, "UI_TAB_BASIC"),
				Icon:             "fa-sliders",
				SupportedEngines: []string{"xray-core"},
				Groups: []types.FieldGroup{
					{
						ID:               "basic_group",
						SupportedEngines: []string{"xray-core"},
						Fields: []types.FormField{
							{
								ID:               "ob-remark",
								TargetField:      "remark",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_REMARK"),
								Placeholder:      "dns-out",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-tag",
								TargetField:      "tag",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_TAG"),
								Default:          "dns-out",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-host",
								TargetField:      "host",
								Type:             "text",
								Label:            "Override DNS Server Address (optional)",
								Placeholder:      "1.1.1.1",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-port",
								TargetField:      "port",
								Type:             "text",
								Label:            "Override DNS Port (optional)",
								Default:          53,
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-dns-non-ip",
								TargetField:      "nonIPQuery",
								Type:             "select",
								Label:            "nonIPQuery Strategy",
								Default:          "reject",
								SupportedEngines: []string{"xray-core"},
								Options: []types.SelectOption{
									{Value: "reject", Label: "reject"},
									{Value: "skip", Label: "skip"},
									{Value: "drop", Label: "drop"},
								},
								GridColumn: "col-12",
							},
						},
					},
				},
			},
		},
	}
}
