package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetRedirectInboundCapability returns the Sing-box Linux REDIRECT inbound capability.
func GetRedirectInboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoRedirect,
		DisplayName:         "Redirect",
		Description:         i18n.T(loc, "PROTO_REDIRECT_DESC"),
		DefaultPort:         12345,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "none",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp"}},
		SupportedSecurity:   []string{"none"},
		EngineSecurity:      map[string][]string{"sing-box": {"none"}},
		Tabs:                []string{"basic", "protocol", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTabCustom(lang, ast.ProtoRedirect, 12345, true, false),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-route",
				SupportedEngines: sbEng,
				Groups:           sbfields.BuildInboundDialerMuxGroup(lang, false),
			},
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}

// GetTProxyInboundCapability returns the Sing-box Linux TPROXY inbound capability.
func GetTProxyInboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoTProxy,
		DisplayName:         "TProxy",
		Description:         i18n.T(loc, "PROTO_TPROXY_DESC"),
		DefaultPort:         12345,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "none",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp", "udp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp", "udp"}},
		SupportedSecurity:   []string{"none"},
		EngineSecurity:      map[string][]string{"sing-box": {"none"}},
		Tabs:                []string{"basic", "protocol", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTabCustom(lang, ast.ProtoTProxy, 12345, true, false),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-network-wired",
				SupportedEngines: sbEng,
				Groups: append([]types.FieldGroup{
					{
						ID:               "tproxy_settings_group",
						Title:            i18n.T(loc, "UI_GROUP_TPROXY_SETTINGS"),
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "tproxy_network",
								TargetField:      "settings.network",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_NETWORK"),
								Default:          "",
								GridColumn:       "col-3",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "", Label: "TCP + UDP", SupportedEngines: sbEng},
									{Value: "tcp", Label: "TCP", SupportedEngines: sbEng},
									{Value: "udp", Label: "UDP", SupportedEngines: sbEng},
								},
							},
							{
								ID:               "tproxy_udp_mapping",
								TargetField:      "settings.udp_mapping",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_UDP_MAPPING"),
								Default:          "",
								GridColumn:       "col-3",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "", Label: "Default", SupportedEngines: sbEng},
									{Value: "port", Label: "port", SupportedEngines: sbEng},
									{Value: "address_port", Label: "address_port", SupportedEngines: sbEng},
								},
							},
							{
								ID:               "tproxy_udp_filtering",
								TargetField:      "settings.udp_filtering",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_UDP_FILTERING"),
								Default:          "",
								GridColumn:       "col-3",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "", Label: "Default", SupportedEngines: sbEng},
									{Value: "address_independent", Label: "address_independent", SupportedEngines: sbEng},
									{Value: "address_and_port", Label: "address_and_port", SupportedEngines: sbEng},
								},
							},
							{
								ID:               "tproxy_udp_nat_max",
								TargetField:      "settings.udp_nat_max",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_UDP_NAT_MAX"),
								Placeholder:      "4096",
								GridColumn:       "col-3",
								SupportedEngines: sbEng,
							},
						},
					},
				}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
			},
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}
