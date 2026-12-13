package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/inbound"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetMixedInboundCapability returns the Sing-box Mixed (HTTP+SOCKS5) inbound capability definition.
func GetMixedInboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	secTab := inbound.BuildInboundSecurityTab(lang, []string{"none", "tls"}, map[string][]string{"sing-box": {"none", "tls"}}, "none", false)

	return types.ProtocolCapability{
		Protocol:            ast.ProtoMixed,
		DisplayName:         "Mixed (HTTP+SOCKS5)",
		Description:         i18n.T(loc, "PROTO_MIXED_DESC"),
		DefaultPort:         1080,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "none",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp"}},
		SupportedSecurity:   []string{"none", "tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"none", "tls"}},
		Tabs:                []string{"basic", "protocol", "security", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTab(lang, ast.ProtoMixed, 1080),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-arrows-split-up-and-left",
				SupportedEngines: sbEng,
				Groups: append([]types.FieldGroup{
					{
						ID:               "mixed_settings_group",
						Title:            "Mixed Settings",
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "mixed_set_sys_proxy",
								TargetField:      "settings.set_system_proxy",
								Type:             "checkbox",
								Label:            i18n.T(loc, "UI_FIELD_SB_SYSTEM_PROXY"),
								Default:          false,
								GridColumn:       "col-6",
								SupportedEngines: sbEng,
							},
							{
								ID:               "mixed_domain_resolver",
								TargetField:      "settings.domain_resolver",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SB_DOMAIN_RESOLVER"),
								Placeholder:      "dns_local",
								GridColumn:       "col-6",
								SupportedEngines: sbEng,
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

// GetDirectInboundCapability returns the Sing-box Direct port-forwarding inbound capability.
func GetDirectInboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoDirect,
		DisplayName:         "Direct (Forward)",
		Description:         i18n.T(loc, "PROTO_DIRECT_DESC"),
		DefaultPort:         10000,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "none",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp", "udp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp", "udp"}},
		SupportedSecurity:   []string{"none"},
		EngineSecurity:      map[string][]string{"sing-box": {"none"}},
		Tabs:                []string{"basic", "protocol", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTabCustom(lang, ast.ProtoDirect, 10000, true, false),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-circle-arrow-right",
				SupportedEngines: sbEng,
				Groups: append([]types.FieldGroup{
					{
						ID:               "direct_settings_group",
						Title:            i18n.T(loc, "UI_GROUP_DIRECT_SETTINGS"),
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "direct_network",
								TargetField:      "settings.network",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_NETWORK"),
								Default:          "",
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "", Label: "TCP + UDP", SupportedEngines: sbEng},
									{Value: "tcp", Label: "TCP", SupportedEngines: sbEng},
									{Value: "udp", Label: "UDP", SupportedEngines: sbEng},
								},
							},
							{
								ID:               "direct_override_addr",
								TargetField:      "settings.override_address",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_DIRECT_OVERRIDE_ADDR"),
								Placeholder:      "127.0.0.1",
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
							},
							{
								ID:               "direct_override_port",
								TargetField:      "settings.override_port",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_DIRECT_OVERRIDE_PORT"),
								Placeholder:      "80",
								GridColumn:       "col-4",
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
