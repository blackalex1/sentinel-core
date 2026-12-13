package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/inbound"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildSocksTabDefinitions returns schema tabs for SOCKS5 inbound (Xray + sing-box).
func BuildSocksTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	engineTransports := map[string][]string{
		"xray-core": {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "mkcp"},
		"sing-box":  {"tcp"},
	}
	engineSecurity := map[string][]string{
		"xray-core": {"none", "tls"},
		"sing-box":  {"none"},
	}
	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, ast.ProtoSocks, 1080, true, false),
		{
			ID:    "protocol",
			Title: i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:  "fa-sliders",
			Groups: append([]types.FieldGroup{
				{
					ID:    "socks_settings_group",
					Title: "SOCKS5 Server Settings",
					Fields: []types.FormField{
						{
							ID:          "socks_auth",
							TargetField: "settings.auth",
							Type:        "select",
							Label:       "Authentication Mode",
							Default:     "password",
							Options: []types.SelectOption{
								{Value: "password", Label: "password (Username / Password)"},
								{Value: "noauth", Label: i18n.T(loc, "UI_OPT_SOCKS_NOAUTH")},
							},
							GridColumn: "col-4",
						},
						{
							ID:          "socks_udp",
							TargetField: "settings.udp",
							Type:        "checkbox",
							Label:       "Enable UDP Associate",
							Default:     true,
							GridColumn:  "col-4",
						},
						{
							ID:               "socks_user_level",
							TargetField:      "settings.userLevel",
							Type:             "number",
							Label:            i18n.T(loc, "UI_FIELD_USER_LEVEL"),
							Default:          0,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-4",
						},
						{
							ID:          "socks_ip",
							TargetField: "settings.ip",
							Type:        "text",
							Label:       "UDP Associate Local IP",
							Placeholder: "127.0.0.1",
							ShowIf:      map[string]interface{}{"settings.udp": true},
							GridColumn:  "col-12",
						},
						{
							ID:          "socks_accounts",
							TargetField: "settings.accounts",
							Type:        "accounts_list",
							Label:       "Accounts (user / pass)",
							ShowIf:      map[string]interface{}{"settings.auth": "password"},
							GridColumn:  "col-12",
						},
						{
							ID:               "socks_domain_resolver",
							TargetField:      "settings.domain_resolver",
							Type:             "text",
							Label:            i18n.T(loc, "UI_FIELD_SB_DOMAIN_RESOLVER"),
							Placeholder:      "dns_local",
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-6",
						},
					},
				},
			}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
		},
		inbound.BuildInboundStreamTab(lang, []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp", "mkcp"}, engineTransports, "tcp", true),
		inbound.BuildInboundSecurityTab(lang, []string{"none", "tls"}, engineSecurity, "none", false),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

// BuildHTTPTabDefinitions returns schema tabs for HTTP inbound (Xray + sing-box).
func BuildHTTPTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	engineTransports := map[string][]string{
		"xray-core": {"tcp", "ws", "grpc", "httpupgrade", "xhttp"},
		"sing-box":  {"tcp"},
	}
	engineSecurity := map[string][]string{
		"xray-core": {"none", "tls"},
		"sing-box":  {"none", "tls"},
	}
	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, ast.ProtoHTTP, 8080, true, false),
		{
			ID:    "protocol",
			Title: i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:  "fa-globe",
			Groups: append([]types.FieldGroup{
				{
					ID:    "http_settings_group",
					Title: "HTTP Proxy Settings",
					Fields: []types.FormField{
						{
							ID:               "http_allow_transparent",
							TargetField:      "settings.allowTransparent",
							Type:             "checkbox",
							Label:            "Allow Transparent Mode",
							Default:          false,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
						{
							ID:               "http_user_level",
							TargetField:      "settings.userLevel",
							Type:             "number",
							Label:            i18n.T(loc, "UI_FIELD_USER_LEVEL"),
							Default:          0,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
						{
							ID:          "http_accounts",
							TargetField: "settings.accounts",
							Type:        "accounts_list",
							Label:       "Accounts (user / pass)",
							GridColumn:  "col-12",
						},
						{
							ID:               "http_set_system_proxy",
							TargetField:      "settings.set_system_proxy",
							Type:             "checkbox",
							Label:            i18n.T(loc, "UI_FIELD_SB_SYSTEM_PROXY"),
							Default:          false,
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-6",
						},
						{
							ID:               "http_domain_resolver",
							TargetField:      "settings.domain_resolver",
							Type:             "text",
							Label:            i18n.T(loc, "UI_FIELD_SB_DOMAIN_RESOLVER"),
							Placeholder:      "dns_local",
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-6",
						},
					},
				},
			}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
		},
		inbound.BuildInboundStreamTab(lang, []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp"}, engineTransports, "tcp", true),
		inbound.BuildInboundSecurityTab(lang, []string{"none", "tls"}, engineSecurity, "none", false),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

// BuildDokodemoTabDefinitions returns schema tabs for Dokodemo-door / Tunnel inbound (Xray).
func BuildDokodemoTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, ast.ProtoDokodemo, 10080, true, false),
		{
			ID:               "protocol",
			Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:             "fa-shuffle",
			SupportedEngines: []string{"xray-core"},
			Groups: []types.FieldGroup{
				{
					ID:               "dokodemo_settings_group",
					Title:            "Dokodemo-door / Tunnel",
					SupportedEngines: []string{"xray-core"},
					Fields: []types.FormField{
						{
							ID:               "doko_address",
							TargetField:      "settings.address",
							Type:             "text",
							Label:            "Target Address (address)",
							Placeholder:      "8.8.8.8",
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
						{
							ID:               "doko_port",
							TargetField:      "settings.port",
							Type:             "number",
							Label:            "Target Port",
							Default:          53,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
						{
							ID:               "doko_network",
							TargetField:      "settings.network",
							Type:             "select",
							Label:            "Network (TCP/UDP)",
							Default:          "tcp,udp",
							SupportedEngines: []string{"xray-core"},
							Options: []types.SelectOption{
								{Value: "tcp,udp", Label: "TCP + UDP"},
								{Value: "tcp", Label: "TCP"},
								{Value: "udp", Label: "UDP"},
							},
							GridColumn: "col-4",
						},
						{
							ID:               "doko_follow_redirect",
							TargetField:      "settings.followRedirect",
							Type:             "checkbox",
							Label:            "Follow Redirect (TProxy / Redirect)",
							Default:          false,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-4",
						},
						{
							ID:               "doko_user_level",
							TargetField:      "settings.userLevel",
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
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}
