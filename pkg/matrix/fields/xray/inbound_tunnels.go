package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/inbound"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildTunTabDefinitions returns schema tabs for Xray / Sing-box Server TUN inbound.
func BuildTunTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, ast.ProtoTun, 0, false, false),
		{
			ID:               "protocol",
			Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:             "fa-network-wired",
			SupportedEngines: []string{"xray-core", "sing-box"},
			Groups: append([]types.FieldGroup{
				buildXrayTunGroup(loc),
				buildSingboxTunGroup(loc),
			}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
		},
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

func buildXrayTunGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:               "tun_settings_group",
		Title:            "Xray TUN Interface",
		SupportedEngines: []string{"xray-core"},
		Fields: []types.FormField{
			{
				ID:               "tun_name",
				TargetField:      "settings.name",
				Type:             "text",
				Label:            "Interface Name",
				Default:          "xray0",
				Placeholder:      "xray0",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-4",
			},
			{
				ID:               "tun_mtu",
				TargetField:      "settings.MTU",
				Type:             "number",
				Label:            "MTU",
				Default:          1500,
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-4",
			},
			{
				ID:               "tun_user_level",
				TargetField:      "settings.userLevel",
				Type:             "number",
				Label:            i18n.T(loc, "UI_FIELD_USER_LEVEL"),
				Default:          0,
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-4",
			},
			{
				ID:               "tun_gateway",
				TargetField:      "settings.gateway",
				Type:             "text",
				Label:            "Gateway CIDRs (optional JSON/comma)",
				Placeholder:      "10.0.0.1/24",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-6",
			},
			{
				ID:               "tun_dns",
				TargetField:      "settings.DNS",
				Type:             "text",
				Label:            "TUN DNS Servers (comma-separated)",
				Placeholder:      "1.1.1.1",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-6",
			},
			{
				ID:               "tun_auto_route",
				TargetField:      "settings.autoSystemRoutingTable",
				Type:             "text",
				Label:            "Auto System Routing Table",
				Default:          "",
				Placeholder:      "auto",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-4",
			},
			{
				ID:               "tun_auto_iface",
				TargetField:      "settings.autoOutboundsInterface",
				Type:             "text",
				Label:            "Auto Outbounds Interface",
				Default:          "",
				Placeholder:      "auto",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-4",
			},
			{
				ID:               "tun_auto_dns",
				TargetField:      "settings.autoSystemDnsToGateway",
				Type:             "checkbox",
				Label:            "Auto System DNS to Gateway",
				Default:          false,
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-4",
			},
		},
	}
}

func buildSingboxTunGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:               "sb_tun_settings_group",
		Title:            i18n.T(loc, "UI_GROUP_SB_TUN"),
		SupportedEngines: []string{"sing-box"},
		Fields: []types.FormField{
			{
				ID:               "sb_tun_iface",
				TargetField:      "settings.interface_name",
				Type:             "text",
				Label:            "Interface Name",
				Default:          "tun0",
				Placeholder:      "tun0",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_address",
				TargetField:      "settings.address",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_TUN_ADDRESS"),
				Default:          "10.0.0.1/24",
				Placeholder:      "10.0.0.1/24,fdfe:dcba:9876::1/126",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_mtu",
				TargetField:      "settings.mtu",
				Type:             "number",
				Label:            "MTU",
				Default:          1500,
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_stack",
				TargetField:      "settings.stack",
				Type:             "select",
				Label:            i18n.T(loc, "UI_FIELD_TUN_STACK"),
				Default:          "system",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
				Options: []types.SelectOption{
					{Value: "system", Label: "system", SupportedEngines: []string{"sing-box"}},
					{Value: "gvisor", Label: "gvisor", SupportedEngines: []string{"sing-box"}},
					{Value: "mixed", Label: "mixed", SupportedEngines: []string{"sing-box"}},
				},
			},
			{
				ID:               "sb_tun_dns_mode",
				TargetField:      "settings.dns_mode",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_TUN_DNS_MODE"),
				Placeholder:      "hijack",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_udp_timeout",
				TargetField:      "settings.udp_timeout",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_SB_UDP_TIMEOUT"),
				Placeholder:      "5m",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_auto_route",
				TargetField:      "settings.auto_route",
				Type:             "checkbox",
				Label:            "Auto Route",
				Default:          false,
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_auto_redirect",
				TargetField:      "settings.auto_redirect",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_FIELD_TUN_AUTO_REDIRECT"),
				Default:          false,
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_strict_route",
				TargetField:      "settings.strict_route",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_FIELD_TUN_STRICT_ROUTE"),
				Default:          false,
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-4",
			},
			{
				ID:               "sb_tun_route_addr",
				TargetField:      "settings.route_address",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_TUN_ROUTE_ADDR"),
				Placeholder:      "0.0.0.0/0,::/0",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-6",
			},
			{
				ID:               "sb_tun_route_excl_addr",
				TargetField:      "settings.route_exclude_address",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_TUN_ROUTE_EXCL_ADDR"),
				Placeholder:      "192.168.0.0/16",
				SupportedEngines: []string{"sing-box"},
				GridColumn:       "col-6",
			},
		},
	}
}

// BuildMasqueTabDefinitions returns schema tabs for Xray MASQUE inbound.
func BuildMasqueTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	engineTransports := map[string][]string{"xray-core": {"masque"}}
	engineSecurity := map[string][]string{"xray-core": {"tls"}}
	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, ast.ProtoMasque, 8443, true, true),
		{
			ID:               "protocol",
			Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:             "fa-mask",
			SupportedEngines: []string{"xray-core"},
			Groups: []types.FieldGroup{
				{
					ID:               "masque_settings_group",
					Title:            "MASQUE Server",
					SupportedEngines: []string{"xray-core"},
					Fields: []types.FormField{
						{
							ID:               "masque_address",
							TargetField:      "settings.address",
							Type:             "text",
							Label:            "Tunnel Address CIDR(s) (comma-separated)",
							Default:          "10.0.0.1/24",
							Placeholder:      "10.0.0.1/24,fd00::1/64",
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-12",
						},
					},
				},
			},
		},
		inbound.BuildInboundStreamTab(lang, []string{"masque"}, engineTransports, "masque", true),
		inbound.BuildInboundSecurityTab(lang, []string{"tls"}, engineSecurity, "tls", false),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

// BuildHysteriaTabDefinitions returns schema tabs for native Xray 26 Hysteria v2 inbound.
func BuildHysteriaTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	engineTransports := map[string][]string{"xray-core": {"hysteria"}}
	engineSecurity := map[string][]string{"xray-core": {"tls"}}
	streamTab := inbound.BuildInboundStreamTab(lang, []string{"hysteria"}, engineTransports, "hysteria", true)
	streamTab.Groups = append([]types.FieldGroup{
		{
			ID:               "xray_hysteria_stream_group",
			Title:            "Xray Hysteria 2 QUIC / Brutal",
			SupportedEngines: []string{"xray-core"},
			Fields: []types.FormField{
				{
					ID:               "xray_hy_brutal_up",
					TargetField:      "streamSettings.finalmask.quicParams.brutalUp",
					Type:             "text",
					Label:            "Brutal Upload (brutalUp)",
					Placeholder:      "100 mbps",
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-6",
				},
				{
					ID:               "xray_hy_brutal_down",
					TargetField:      "streamSettings.finalmask.quicParams.brutalDown",
					Type:             "text",
					Label:            "Brutal Download (brutalDown)",
					Placeholder:      "100 mbps",
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-6",
				},
			},
		},
	}, streamTab.Groups...)

	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, "hysteria", 8443, true, true),
		{
			ID:               "protocol",
			Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:             "fa-bolt",
			SupportedEngines: []string{"xray-core"},
			Groups: []types.FieldGroup{
				{
					ID:               "xray_hysteria_server_group",
					Title:            "Xray Native Hysteria 2 Server",
					SupportedEngines: []string{"xray-core"},
					Fields: []types.FormField{
						{
							ID:               "xray_hy_ignore_bw",
							TargetField:      "settings.ignoreClientBandwidth",
							Type:             "checkbox",
							Label:            "Ignore Client Bandwidth",
							Default:          false,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
						{
							ID:               "xray_hy_masquerade",
							TargetField:      "settings.masquerade",
							Type:             "json_editor",
							Label:            "Masquerade JSON (optional)",
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
					},
				},
			},
		},
		streamTab,
		inbound.BuildInboundSecurityTab(lang, []string{"tls"}, engineSecurity, "tls", false),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}
