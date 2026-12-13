package inbound

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildVLESSTabDefinitions returns all tabs for VLESS protocol.
func BuildVLESSTabDefinitions(lang string, isXray bool) []types.TabDefinition {
	loc := i18n.Locale(lang)
	tabs := []types.TabDefinition{
		common.BuildBasicTab(lang, ast.ProtoVLESS, 443),
	}

	if isXray {
		// Protocol Tab (Xray VLESS Encryption & Fallbacks)
		tabs = append(tabs, types.TabDefinition{
			ID:               "protocol",
			Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:             "fa-arrows-split-up-and-left",
			SupportedEngines: []string{"xray-core"},
			Groups: []types.FieldGroup{
				{
					ID:               "vless_encryption_group",
					Title:            "VLESS Encryption / ML-KEM-768",
					SupportedEngines: []string{"xray-core"},
					Fields: []types.FormField{
						{
							ID:               "vless_decryption",
							TargetField:      "settings.decryption",
							Type:             "keypair_generator",
							Label:            i18n.T(loc, "UI_FIELD_VLESS_DECRYPTION"),
							Default:          "none",
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-12",
						},
						{
							ID:               "vless_encryption",
							TargetField:      "settings.encryption",
							Type:             "text",
							Label:            i18n.T(loc, "UI_FIELD_VLESS_ENCRYPTION"),
							Default:          "none",
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-12",
						},
					},
				},
				{
					ID:               "vless_fallbacks_group",
					Title:            i18n.T(loc, "UI_GROUP_FALLBACKS_TITLE"),
					SupportedEngines: []string{"xray-core"},
					ShowIf:           map[string]interface{}{"streamSettings.security": []string{"tls", "none"}},
					Fields: []types.FormField{
						{
							ID:               "vless_fallbacks",
							TargetField:      "settings.fallbacks",
							Type:             "fallbacks_list",
							Label:            i18n.T(loc, "UI_FIELD_FALLBACKS_NO_ENC_REALITY"),
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-12",
						},
					},
				},
			},
		})
	}

	engineTransports := map[string][]string{
		"xray-core": {"tcp", "ws", "grpc", "xhttp", "httpupgrade", "mkcp"},
		"sing-box":  {"tcp", "ws", "grpc", "httpupgrade", "h2"},
	}
	engineSecurity := map[string][]string{
		"xray-core": {"reality", "tls", "none"},
		"sing-box":  {"reality", "tls", "none"},
	}
	streamTab := BuildInboundStreamTab(lang, []string{"tcp", "ws", "grpc", "xhttp", "httpupgrade", "h2", "mkcp"}, engineTransports, "tcp", true)
	streamTab.Groups = append(streamTab.Groups, sbfields.BuildInboundDialerMuxGroup(lang, true)...)
	tabs = append(tabs,
		streamTab,
		BuildInboundSecurityTab(lang, []string{"reality", "tls", "none"}, engineSecurity, "reality", true),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	)

	return tabs
}

// BuildVMessTabDefinitions returns schema tabs for VMess inbound (no protocol tab per schema integrity tests).
func BuildVMessTabDefinitions(lang string) []types.TabDefinition {
	engineTransports := map[string][]string{
		"xray-core": {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "mkcp"},
		"sing-box":  {"tcp", "ws", "grpc", "httpupgrade", "http"},
	}
	engineSecurity := map[string][]string{
		"xray-core": {"tls", "none"},
		"sing-box":  {"tls", "none"},
	}
	streamTab := BuildInboundStreamTab(lang, []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp", "http", "mkcp"}, engineTransports, "ws", true)
	streamTab.Groups = append(streamTab.Groups, sbfields.BuildInboundDialerMuxGroup(lang, true)...)
	return []types.TabDefinition{
		common.BuildBasicTab(lang, ast.ProtoVMess, 443),
		streamTab,
		BuildInboundSecurityTab(lang, []string{"tls", "none"}, engineSecurity, "tls", false),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

// BuildTrojanTabDefinitions returns schema tabs for Trojan inbound (no reality per schema integrity tests).
func BuildTrojanTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	engineTransports := map[string][]string{
		"xray-core": {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "mkcp"},
		"sing-box":  {"tcp", "ws", "grpc", "httpupgrade", "h2"},
	}
	engineSecurity := map[string][]string{
		"xray-core": {"tls", "none"},
		"sing-box":  {"tls", "none"},
	}
	trojanStreamTab := BuildInboundStreamTab(lang, []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp", "h2", "mkcp"}, engineTransports, "tcp", true)
	trojanStreamTab.Groups = append(trojanStreamTab.Groups, sbfields.BuildInboundDialerMuxGroup(lang, true)...)
	return []types.TabDefinition{
		common.BuildBasicTab(lang, ast.ProtoTrojan, 443),
		{
			ID:               "protocol",
			Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:             "fa-arrows-split-up-and-left",
			SupportedEngines: []string{"xray-core", "sing-box"},
			Groups: []types.FieldGroup{
				{
					ID:               "trojan_fallbacks_group",
					Title:            i18n.T(loc, "UI_GROUP_FALLBACKS_TITLE"),
					SupportedEngines: []string{"xray-core"},
					Fields: []types.FormField{
						{
							ID:               "trojan_fallbacks",
							TargetField:      "settings.fallbacks",
							Type:             "fallbacks_list",
							Label:            i18n.T(loc, "UI_FIELD_FALLBACKS_RULES"),
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-12",
						},
					},
				},
				sbfields.BuildInboundTrojanFallbackGroup(lang),
			},
		},
		trojanStreamTab,
		BuildInboundSecurityTab(lang, []string{"tls", "none"}, engineSecurity, "tls", false),
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

// BuildShadowsocksTabDefinitions returns schema tabs for Shadowsocks inbound (no stream/security tabs).
func BuildShadowsocksTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	return []types.TabDefinition{
		common.BuildBasicTab(lang, ast.ProtoShadowsocks, 8388),
		{
			ID:    "protocol",
			Title: i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:  "fa-key",
			Groups: append([]types.FieldGroup{
				{
					ID:    "ss_settings_group",
					Title: "Shadowsocks / 2022",
					Fields: []types.FormField{
						{
							ID:          "ss_method",
							TargetField: "settings.method",
							Type:        "select",
							Label:       i18n.T(loc, "UI_FIELD_SS_METHOD"),
							Default:     "2022-blake3-aes-128-gcm",
							Options: []types.SelectOption{
								{Value: "2022-blake3-aes-128-gcm", Label: "2022-blake3-aes-128-gcm"},
								{Value: "2022-blake3-aes-256-gcm", Label: "2022-blake3-aes-256-gcm"},
								{Value: "2022-blake3-chacha20-poly1305", Label: "2022-blake3-chacha20-poly1305"},
								{Value: "aes-256-gcm", Label: "aes-256-gcm"},
								{Value: "aes-128-gcm", Label: "aes-128-gcm"},
								{Value: "chacha20-ietf-poly1305", Label: "chacha20-ietf-poly1305"},
								{Value: "xchacha20-ietf-poly1305", Label: "xchacha20-ietf-poly1305", SupportedEngines: []string{"xray-core"}},
							},
							GridColumn: "col-6",
						},
						{
							ID:               "ss_network",
							TargetField:      "settings.network",
							Type:             "select",
							Label:            "Network (TCP/UDP)",
							Default:          "tcp,udp",
							SupportedEngines: []string{"xray-core", "sing-box"},
							Options: []types.SelectOption{
								{Value: "tcp,udp", Label: "TCP + UDP"},
								{Value: "tcp", Label: "TCP only"},
								{Value: "udp", Label: "UDP only"},
							},
							GridColumn: "col-6",
						},
						{
							ID:               "ss_iv_check",
							TargetField:      "settings.ivCheck",
							Type:             "checkbox",
							Label:            "IV Replay Check",
							Default:          false,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-6",
						},
						{
							ID:               "ss_managed",
							TargetField:      "settings.managed",
							Type:             "checkbox",
							Label:            i18n.T(loc, "UI_FIELD_SS_MANAGED"),
							Default:          false,
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-6",
						},
						{
							ID:               "ss_destinations",
							TargetField:      "settings.destinations",
							Type:             "json_editor",
							Label:            i18n.T(loc, "UI_FIELD_SS_DESTINATIONS"),
							Default:          "[]",
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-12",
						},
					},
				},
			}, sbfields.BuildInboundDialerMuxGroup(lang, true)...),
		},
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}

// BuildWireGuardTabDefinitions returns schema tabs for WireGuard inbound (no stream/security tabs).
func BuildWireGuardTabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	return []types.TabDefinition{
		common.BuildBasicTabCustom(lang, ast.ProtoWireGuard, 51820, true, false),
		{
			ID:    "protocol",
			Title: i18n.T(loc, "UI_TAB_PROTOCOL"),
			Icon:  "fa-shield-halved",
			Groups: []types.FieldGroup{
				{
					ID:    "wg_server_group",
					Title: "WireGuard Server Interface",
					Fields: []types.FormField{
						{
							ID:          "wg_secret_key",
							TargetField: "settings.secretKey",
							Type:        "wg_keypair_generator",
							Label:       "Server Private Key (secretKey)",
							GridColumn:  "col-6",
						},
						{
							ID:          "wg_mtu",
							TargetField: "settings.mtu",
							Type:        "number",
							Label:       "MTU",
							Default:     1420,
							GridColumn:  "col-3",
						},
						{
							ID:               "wg_no_kernel_tun",
							TargetField:      "settings.noKernelTun",
							Type:             "checkbox",
							Label:            "Userspace TUN (noKernelTun)",
							Default:          false,
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-3",
						},
						{
							ID:               "wg_address",
							TargetField:      "settings.address",
							Type:             "text",
							Label:            i18n.T(loc, "UI_FIELD_WG_ADDRESS"),
							Default:          "10.0.0.1/24",
							Placeholder:      "10.0.0.1/24,fdfe:dcba:9876::1/126",
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-6",
						},
						{
							ID:               "wg_workers",
							TargetField:      "settings.workers",
							Type:             "number",
							Label:            i18n.T(loc, "UI_FIELD_WG_WORKERS"),
							Placeholder:      "4",
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-3",
						},
						{
							ID:               "wg_system",
							TargetField:      "settings.system",
							Type:             "checkbox",
							Label:            i18n.T(loc, "UI_FIELD_WG_SYSTEM"),
							Default:          false,
							SupportedEngines: []string{"sing-box"},
							GridColumn:       "col-3",
						},
						{
							ID:          "wg_peers",
							TargetField: "settings.peers",
							Type:        "peers_list",
							Label:       "Peers (publicKey, preSharedKey, allowedIPs, keepAlive)",
							GridColumn:  "col-12",
						},
					},
				},
				{
					ID:               "wg_finalmask_group",
					Title:            i18n.T(loc, "UI_FIELD_FINALMASK"),
					SupportedEngines: []string{"xray-core"},
					Fields: []types.FormField{
						{
							ID:               "wg_finalmask",
							TargetField:      "streamSettings.finalmask",
							Type:             "finalmask_editor",
							Label:            i18n.T(loc, "UI_FIELD_FINALMASK"),
							SupportedEngines: []string{"xray-core"},
							GridColumn:       "col-12",
						},
					},
				},
			},
		},
		common.BuildSniffingTab(lang),
		common.BuildAdvancedTab(lang),
	}
}
