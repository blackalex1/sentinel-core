package hysteria

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildHysteria2TabDefinitions returns all tabs for Hysteria 2.
func BuildHysteria2TabDefinitions(lang string) []types.TabDefinition {
	loc := i18n.Locale(lang)
	sniffingTab := common.BuildSniffingTab(lang)
	sniffingTab.SupportedEngines = []string{"hysteria2", "sing-box"}
	for i := range sniffingTab.Groups {
		sniffingTab.Groups[i].SupportedEngines = []string{"sing-box"}
	}
	sniffingTab.Groups = append(sniffingTab.Groups, buildNativeRoutingGroup(loc))

	return []types.TabDefinition{
		common.BuildBasicTab(lang, ast.ProtoHysteria2, 443),
		{
			ID:    "stream",
			Title: i18n.T(loc, "UI_TAB_STREAM"),
			Icon:  "fa-wave-square",
			Groups: append([]types.FieldGroup{
				buildObfsGroup(loc),
				buildMasqGroup(loc),
				buildTLSCertGroup(loc),
				buildBandwidthQuicGroup(loc),
			}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
		},
		sniffingTab,
		common.BuildAdvancedTab(lang),
	}
}

func buildNativeRoutingGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:               "hysteria_native_routing_group",
		Title:            i18n.T(loc, "UI_HY_GROUP_NATIVE_ROUTING"),
		SupportedEngines: []string{"hysteria2"},
		Fields: []types.FormField{
			{
				ID:               "routing_via_xray",
				TargetField:      "streamSettings.hysteria.routingViaXray",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_HY_ROUTING_VIA_XRAY"),
				Default:          false,
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-12",
			},
			{
				ID:               "hy_sniff_enable",
				TargetField:      "streamSettings.hysteria.sniffEnable",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_HY_SNIFF_ENABLE"),
				Default:          false,
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-6",
			},
			{
				ID:               "hy_sniff_rewrite_domain",
				TargetField:      "streamSettings.hysteria.sniffRewriteDomain",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_HY_SNIFF_REWRITE_DOMAIN"),
				Default:          false,
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.sniffEnable": true},
				GridColumn:       "col-6",
			},
			{
				ID:               "hy_sniff_timeout",
				TargetField:      "streamSettings.hysteria.sniffTimeout",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_SNIFF_TIMEOUT"),
				Placeholder:      "2s",
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.sniffEnable": true},
				GridColumn:       "col-12",
			},
			{
				ID:               "hy_acl_inline",
				TargetField:      "streamSettings.hysteria.aclInline",
				Type:             "textarea",
				Label:            i18n.T(loc, "UI_HY_ACL_INLINE"),
				Placeholder:      "reject(geosite:category-ads-all)\ndirect(geoip:private)",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-12",
			},
			{
				ID:               "hy_acl_file",
				TargetField:      "streamSettings.hysteria.aclFile",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_ACL_FILE"),
				Placeholder:      "/etc/hysteria/acl.txt",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-4",
			},
			{
				ID:               "hy_acl_geoip",
				TargetField:      "streamSettings.hysteria.aclGeoip",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_ACL_GEOIP"),
				Placeholder:      "/etc/hysteria/geoip.dat",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-4",
			},
			{
				ID:               "hy_acl_geosite",
				TargetField:      "streamSettings.hysteria.aclGeosite",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_ACL_GEOSITE"),
				Placeholder:      "/etc/hysteria/geosite.dat",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-4",
			},
			{
				ID:               "hy_outbounds_json",
				TargetField:      "streamSettings.hysteria.outboundsJson",
				Type:             "json_editor",
				Label:            i18n.T(loc, "UI_HY_OUTBOUNDS_JSON"),
				Placeholder:      "[{\"name\":\"warp\",\"type\":\"socks5\",\"socks5\":{\"addr\":\"127.0.0.1:40000\"}}]",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-12",
			},
			{
				ID:               "hy_prometheus_listen",
				TargetField:      "streamSettings.hysteria.prometheusListen",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_PROMETHEUS_LISTEN"),
				Placeholder:      "127.0.0.1:9100",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-6",
			},
			{
				ID:               "hy_prometheus_path",
				TargetField:      "streamSettings.hysteria.prometheusPath",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_PROMETHEUS_PATH"),
				Placeholder:      "/metrics",
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-6",
			},
			{
				ID:               "hy_traffic_stats_secret",
				TargetField:      "streamSettings.hysteria.trafficStatsSecret",
				Type:             "password_generator",
				Label:            i18n.T(loc, "UI_HY_TRAFFIC_STATS_SECRET"),
				SupportedEngines: []string{"hysteria2"},
				GridColumn:       "col-12",
			},
		},
	}
}

func buildObfsGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:    "hysteria_obfs_group",
		Title: i18n.T(loc, "UI_HY_GROUP_OBFS"),
		Fields: []types.FormField{
			{
				ID:          "obfs_type",
				TargetField: "streamSettings.hysteria.obfsType",
				Type:        "select",
				Label:       i18n.T(loc, "UI_HY_OBFS_TYPE"),
				Default:     "",
				Options: []types.SelectOption{
					{Value: "", Label: i18n.T(loc, "UI_HY_OBFS_NONE")},
					{Value: "salamander", Label: "Salamander"},
					{Value: "gecko", Label: "Gecko (v2.14+)", SupportedEngines: []string{"hysteria2", "sing-box"}},
				},
				GridColumn: "col-6",
			},
			{
				ID:          "obfs_password",
				TargetField: "streamSettings.hysteria.obfsPassword",
				Type:        "password_generator",
				Label:       i18n.T(loc, "UI_HY_OBFS_PASSWORD"),
				ShowIf:      map[string]interface{}{"streamSettings.hysteria.obfsType": []string{"salamander", "gecko"}},
				GridColumn:  "col-6",
			},
		},
	}
}

func buildMasqGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:    "hysteria_masq_group",
		Title: i18n.T(loc, "UI_HY_GROUP_MASQ"),
		Fields: []types.FormField{
			{
				ID:          "masq_type",
				TargetField: "streamSettings.hysteria.masqType",
				Type:        "select",
				Label:       i18n.T(loc, "UI_HY_MASQ_TYPE"),
				Default:     "proxy",
				Options: []types.SelectOption{
					{Value: "none", Label: i18n.T(loc, "UI_HY_MASQ_NONE")},
					{Value: "proxy", Label: i18n.T(loc, "UI_HY_MASQ_PROXY")},
					{Value: "file", Label: i18n.T(loc, "UI_HY_MASQ_FILE")},
					{Value: "string", Label: i18n.T(loc, "UI_HY_MASQ_STRING")},
				},
				GridColumn: "col-6",
			},
			{
				ID:          "masq_value",
				TargetField: "streamSettings.hysteria.masqValue",
				Type:        "text",
				Label:       i18n.T(loc, "UI_HY_MASQ_VALUE"),
				Placeholder: "https://example.com",
				ShowIf:      map[string]interface{}{"streamSettings.hysteria.masqType": []string{"proxy", "file", "string", "status"}},
				GridColumn:  "col-6",
			},
			{
				ID:          "masq_status_code",
				TargetField: "streamSettings.hysteria.masqStatusCode",
				Type:        "number",
				Label:       i18n.T(loc, "UI_HY_MASQ_STATUS_CODE"),
				Default:     404,
				ShowIf:      map[string]interface{}{"streamSettings.hysteria.masqType": []string{"string", "status", "drop"}},
				GridColumn:  "col-6",
			},
			{
				ID:               "masq_headers",
				TargetField:      "streamSettings.hysteria.masqHeaders",
				Type:             "kv_headers",
				Label:            i18n.T(loc, "UI_HY_MASQ_HEADERS"),
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.masqType": []string{"string", "status"}},
				GridColumn:       "col-6",
			},
			{
				ID:               "masq_rewrite_host",
				TargetField:      "streamSettings.hysteria.masqRewriteHost",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_HY_MASQ_REWRITE_HOST"),
				Default:          true,
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.masqType": "proxy"},
				GridColumn:       "col-6",
			},
			{
				ID:               "masq_insecure",
				TargetField:      "streamSettings.hysteria.masqInsecure",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_HY_MASQ_INSECURE"),
				Default:          false,
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.masqType": "proxy"},
				GridColumn:       "col-6",
			},
			{
				ID:               "masq_listen_http",
				TargetField:      "streamSettings.hysteria.masqListenHTTP",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_MASQ_LISTEN_HTTP"),
				Placeholder:      ":80",
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.masqType": []string{"proxy", "file", "string", "status"}},
				GridColumn:       "col-4",
			},
			{
				ID:               "masq_listen_https",
				TargetField:      "streamSettings.hysteria.masqListenHTTPS",
				Type:             "text",
				Label:            i18n.T(loc, "UI_HY_MASQ_LISTEN_HTTPS"),
				Placeholder:      ":443",
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.masqType": []string{"proxy", "file", "string", "status"}},
				GridColumn:       "col-4",
			},
			{
				ID:               "masq_force_https",
				TargetField:      "streamSettings.hysteria.masqForceHTTPS",
				Type:             "checkbox",
				Label:            i18n.T(loc, "UI_HY_MASQ_FORCE_HTTPS"),
				Default:          false,
				SupportedEngines: []string{"hysteria2"},
				ShowIf:           map[string]interface{}{"streamSettings.hysteria.masqType": []string{"proxy", "file", "string", "status"}},
				GridColumn:       "col-4",
			},
		},
	}
}
