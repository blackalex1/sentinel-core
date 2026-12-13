package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildInboundStreamExtras returns WS early data and HTTP/2 extra fields for BuildInboundStreamTab.
func BuildInboundStreamExtras(lang string) []types.FormField {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	return []types.FormField{
		{
			ID:               "ws_max_early_data",
			TargetField:      "streamSettings.wsSettings.max_early_data",
			Type:             "number",
			Label:            i18n.T(loc, "UI_FIELD_WS_MAX_EARLY_DATA"),
			Placeholder:      "2048",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"ws"}},
		},
		{
			ID:               "ws_early_data_header",
			TargetField:      "streamSettings.wsSettings.early_data_header_name",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_WS_EARLY_DATA_HEADER"),
			Placeholder:      "Sec-WebSocket-Protocol",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"ws"}},
		},
		{
			ID:               "h2_method",
			TargetField:      "streamSettings.httpSettings.method",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_H2_METHOD"),
			Placeholder:      "PUT",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"h2", "http"}},
		},
		{
			ID:               "h2_idle_timeout",
			TargetField:      "streamSettings.httpSettings.idle_timeout",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_H2_IDLE_TIMEOUT"),
			Placeholder:      "15s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"h2", "http"}},
		},
		{
			ID:               "h2_ping_timeout",
			TargetField:      "streamSettings.httpSettings.ping_timeout",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_H2_PING_TIMEOUT"),
			Placeholder:      "15s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"h2", "http"}},
		},
		{
			ID:               "h2_headers",
			TargetField:      "streamSettings.httpSettings.headers",
			Type:             "kv_headers",
			Label:            i18n.T(loc, "UI_FIELD_H2_HEADERS"),
			GridColumn:       "col-12",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"h2", "http"}},
		},
	}
}

// BuildInboundTrojanFallbackGroup builds Sing-box Trojan fallback / fallback_for_alpn group.
func BuildInboundTrojanFallbackGroup(lang string) types.FieldGroup {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	return types.FieldGroup{
		ID:               "sb_trojan_fallback_group",
		Title:            i18n.T(loc, "UI_GROUP_SB_TROJAN_FALLBACK"),
		SupportedEngines: sbEng,
		Fields: []types.FormField{
			{
				ID:               "sb_trojan_fallback",
				TargetField:      "settings.fallback",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_TROJAN_FALLBACK"),
				Placeholder:      "127.0.0.1:80",
				GridColumn:       "col-6",
				SupportedEngines: sbEng,
			},
			{
				ID:               "sb_trojan_fallback_alpn",
				TargetField:      "settings.fallback_for_alpn",
				Type:             "json_editor",
				Label:            i18n.T(loc, "UI_FIELD_TROJAN_FALLBACK_ALPN"),
				Default:          "{}",
				GridColumn:       "col-6",
				SupportedEngines: sbEng,
			},
		},
	}
}
