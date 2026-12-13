package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildOutboundTransportExtraFields returns Sing-box-only outbound transport fields.
func BuildOutboundTransportExtraFields(lang string) []types.FormField {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	return []types.FormField{
		{
			ID:               "ob-sb-ws-max-early-data",
			TargetField:      "maxEarlyData",
			Type:             "number",
			Label:            i18n.T(loc, "UI_FIELD_WS_MAX_EARLY_DATA"),
			Placeholder:      "2048",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"network": []string{"ws"}},
		},
		{
			ID:               "ob-sb-ws-early-data-header",
			TargetField:      "earlyDataHeaderName",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_WS_EARLY_DATA_HEADER"),
			Placeholder:      "Sec-WebSocket-Protocol",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"network": []string{"ws"}},
		},
		{
			ID:               "ob-sb-h2-method",
			TargetField:      "method",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_H2_METHOD"),
			Placeholder:      "PUT",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"network": []string{"h2"}},
		},
		{
			ID:               "ob-sb-h2-idle-timeout",
			TargetField:      "idleTimeout",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_H2_IDLE_TIMEOUT"),
			Placeholder:      "15s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"network": []string{"h2"}},
		},
		{
			ID:               "ob-sb-h2-ping-timeout",
			TargetField:      "pingTimeout",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_H2_PING_TIMEOUT"),
			Placeholder:      "15s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           map[string]interface{}{"network": []string{"h2"}},
		},
	}
}
