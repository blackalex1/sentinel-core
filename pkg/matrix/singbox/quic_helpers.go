package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func buildInboundQUICOptionsGroup(lang string, groupID string, targetPrefix string) types.FieldGroup {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	return types.FieldGroup{
		ID:               groupID,
		Title:            i18n.T(loc, "UI_GROUP_BANDWIDTH_QUIC"),
		SupportedEngines: sbEng,
		Fields: []types.FormField{
			{
				ID:               groupID + "_idle_timeout",
				TargetField:      targetPrefix + ".idle_timeout",
				Type:             "text",
				Label:            "QUIC Idle Timeout",
				Placeholder:      "30s",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               groupID + "_keep_alive",
				TargetField:      targetPrefix + ".keep_alive_period",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_SB_QUIC_KEEPALIVE"),
				Placeholder:      "10s",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               groupID + "_init_pkt",
				TargetField:      targetPrefix + ".initial_packet_size",
				Type:             "number",
				Label:            i18n.T(loc, "UI_FIELD_SB_QUIC_INIT_PKT"),
				Placeholder:      "1252",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               groupID + "_stream_win",
				TargetField:      targetPrefix + ".stream_receive_window",
				Type:             "number",
				Label:            "QUIC Stream Receive Window",
				Placeholder:      "8388608",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               groupID + "_conn_win",
				TargetField:      targetPrefix + ".connection_receive_window",
				Type:             "number",
				Label:            "QUIC Conn Receive Window",
				Placeholder:      "20971520",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               groupID + "_max_streams",
				TargetField:      targetPrefix + ".max_concurrent_streams",
				Type:             "number",
				Label:            "QUIC Max Concurrent Streams",
				Placeholder:      "1024",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               groupID + "_disable_pmtud",
				TargetField:      targetPrefix + ".disable_path_mtu_discovery",
				Type:             "checkbox",
				Label:            "Disable Path MTU Discovery",
				Default:          false,
				GridColumn:       "col-6",
				SupportedEngines: sbEng,
			},
		},
	}
}
