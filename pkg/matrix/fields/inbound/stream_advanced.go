package inbound

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func buildXHTTPFields() []types.FormField {
	return []types.FormField{
		{
			ID:               "xhttp_mode",
			TargetField:      "streamSettings.xhttpSettings.mode",
			Type:             "select",
			Label:            "xHTTP Mode",
			Default:          "auto",
			SupportedEngines: []string{"xray-core"},
			Options: []types.SelectOption{
				{Value: "auto", Label: "auto"},
				{Value: "packet-up", Label: "packet-up"},
				{Value: "stream-up", Label: "stream-up"},
				{Value: "stream-one", Label: "stream-one"},
			},
			ShowIf:     map[string]interface{}{"streamSettings.network": "xhttp"},
			GridColumn: "col-4",
		},
		{
			ID:               "xhttp_host",
			TargetField:      "streamSettings.xhttpSettings.host",
			Type:             "text",
			Label:            "xHTTP Host",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "xhttp"},
			GridColumn:       "col-4",
		},
		{
			ID:               "xhttp_path",
			TargetField:      "streamSettings.xhttpSettings.path",
			Type:             "text",
			Label:            "xHTTP Path",
			Placeholder:      "/",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "xhttp"},
			GridColumn:       "col-4",
		},
		{
			ID:               "xhttp_extra",
			TargetField:      "streamSettings.xhttpSettings.extra",
			Type:             "json_editor",
			Label:            "xHTTP Extra JSON (xPaddingBytes, headers, scMaxEachPostBytes, xmux)",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "xhttp"},
			GridColumn:       "col-12",
		},
	}
}

func buildH2Fields() []types.FormField {
	return []types.FormField{
		{
			ID:               "h2_path",
			TargetField:      "streamSettings.httpSettings.path",
			Type:             "text",
			Label:            "HTTP/2 Path",
			Placeholder:      "/",
			SupportedEngines: []string{"sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"h2", "http"}},
			GridColumn:       "col-6",
		},
		{
			ID:               "h2_host",
			TargetField:      "streamSettings.httpSettings.host",
			Type:             "text",
			Label:            "HTTP/2 Host",
			SupportedEngines: []string{"sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"h2", "http"}},
			GridColumn:       "col-6",
		},
	}
}

func buildMKCPFields() []types.FormField {
	return []types.FormField{
		{
			ID:               "mkcp_header",
			TargetField:      "streamSettings.kcpSettings.header.type",
			Type:             "select",
			Label:            "mKCP Header Type",
			Default:          "none",
			SupportedEngines: []string{"xray-core"},
			Options: []types.SelectOption{
				{Value: "none", Label: "none"},
				{Value: "srtp", Label: "srtp"},
				{Value: "utp", Label: "utp"},
				{Value: "wechat-video", Label: "wechat-video"},
				{Value: "dtls", Label: "dtls"},
				{Value: "wireguard", Label: "wireguard"},
				{Value: "dns", Label: "dns", SupportedEngines: []string{"xray-core"}},
			},
			ShowIf:     map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn: "col-6",
		},
		{
			ID:               "mkcp_seed",
			TargetField:      "streamSettings.kcpSettings.seed",
			Type:             "text",
			Label:            "mKCP Seed",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-6",
		},
		{
			ID:               "mkcp_mtu",
			TargetField:      "streamSettings.kcpSettings.mtu",
			Type:             "number",
			Label:            "MTU",
			Default:          1350,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "mkcp_tti",
			TargetField:      "streamSettings.kcpSettings.tti",
			Type:             "number",
			Label:            "TTI (ms)",
			Default:          50,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "mkcp_uplink",
			TargetField:      "streamSettings.kcpSettings.uplinkCapacity",
			Type:             "number",
			Label:            "Uplink (MB/s)",
			Default:          5,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "mkcp_downlink",
			TargetField:      "streamSettings.kcpSettings.downlinkCapacity",
			Type:             "number",
			Label:            "Downlink (MB/s)",
			Default:          20,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "mkcp_read_buf",
			TargetField:      "streamSettings.kcpSettings.readBufferSize",
			Type:             "number",
			Label:            "Read Buffer (MB)",
			Default:          2,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-4",
		},
		{
			ID:               "mkcp_write_buf",
			TargetField:      "streamSettings.kcpSettings.writeBufferSize",
			Type:             "number",
			Label:            "Write Buffer (MB)",
			Default:          2,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-4",
		},
		{
			ID:               "mkcp_congestion",
			TargetField:      "streamSettings.kcpSettings.congestion",
			Type:             "checkbox",
			Label:            "Congestion Control",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "mkcp"},
			GridColumn:       "col-4",
		},
	}
}

func buildFinalMaskGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:               "stream_finalmask_group",
		Title:            i18n.T(loc, "UI_FIELD_FINALMASK"),
		SupportedEngines: []string{"xray-core"},
		Fields: []types.FormField{
			{
				ID:               "ib_finalmask",
				TargetField:      "streamSettings.finalmask",
				Type:             "finalmask_editor",
				Label:            i18n.T(loc, "UI_FIELD_FINALMASK"),
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-12",
			},
		},
	}
}
