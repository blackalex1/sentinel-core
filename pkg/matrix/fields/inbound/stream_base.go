package inbound

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildInboundStreamTab builds a full Xray 26 + multi-core Stream/Transport TabDefinition (including FinalMask).
func BuildInboundStreamTab(lang string, allowedTransports []string, engineTransports map[string][]string, defaultNet string, includeFinalMask bool) types.TabDefinition {
	loc := i18n.Locale(lang)
	netOptions := common.OutboundNetworkOptionsFor(allowedTransports, engineTransports)

	hasNet := func(name string) bool {
		for _, n := range allowedTransports {
			if n == name {
				return true
			}
		}
		return false
	}

	fields := []types.FormField{
		{
			ID:          "network",
			TargetField: "streamSettings.network",
			Type:        "select",
			Label:       i18n.T(loc, "UI_FIELD_NETWORK"),
			Default:     defaultNet,
			Options:     netOptions,
			GridColumn:  "col-12",
		},
	}

	if hasNet("tcp") || hasNet("raw") {
		fields = append(fields, buildTCPFields(loc)...)
	}
	if hasNet("ws") {
		fields = append(fields, buildWSFields()...)
	}
	if hasNet("httpupgrade") {
		fields = append(fields, buildHTTPUpgradeFields()...)
	}
	if hasNet("grpc") {
		fields = append(fields, buildGRPCFields()...)
	}
	if hasNet("xhttp") {
		fields = append(fields, buildXHTTPFields()...)
	}
	if hasNet("h2") || hasNet("http") {
		fields = append(fields, buildH2Fields()...)
	}
	if hasNet("mkcp") {
		fields = append(fields, buildMKCPFields()...)
	}

	groups := []types.FieldGroup{
		{
			ID:     "stream_network_group",
			Fields: append(fields, sbfields.BuildInboundStreamExtras(lang)...),
		},
	}

	if includeFinalMask {
		groups = append(groups, buildFinalMaskGroup(loc))
	}

	return types.TabDefinition{
		ID:     "stream",
		Title:  i18n.T(loc, "UI_TAB_STREAM"),
		Icon:   "fa-wave-square",
		Groups: groups,
	}
}

func buildTCPFields(loc i18n.Locale) []types.FormField {
	return []types.FormField{
		{
			ID:               "tcp_header_type",
			TargetField:      "streamSettings.tcpSettings.header.type",
			Type:             "select",
			Label:            i18n.T(loc, "UI_FIELD_HEADER_TYPE"),
			Default:          "none",
			SupportedEngines: []string{"xray-core"},
			Options: []types.SelectOption{
				{Value: "none", Label: i18n.T(loc, "UI_OPT_HEADER_NONE")},
				{Value: "http", Label: i18n.T(loc, "UI_OPT_HEADER_HTTP"), SupportedEngines: []string{"xray-core"}},
			},
			ShowIf:     map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}},
			GridColumn: "col-6",
		},
		{
			ID:               "tcp_accept_proxy",
			TargetField:      "streamSettings.tcpSettings.acceptProxyProtocol",
			Type:             "checkbox",
			Label:            "Accept PROXY Protocol (TCP)",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}},
			GridColumn:       "col-6",
		},
		{
			ID:               "tcp_http_method",
			TargetField:      "streamSettings.tcpSettings.header.request.method",
			Type:             "text",
			Label:            "HTTP Method",
			Default:          "GET",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}, "streamSettings.tcpSettings.header.type": "http"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tcp_http_version",
			TargetField:      "streamSettings.tcpSettings.header.request.version",
			Type:             "text",
			Label:            "HTTP Version",
			Default:          "1.1",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}, "streamSettings.tcpSettings.header.type": "http"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tcp_http_path",
			TargetField:      "streamSettings.tcpSettings.header.request.path",
			Type:             "text",
			Label:            "HTTP Path (comma-separated)",
			Placeholder:      "/",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}, "streamSettings.tcpSettings.header.type": "http"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tcp_http_host",
			TargetField:      "streamSettings.tcpSettings.header.request.headers.Host",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_HTTP_HOST_NO_DEFAULT"),
			Placeholder:      "domain.com",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}, "streamSettings.tcpSettings.header.type": "http"},
			GridColumn:       "col-6",
		},
		{
			ID:               "tcp_http_req_headers",
			TargetField:      "streamSettings.tcpSettings.header.request.headers",
			Type:             "kv_headers",
			Label:            "HTTP Request Headers",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}, "streamSettings.tcpSettings.header.type": "http"},
			GridColumn:       "col-6",
		},
		{
			ID:               "tcp_http_response",
			TargetField:      "streamSettings.tcpSettings.header.response",
			Type:             "json_editor",
			Label:            "HTTP Header Response JSON",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": []string{"tcp", "raw"}, "streamSettings.tcpSettings.header.type": "http"},
			GridColumn:       "col-12",
		},
	}
}

func buildWSFields() []types.FormField {
	return []types.FormField{
		{
			ID:          "ws_path",
			TargetField: "streamSettings.wsSettings.path",
			Type:        "text",
			Label:       "WebSocket Path",
			Placeholder: "/ws",
			ShowIf:      map[string]interface{}{"streamSettings.network": "ws"},
			GridColumn:  "col-6",
		},
		{
			ID:          "ws_host",
			TargetField: "streamSettings.wsSettings.headers.Host",
			Type:        "text",
			Label:       "WebSocket Host",
			ShowIf:      map[string]interface{}{"streamSettings.network": "ws"},
			GridColumn:  "col-6",
		},
		{
			ID:               "ws_headers",
			TargetField:      "streamSettings.wsSettings.headers",
			Type:             "kv_headers",
			Label:            "WebSocket Custom Headers",
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "ws"},
			GridColumn:       "col-8",
		},
		{
			ID:               "ws_accept_proxy",
			TargetField:      "streamSettings.wsSettings.acceptProxyProtocol",
			Type:             "checkbox",
			Label:            "Accept PROXY Protocol (WS)",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "ws"},
			GridColumn:       "col-4",
		},
	}
}

func buildHTTPUpgradeFields() []types.FormField {
	return []types.FormField{
		{
			ID:          "httpupgrade_path",
			TargetField: "streamSettings.httpupgradeSettings.path",
			Type:        "text",
			Label:       "HTTPUpgrade Path",
			Placeholder: "/",
			ShowIf:      map[string]interface{}{"streamSettings.network": "httpupgrade"},
			GridColumn:  "col-6",
		},
		{
			ID:          "httpupgrade_host",
			TargetField: "streamSettings.httpupgradeSettings.host",
			Type:        "text",
			Label:       "HTTPUpgrade Host",
			ShowIf:      map[string]interface{}{"streamSettings.network": "httpupgrade"},
			GridColumn:  "col-6",
		},
		{
			ID:               "httpupgrade_headers",
			TargetField:      "streamSettings.httpupgradeSettings.headers",
			Type:             "kv_headers",
			Label:            "HTTPUpgrade Headers",
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "httpupgrade"},
			GridColumn:       "col-8",
		},
		{
			ID:               "httpupgrade_accept_proxy",
			TargetField:      "streamSettings.httpupgradeSettings.acceptProxyProtocol",
			Type:             "checkbox",
			Label:            "Accept PROXY Protocol",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "httpupgrade"},
			GridColumn:       "col-4",
		},
	}
}

func buildGRPCFields() []types.FormField {
	return []types.FormField{
		{
			ID:          "grpc_service_name",
			TargetField: "streamSettings.grpcSettings.serviceName",
			Type:        "text",
			Label:       "gRPC Service Name",
			Placeholder: "grpc-service",
			ShowIf:      map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:  "col-6",
		},
		{
			ID:               "grpc_authority",
			TargetField:      "streamSettings.grpcSettings.authority",
			Type:             "text",
			Label:            "gRPC Authority",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:       "col-6",
		},
		{
			ID:               "grpc_multi_mode",
			TargetField:      "streamSettings.grpcSettings.multiMode",
			Type:             "checkbox",
			Label:            "gRPC Multi Mode",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:       "col-4",
		},
		{
			ID:               "grpc_permit_without_stream",
			TargetField:      "streamSettings.grpcSettings.permit_without_stream",
			Type:             "checkbox",
			Label:            "Permit Without Stream",
			Default:          false,
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:       "col-4",
		},
		{
			ID:               "grpc_idle_timeout",
			TargetField:      "streamSettings.grpcSettings.idle_timeout",
			Type:             "number",
			Label:            "Idle Timeout (s)",
			Default:          0,
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:       "col-4",
		},
		{
			ID:               "grpc_hc_timeout",
			TargetField:      "streamSettings.grpcSettings.health_check_timeout",
			Type:             "number",
			Label:            "Health Check Timeout (s)",
			Default:          0,
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:       "col-6",
		},
		{
			ID:               "grpc_init_window",
			TargetField:      "streamSettings.grpcSettings.initial_windows_size",
			Type:             "number",
			Label:            "Initial Windows Size",
			Default:          0,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"streamSettings.network": "grpc"},
			GridColumn:       "col-6",
		},
	}
}
