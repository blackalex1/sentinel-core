package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildOutboundSecurityExtraFields returns Xray 26 TLS/REALITY extended fields scoped to xray-core.
func BuildOutboundSecurityExtraFields(lang string, allowReality bool) []types.FormField {
	_ = i18n.Locale(lang)
	fields := []types.FormField{
		{
			ID:               "ob-tls-curves",
			TargetField:      "curves",
			Type:             "text",
			Label:            "TLS Curves (PQC)",
			Placeholder:      "X25519MLKEM768,X25519",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"security": "tls"},
			GridColumn:       "col-6",
		},
		{
			ID:               "ob-tls-disable-sys-root",
			TargetField:      "disableSystemRoot",
			Type:             "checkbox",
			Label:            "Disable System Root CA",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"security": "tls"},
			GridColumn:       "col-6",
		},
		{
			ID:               "ob-tls-ech-config",
			TargetField:      "echConfigList",
			Type:             "text",
			Label:            "ECH Config List",
			Placeholder:      "base64 ECHConfigList",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"security": "tls"},
			GridColumn:       "col-12",
		},
	}
	if allowReality {
		fields = append(fields, types.FormField{
			ID:               "ob-reality-mldsa65-verify",
			TargetField:      "mldsa65Verify",
			Type:             "text",
			Label:            "ML-DSA-65 Verify (REALITY)",
			Placeholder:      "mldsa65 verify key",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"security": "reality"},
			GridColumn:       "col-12",
		})
	}
	return fields
}

// BuildOutboundTransportExtraFields returns Xray 26 extended transport options (mKCP, gRPC, WS/HTTPUpgrade, xHTTP).
func BuildOutboundTransportExtraFields(lang string, hasXHTTP bool) []types.FormField {
	_ = i18n.Locale(lang)
	res := []types.FormField{
		{
			ID:               "ob-grpc-authority",
			TargetField:      "authority",
			Type:             "text",
			Label:            "gRPC Authority",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "grpc"},
			GridColumn:       "col-6",
		},
		{
			ID:               "ob-grpc-idle-timeout",
			TargetField:      "grpcIdleTimeout",
			Type:             "number",
			Label:            "gRPC Idle Timeout (s)",
			Default:          0,
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"network": "grpc"},
			GridColumn:       "col-3",
		},
		{
			ID:               "ob-grpc-hc-timeout",
			TargetField:      "grpcHealthCheckTimeout",
			Type:             "number",
			Label:            "gRPC Health Timeout (s)",
			Default:          0,
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"network": "grpc"},
			GridColumn:       "col-3",
		},
		{
			ID:               "ob-grpc-permit-without-stream",
			TargetField:      "grpcPermitWithoutStream",
			Type:             "checkbox",
			Label:            "gRPC Permit Without Stream",
			Default:          false,
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"network": "grpc"},
			GridColumn:       "col-6",
		},
		{
			ID:               "ob-grpc-initial-win",
			TargetField:      "grpcInitialWindowsSize",
			Type:             "number",
			Label:            "gRPC Initial Windows Size",
			Default:          0,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "grpc"},
			GridColumn:       "col-6",
		},
		{
			ID:               "ob-ws-headers",
			TargetField:      "headers",
			Type:             "kv_headers",
			Label:            "Custom HTTP Headers (JSON / KV)",
			SupportedEngines: []string{"xray-core", "sing-box"},
			ShowIf:           map[string]interface{}{"network": []string{"ws", "httpupgrade", "tcp", "h2"}},
			GridColumn:       "col-12",
		},
		{
			ID:               "ob-mkcp-header",
			TargetField:      "mkcpHeaderType",
			Type:             "select",
			Label:            "mKCP Header Obfuscation",
			Default:          "none",
			SupportedEngines: []string{"xray-core"},
			Options: []types.SelectOption{
				{Value: "none", Label: "none"},
				{Value: "srtp", Label: "srtp (Video Call)"},
				{Value: "utp", Label: "utp (BitTorrent)"},
				{Value: "wechat-video", Label: "wechat-video"},
				{Value: "dtls", Label: "dtls (DTLS 1.2)"},
				{Value: "wireguard", Label: "wireguard"},
				{Value: "dns", Label: "dns (DNS packet)", SupportedEngines: []string{"xray-core"}},
			},
			ShowIf:     map[string]interface{}{"network": "mkcp"},
			GridColumn: "col-6",
		},
		{
			ID:               "ob-mkcp-seed",
			TargetField:      "seed",
			Type:             "text",
			Label:            "mKCP Seed",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "mkcp"},
			GridColumn:       "col-6",
		},
		{
			ID:               "ob-mkcp-mtu",
			TargetField:      "mkcpMtu",
			Type:             "number",
			Label:            "mKCP MTU",
			Default:          1350,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "ob-mkcp-tti",
			TargetField:      "mkcpTti",
			Type:             "number",
			Label:            "mKCP TTI (ms)",
			Default:          50,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "ob-mkcp-uplink",
			TargetField:      "mkcpUplinkCapacity",
			Type:             "number",
			Label:            "mKCP Uplink (MB/s)",
			Default:          5,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "ob-mkcp-downlink",
			TargetField:      "mkcpDownlinkCapacity",
			Type:             "number",
			Label:            "mKCP Downlink (MB/s)",
			Default:          20,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "mkcp"},
			GridColumn:       "col-3",
		},
		{
			ID:               "ob-mkcp-congestion",
			TargetField:      "mkcpCongestion",
			Type:             "checkbox",
			Label:            "mKCP Congestion Control",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "mkcp"},
			GridColumn:       "col-12",
		},
	}
	if hasXHTTP {
		res = append(res, types.FormField{
			ID:               "ob-xhttp-extra",
			TargetField:      "xhttpExtra",
			Type:             "json_editor",
			Label:            "xHTTP Extra JSON (xPaddingBytes, xmux, downloadSettings)",
			SupportedEngines: []string{"xray-core"},
			ShowIf:           map[string]interface{}{"network": "xhttp"},
			GridColumn:       "col-12",
		})
	}
	return res
}

// BuildOutboundMuxSockoptGroup builds Xray Mux & Sockopt settings fields scoped strictly to xray-core.
func BuildOutboundMuxSockoptGroup(lang string) []types.FieldGroup {
	loc := i18n.Locale(lang)
	return []types.FieldGroup{
		{
			ID:               "ob_mux_group",
			Title:            "Multiplex (Mux / XUDP)",
			SupportedEngines: []string{"xray-core"},
			Fields: []types.FormField{
				{
					ID:               "ob-mux",
					TargetField:      "mux",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_MUX_ENABLED"),
					Default:          false,
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-4",
				},
				{
					ID:               "ob-mux-concurrency",
					TargetField:      "muxConcurrency",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_MUX_CONCURRENCY"),
					Default:          8,
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-4",
				},
				{
					ID:               "ob-xudp-concurrency",
					TargetField:      "xudpConcurrency",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_XUDP_CONCURRENCY"),
					Default:          16,
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-4",
				},
				{
					ID:               "ob-xudp-proxy-udp443",
					TargetField:      "xudpProxyUDP443",
					Type:             "select",
					Label:            i18n.T(loc, "UI_FIELD_XUDP_PROXY_UDP443"),
					Default:          "reject",
					SupportedEngines: []string{"xray-core"},
					Options: []types.SelectOption{
						{Value: "reject", Label: "reject"},
						{Value: "allow", Label: "allow"},
						{Value: "skip", Label: "skip"},
					},
					GridColumn: "col-12",
				},
			},
		},
		{
			ID:               "ob_sockopt_group",
			Title:            "Sockopt",
			SupportedEngines: []string{"xray-core"},
			Fields: []types.FormField{
				{
					ID:               "ob-sockopt-mark",
					TargetField:      "mark",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_MARK"),
					Default:          0,
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-4",
				},
				{
					ID:               "ob-sockopt-tfo",
					TargetField:      "tcpFastOpen",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_TFO"),
					Default:          false,
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-4",
				},
				{
					ID:               "ob-sockopt-mptcp",
					TargetField:      "tcpMptcp",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_MPTCP"),
					Default:          false,
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-4",
				},
				{
					ID:               "ob-dialer-proxy",
					TargetField:      "dialerProxy",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_DIALER"),
					Placeholder:      "proxy-tag",
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-6",
				},
				{
					ID:               "ob-interface",
					TargetField:      "interface",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_IFACE"),
					Placeholder:      "eth0",
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-6",
				},
				{
					ID:               "ob-sockopt-domain-strategy",
					TargetField:      "domainStrategy",
					Type:             "select",
					Label:            i18n.T(loc, "UI_FIELD_DOMAIN_STRATEGY"),
					Default:          "AsIs",
					SupportedEngines: []string{"xray-core"},
					Options: []types.SelectOption{
						{Value: "AsIs", Label: "AsIs"},
						{Value: "UseIP", Label: "UseIP"},
						{Value: "UseIPv4", Label: "UseIPv4"},
						{Value: "UseIPv6", Label: "UseIPv6"},
						{Value: "UseIPv4v6", Label: "UseIPv4v6"},
						{Value: "UseIPv6v4", Label: "UseIPv6v4"},
					},
					GridColumn: "col-12",
				},
			},
		},
		{
			ID:               "ob_finalmask_group",
			Title:            i18n.T(loc, "UI_FIELD_FINALMASK"),
			SupportedEngines: []string{"xray-core"},
			Fields: []types.FormField{
				{
					ID:               "ob-finalmask",
					TargetField:      "finalmask",
					Type:             "finalmask_editor",
					Label:            i18n.T(loc, "UI_FIELD_FINALMASK"),
					SupportedEngines: []string{"xray-core"},
					GridColumn:       "col-12",
				},
			},
		},
	}
}

// BuildOutboundAdvancedTab returns an xray-core-only Mux / Sockopt / FinalMask tab.
func BuildOutboundAdvancedTab(lang string) types.TabDefinition {
	loc := i18n.Locale(lang)
	return types.TabDefinition{
		ID:               "xray_advanced",
		Title:            i18n.T(loc, "UI_TAB_MUX_SOCKOPT"),
		Icon:             "fa-wrench",
		SupportedEngines: []string{"xray-core"},
		Groups:           BuildOutboundMuxSockoptGroup(lang),
	}
}
