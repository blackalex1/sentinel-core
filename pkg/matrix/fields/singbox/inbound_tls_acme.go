package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildInboundTLSExtraFields returns Sing-box-only TLS fields (mTLS, kTLS, timeouts, provider).
func BuildInboundTLSExtraFields(lang string, requireTLSAlways bool) []types.FormField {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	var showIf map[string]interface{}
	if !requireTLSAlways {
		showIf = map[string]interface{}{"streamSettings.security": []string{"tls"}}
	}

	return []types.FormField{
		{
			ID:               "sb_tls_client_auth",
			TargetField:      "streamSettings.tlsSettings.clientAuthentication",
			Type:             "select",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CLIENT_AUTH"),
			Default:          "no",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           showIf,
			Options: []types.SelectOption{
				{Value: "no", Label: "no (disabled)", SupportedEngines: sbEng},
				{Value: "request", Label: "request", SupportedEngines: sbEng},
				{Value: "require-any", Label: "require-any", SupportedEngines: sbEng},
				{Value: "verify-if-given", Label: "verify-if-given", SupportedEngines: sbEng},
				{Value: "require-and-verify", Label: "require-and-verify", SupportedEngines: sbEng},
			},
		},
		{
			ID:               "sb_tls_client_cert_path",
			TargetField:      "streamSettings.tlsSettings.clientCertificatePath",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CLIENT_CERT_PATH"),
			Placeholder:      "/path/to/ca.crt",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           showIf,
		},
		{
			ID:               "sb_tls_handshake_timeout",
			TargetField:      "streamSettings.tlsSettings.handshakeTimeout",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_HANDSHAKE_TIMEOUT"),
			Placeholder:      "10s",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           showIf,
		},
		{
			ID:               "sb_tls_cert_provider",
			TargetField:      "streamSettings.tlsSettings.certificateProvider",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CERT_PROVIDER"),
			Placeholder:      "acme-provider-tag",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           showIf,
		},
		{
			ID:               "sb_tls_kernel_tx",
			TargetField:      "streamSettings.tlsSettings.kernelTx",
			Type:             "checkbox",
			Label:            i18n.T(loc, "UI_FIELD_TLS_KERNEL_TX"),
			Default:          false,
			GridColumn:       "col-2",
			SupportedEngines: sbEng,
			ShowIf:           showIf,
		},
		{
			ID:               "sb_tls_kernel_rx",
			TargetField:      "streamSettings.tlsSettings.kernelRx",
			Type:             "checkbox",
			Label:            i18n.T(loc, "UI_FIELD_TLS_KERNEL_RX"),
			Default:          false,
			GridColumn:       "col-2",
			SupportedEngines: sbEng,
			ShowIf:           showIf,
		},
	}
}

// BuildInboundACMEGroup returns the Sing-box 1.14+ certificate_providers ACME field group.
func BuildInboundACMEGroup(lang string, alwaysVisible bool) types.FieldGroup {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	var showIf map[string]interface{}
	if !alwaysVisible {
		showIf = map[string]interface{}{"streamSettings.security": []string{"tls"}}
	}
	return types.FieldGroup{
		ID:               "sb_tls_acme_group",
		Title:            i18n.T(loc, "UI_GROUP_SB_ACME"),
		SupportedEngines: sbEng,
		ShowIf:           showIf,
		Fields: []types.FormField{
			{
				ID:               "sb_acme_domains",
				TargetField:      "streamSettings.tlsSettings.acme.domains",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_SB_ACME_DOMAINS"),
				Placeholder:      "example.com,www.example.com",
				GridColumn:       "col-6",
				SupportedEngines: sbEng,
			},
			{
				ID:               "sb_acme_email",
				TargetField:      "streamSettings.tlsSettings.acme.email",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_SB_ACME_EMAIL"),
				Placeholder:      "admin@example.com",
				GridColumn:       "col-6",
				SupportedEngines: sbEng,
			},
			{
				ID:               "sb_acme_provider",
				TargetField:      "streamSettings.tlsSettings.acme.provider",
				Type:             "text",
				Label:            i18n.T(loc, "UI_FIELD_SB_ACME_PROVIDER"),
				Placeholder:      "letsencrypt",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               "sb_acme_alt_http",
				TargetField:      "streamSettings.tlsSettings.acme.alternativeHttpPort",
				Type:             "number",
				Label:            i18n.T(loc, "UI_FIELD_SB_ACME_ALT_HTTP"),
				Placeholder:      "80",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
			{
				ID:               "sb_acme_alt_tls",
				TargetField:      "streamSettings.tlsSettings.acme.alternativeTlsPort",
				Type:             "number",
				Label:            i18n.T(loc, "UI_FIELD_SB_ACME_ALT_TLS"),
				Placeholder:      "443",
				GridColumn:       "col-4",
				SupportedEngines: sbEng,
			},
		},
	}
}

// BuildInboundTLSGroup builds a full TLS configuration group for TLS-mandatory Sing-box protocols (TUIC, AnyTLS, Naive, Hysteria1).
func BuildInboundTLSGroup(lang string) []types.FieldGroup {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	tlsFields := []types.FormField{
		{
			ID:               "sb_tls_server_name",
			TargetField:      "streamSettings.tlsSettings.serverName",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_SNI"),
			Placeholder:      "example.com",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
		},
		{
			ID:               "sb_tls_alpn",
			TargetField:      "streamSettings.tlsSettings.alpn",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_ALPN"),
			Placeholder:      "h3,h2,http/1.1",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
		},
		{
			ID:               "sb_tls_cert_path",
			TargetField:      "streamSettings.tlsSettings.certificatePath",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_CERT_PATH"),
			Placeholder:      "/etc/ssl/certs/fullchain.pem",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
		},
		{
			ID:               "sb_tls_key_path",
			TargetField:      "streamSettings.tlsSettings.keyPath",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_KEY_PATH"),
			Placeholder:      "/etc/ssl/private/privkey.pem",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
		},
		{
			ID:               "sb_tls_min_ver",
			TargetField:      "streamSettings.tlsSettings.minVersion",
			Type:             "select",
			Label:            "Min TLS Version",
			Default:          "1.2",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			Options: []types.SelectOption{
				{Value: "1.2", Label: "TLS 1.2", SupportedEngines: sbEng},
				{Value: "1.3", Label: "TLS 1.3", SupportedEngines: sbEng},
			},
		},
		{
			ID:               "sb_tls_max_ver",
			TargetField:      "streamSettings.tlsSettings.maxVersion",
			Type:             "select",
			Label:            "Max TLS Version",
			Default:          "1.3",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			Options: []types.SelectOption{
				{Value: "1.3", Label: "TLS 1.3", SupportedEngines: sbEng},
				{Value: "1.2", Label: "TLS 1.2", SupportedEngines: sbEng},
			},
		},
		{
			ID:               "sb_tls_ech_keys",
			TargetField:      "streamSettings.tlsSettings.echServerKeys",
			Type:             "ech_generator",
			Label:            "ECH Key (PEM / Path)",
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
		},
	}
	tlsFields = append(tlsFields, BuildInboundTLSExtraFields(lang, true)...)

	return []types.FieldGroup{
		{
			ID:               "sb_tls_required_group",
			Title:            i18n.T(loc, "UI_GROUP_TLS"),
			SupportedEngines: sbEng,
			Fields:           tlsFields,
		},
		BuildInboundACMEGroup(lang, true),
	}
}
