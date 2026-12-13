package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildOutboundTLSExtraFields returns Sing-box-only outbound TLS fields.
func BuildOutboundTLSExtraFields(lang string) []types.FormField {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	tlsOrReality := map[string]interface{}{"security": []string{"tls", "reality"}}
	tlsOnly := map[string]interface{}{"security": []string{"tls"}}

	return []types.FormField{
		{
			ID:               "ob-sb-disable-sni",
			TargetField:      "disableSni",
			Type:             "checkbox",
			Label:            i18n.T(loc, "UI_FIELD_TLS_DISABLE_SNI"),
			Default:          false,
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           tlsOrReality,
		},
		{
			ID:               "ob-sb-tls-fragment",
			TargetField:      "tlsFragment",
			Type:             "checkbox",
			Label:            i18n.T(loc, "UI_FIELD_TLS_FRAGMENT"),
			Default:          false,
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           tlsOrReality,
		},
		{
			ID:               "ob-sb-tls-record-fragment",
			TargetField:      "tlsRecordFragment",
			Type:             "checkbox",
			Label:            i18n.T(loc, "UI_FIELD_TLS_RECORD_FRAGMENT"),
			Default:          false,
			GridColumn:       "col-4",
			SupportedEngines: sbEng,
			ShowIf:           tlsOrReality,
		},
		{
			ID:               "ob-sb-tls-fragment-delay",
			TargetField:      "tlsFragmentFallbackDelay",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_FRAGMENT_DELAY"),
			Placeholder:      "500ms",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOrReality,
		},
		{
			ID:               "ob-sb-cert-pubkey-sha256",
			TargetField:      "certificatePublicKeySha256",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CERT_PUBKEY_SHA"),
			Placeholder:      "base64-spki-sha256",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
		},
		{
			ID:               "ob-sb-min-version",
			TargetField:      "minVersion",
			Type:             "select",
			Label:            "Min TLS Version",
			Default:          "",
			GridColumn:       "col-3",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
			Options: []types.SelectOption{
				{Value: "", Label: "Default", SupportedEngines: sbEng},
				{Value: "1.2", Label: "1.2", SupportedEngines: sbEng},
				{Value: "1.3", Label: "1.3", SupportedEngines: sbEng},
			},
		},
		{
			ID:               "ob-sb-max-version",
			TargetField:      "maxVersion",
			Type:             "select",
			Label:            "Max TLS Version",
			Default:          "",
			GridColumn:       "col-3",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
			Options: []types.SelectOption{
				{Value: "", Label: "Default", SupportedEngines: sbEng},
				{Value: "1.2", Label: "1.2", SupportedEngines: sbEng},
				{Value: "1.3", Label: "1.3", SupportedEngines: sbEng},
			},
		},
		{
			ID:               "ob-sb-curves",
			TargetField:      "curves",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CURVES"),
			Placeholder:      "X25519MLKEM768,X25519,P256",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
		},
		{
			ID:               "ob-sb-ech-config",
			TargetField:      "echConfigList",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_ECH_CONFIG_LIST"),
			Placeholder:      "-----BEGIN ECH CONFIGS-----",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
		},
		{
			ID:               "ob-sb-ech-query-sni",
			TargetField:      "echQueryServerName",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_ECH_QUERY_SNI"),
			Placeholder:      "cloudflare-ech.com",
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
		},
		{
			ID:               "ob-sb-client-cert",
			TargetField:      "clientCertificatePath",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CLIENT_CERT_PATH"),
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
		},
		{
			ID:               "ob-sb-client-key",
			TargetField:      "clientKeyPath",
			Type:             "text",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CLIENT_KEY_PATH"),
			GridColumn:       "col-6",
			SupportedEngines: sbEng,
			ShowIf:           tlsOnly,
		},
	}
}
