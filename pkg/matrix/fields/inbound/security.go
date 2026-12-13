package inbound

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildInboundSecurityTab builds full TLS + REALITY Security TabDefinition without hardcoded SNI defaults.
func BuildInboundSecurityTab(lang string, allowedSecurity []string, engineSecurity map[string][]string, defaultSec string, allowReality bool) types.TabDefinition {
	loc := i18n.Locale(lang)
	groups := []types.FieldGroup{
		{
			ID: "security_type_group",
			Fields: []types.FormField{
				{
					ID:          "security",
					TargetField: "streamSettings.security",
					Type:        "select",
					Label:       i18n.T(loc, "UI_FIELD_SECURITY"),
					Default:     defaultSec,
					Options:     common.OutboundSecurityOptions(allowedSecurity, engineSecurity, lang),
					GridColumn:  "col-12",
				},
			},
		},
		{
			ID:     "tls_settings_group",
			Title:  "TLS Settings",
			ShowIf: map[string]interface{}{"streamSettings.security": "tls"},
			Fields: append(
				buildTLSBaseFields(loc),
				sbfields.BuildInboundTLSExtraFields(lang, false)...,
			),
		},
		sbfields.BuildInboundACMEGroup(lang, false),
	}

	if allowReality {
		groups = append(groups, buildRealityGroup(loc))
	}

	return types.TabDefinition{
		ID:     "security",
		Title:  i18n.T(loc, "UI_TAB_SECURITY"),
		Icon:   "fa-shield-halved",
		Groups: groups,
	}
}

func buildTLSBaseFields(loc i18n.Locale) []types.FormField {
	return []types.FormField{
		{
			ID:          "tls_server_name",
			TargetField: "streamSettings.tlsSettings.serverName",
			Type:        "text",
			Label:       "Server Name (SNI)",
			Placeholder: i18n.T(loc, "UI_PLACEHOLDER_SNI_NO_CERT"),
			GridColumn:  "col-6",
		},
		{
			ID:          "tls_alpn",
			TargetField: "streamSettings.tlsSettings.alpn",
			Type:        "text",
			Label:       "ALPN",
			Placeholder: "h2,http/1.1",
			GridColumn:  "col-6",
		},
		{
			ID:               "tls_certificates",
			TargetField:      "streamSettings.tlsSettings.certificates",
			Type:             "certificates_list",
			Label:            i18n.T(loc, "UI_FIELD_TLS_CERTIFICATES"),
			SupportedEngines: []string{"xray-core", "sing-box"},
			GridColumn:       "col-12",
		},
		{
			ID:               "tls_reject_unknown_sni",
			TargetField:      "streamSettings.tlsSettings.rejectUnknownSni",
			Type:             "checkbox",
			Label:            "Reject Unknown SNI",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tls_disable_system_root",
			TargetField:      "streamSettings.tlsSettings.disableSystemRoot",
			Type:             "checkbox",
			Label:            "Disable System Root",
			Default:          false,
			SupportedEngines: []string{"xray-core"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tls_ocsp_stapling",
			TargetField:      "streamSettings.tlsSettings.ocspStapling",
			Type:             "number",
			Label:            "OCSP Stapling Interval (s)",
			Default:          0,
			SupportedEngines: []string{"xray-core"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tls_min_version",
			TargetField:      "streamSettings.tlsSettings.minVersion",
			Type:             "select",
			Label:            "Min TLS Version",
			Default:          "1.2",
			SupportedEngines: []string{"xray-core", "sing-box"},
			Options: []types.SelectOption{
				{Value: "", Label: i18n.T(loc, "UI_OPT_AUTO_DEFAULT")},
				{Value: "1.2", Label: "TLS 1.2"},
				{Value: "1.3", Label: "TLS 1.3"},
			},
			GridColumn: "col-4",
		},
		{
			ID:               "tls_max_version",
			TargetField:      "streamSettings.tlsSettings.maxVersion",
			Type:             "select",
			Label:            "Max TLS Version",
			Default:          "1.3",
			SupportedEngines: []string{"xray-core", "sing-box"},
			Options: []types.SelectOption{
				{Value: "", Label: i18n.T(loc, "UI_OPT_AUTO_DEFAULT")},
				{Value: "1.2", Label: "TLS 1.2"},
				{Value: "1.3", Label: "TLS 1.3"},
			},
			GridColumn: "col-4",
		},
		{
			ID:               "tls_curves",
			TargetField:      "streamSettings.tlsSettings.curves",
			Type:             "text",
			Label:            "Curves (PQC / ECDH)",
			Placeholder:      "X25519MLKEM768,X25519",
			SupportedEngines: []string{"xray-core", "sing-box"},
			GridColumn:       "col-4",
		},
		{
			ID:               "tls_cipher_suites",
			TargetField:      "streamSettings.tlsSettings.cipherSuites",
			Type:             "text",
			Label:            "Cipher Suites",
			SupportedEngines: []string{"xray-core", "sing-box"},
			GridColumn:       "col-6",
		},
		{
			ID:          "tls_fingerprint",
			TargetField: "streamSettings.tlsSettings.fingerprint",
			Type:        "select",
			Label:       i18n.T(loc, "UI_FIELD_FINGERPRINT"),
			Default:     "chrome",
			Options:     common.OutboundFingerprintOptions(),
			GridColumn:  "col-6",
		},
		{
			ID:               "tls_ech_server_keys",
			TargetField:      "streamSettings.tlsSettings.echServerKeys",
			Type:             "ech_generator",
			Label:            "ECH Server Keys (Encrypted Client Hello)",
			Placeholder:      "base64 ECHServerKeys",
			SupportedEngines: []string{"xray-core", "sing-box"},
			GridColumn:       "col-12",
		},
	}
}

func buildRealityGroup(loc i18n.Locale) types.FieldGroup {
	return types.FieldGroup{
		ID:     "reality_settings_group",
		Title:  "REALITY Settings",
		ShowIf: map[string]interface{}{"streamSettings.security": "reality"},
		Fields: []types.FormField{
			{
				ID:          "dest",
				TargetField: "streamSettings.realitySettings.dest",
				Type:        "text",
				Label:       "Target / Dest (host:443)",
				Placeholder: "example.com:443",
				GridColumn:  "col-6",
			},
			{
				ID:          "serverNames",
				TargetField: "streamSettings.realitySettings.serverNames",
				Type:        "text",
				Label:       i18n.T(loc, "UI_FIELD_REALITY_SERVER_NAMES"),
				Placeholder: "example.com",
				GridColumn:  "col-6",
			},
			{
				ID:          "privateKey",
				TargetField: "streamSettings.realitySettings.privateKey",
				Type:        "keypair_generator",
				Label:       "Private Key",
				GridColumn:  "col-6",
			},
			{
				ID:          "publicKey",
				TargetField: "streamSettings.realitySettings.publicKey",
				Type:        "text",
				Label:       "Public Key",
				GridColumn:  "col-6",
			},
			{
				ID:          "shortIds",
				TargetField: "streamSettings.realitySettings.shortIds",
				Type:        "text",
				Label:       i18n.T(loc, "UI_FIELD_REALITY_SHORT_IDS"),
				Placeholder: "8f9c2d1b",
				GridColumn:  "col-6",
			},
			{
				ID:               "spiderX",
				TargetField:      "streamSettings.realitySettings.spiderX",
				Type:             "text",
				Label:            "SpiderX",
				Placeholder:      "/",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-6",
			},
			{
				ID:               "reality_min_ver",
				TargetField:      "streamSettings.realitySettings.minClientVer",
				Type:             "text",
				Label:            "Min Client Ver",
				Placeholder:      "26.1.0",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-3",
			},
			{
				ID:               "reality_max_ver",
				TargetField:      "streamSettings.realitySettings.maxClientVer",
				Type:             "text",
				Label:            "Max Client Ver",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-3",
			},
			{
				ID:               "reality_xver",
				TargetField:      "streamSettings.realitySettings.xver",
				Type:             "select",
				Label:            "PROXY Protocol (xver)",
				Default:          0,
				SupportedEngines: []string{"xray-core"},
				Options: []types.SelectOption{
					{Value: "0", Label: i18n.T(loc, "UI_OPT_DISABLED_ZERO")},
					{Value: "1", Label: "1"},
					{Value: "2", Label: "2"},
				},
				GridColumn: "col-3",
			},
			{
				ID:               "reality_max_time_diff",
				TargetField:      "streamSettings.realitySettings.maxTimeDiff",
				Type:             "number",
				Label:            "Max Time Diff (ms)",
				Default:          0,
				SupportedEngines: []string{"xray-core", "sing-box"},
				GridColumn:       "col-3",
			},
			{
				ID:               "reality_mldsa65_seed",
				TargetField:      "streamSettings.realitySettings.mldsa65Seed",
				Type:             "mldsa65_generator",
				Label:            "ML-DSA-65 Seed (Post-Quantum)",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-6",
			},
			{
				ID:               "reality_mldsa65_verify",
				TargetField:      "streamSettings.realitySettings.mldsa65Verify",
				Type:             "text",
				Label:            "ML-DSA-65 Verify",
				SupportedEngines: []string{"xray-core"},
				GridColumn:       "col-6",
			},
		},
	}
}
