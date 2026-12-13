package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/inbound"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetAnyTLSInboundCapability returns the Sing-box AnyTLS inbound capability definition.
func GetAnyTLSInboundCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}
	secTab := inbound.BuildInboundSecurityTab(lang, []string{"tls"}, map[string][]string{"sing-box": {"tls"}}, "tls", false)

	return types.ProtocolCapability{
		Protocol:            ast.ProtoAnyTLS,
		DisplayName:         "AnyTLS",
		Description:         i18n.T(loc, "PROTO_ANYTLS_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Tabs:                []string{"basic", "protocol", "security", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTab(lang, ast.ProtoAnyTLS, 443),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-shield-halved",
				SupportedEngines: sbEng,
				Groups: append([]types.FieldGroup{
					{
						ID:               "anytls_settings_group",
						Title:            i18n.T(loc, "UI_GROUP_ANYTLS_SETTINGS"),
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "anytls_padding_scheme",
								TargetField:      "settings.padding_scheme",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_ANYTLS_PADDING"),
								Placeholder:      "stop=8,0=30-30",
								GridColumn:       "col-12",
								SupportedEngines: sbEng,
							},
						},
					},
				}, sbfields.BuildInboundDialerMuxGroup(lang, false)...),
			},
			secTab,
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}

// GetOutboundAnyTLSCapability returns the AnyTLS outbound UI schema capability for Sing-box.
func GetOutboundAnyTLSCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoAnyTLS,
		DisplayName:         "AnyTLS",
		Description:         i18n.T(loc, "UI_OUTBOUND_ANYTLS_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Tabs:                []string{"basic", "security", "fallbacks", "singbox_advanced"},
		TabDefinitions: []types.TabDefinition{
			{
				ID:    "basic",
				Title: i18n.T(loc, "UI_TAB_BASIC"),
				Icon:  "fa-sliders",
				Groups: []types.FieldGroup{
					{
						ID: "basic_group",
						Fields: []types.FormField{
							{ID: "ob-remark", TargetField: "remark", Type: "text", Label: i18n.T(loc, "UI_FIELD_REMARK"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-tag", TargetField: "tag", Type: "text", Label: i18n.T(loc, "UI_FIELD_TAG"), SupportedEngines: sbEng, Placeholder: "anytls-out", GridColumn: "col-6"},
							{ID: "ob-host", TargetField: "host", Type: "text", Label: i18n.T(loc, "UI_FIELD_SERVER_HOST"), SupportedEngines: sbEng, GridColumn: "col-8"},
							{ID: "ob-port", TargetField: "port", Type: "number", Label: i18n.T(loc, "UI_FIELD_PORT"), SupportedEngines: sbEng, Default: 443, GridColumn: "col-4"},
							{ID: "ob-password", TargetField: "password", Type: "password", Label: i18n.T(loc, "UI_FIELD_PASSWORD"), SupportedEngines: sbEng, GridColumn: "col-12"},
							{ID: "ob-anytls-idle-check", TargetField: "idleSessionCheckInterval", Type: "text", Label: i18n.T(loc, "UI_FIELD_ANYTLS_IDLE_CHECK"), Placeholder: "30s", SupportedEngines: sbEng, GridColumn: "col-4"},
							{ID: "ob-anytls-idle-timeout", TargetField: "idleSessionTimeout", Type: "text", Label: i18n.T(loc, "UI_FIELD_ANYTLS_IDLE_TIMEOUT"), Placeholder: "30s", SupportedEngines: sbEng, GridColumn: "col-4"},
							{ID: "ob-anytls-min-idle", TargetField: "minIdleSession", Type: "number", Label: i18n.T(loc, "UI_FIELD_ANYTLS_MIN_IDLE"), Placeholder: "5", SupportedEngines: sbEng, GridColumn: "col-4"},
						},
					},
				},
			},
			{
				ID:    "security",
				Title: i18n.T(loc, "UI_TAB_SECURITY"),
				Icon:  "fa-lock",
				Groups: []types.FieldGroup{
					{
						ID: "security_group",
						Fields: append([]types.FormField{
							{ID: "ob-sni", TargetField: "sni", Type: "text", Label: i18n.T(loc, "UI_FIELD_SNI"), SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-fp", TargetField: "fingerprint", Type: "select", Label: i18n.T(loc, "UI_FIELD_FINGERPRINT"), Options: common.OutboundFingerprintOptions(), Default: "chrome", SupportedEngines: sbEng, GridColumn: "col-6"},
							{ID: "ob-alpn", TargetField: "alpn", Type: "select", Label: i18n.T(loc, "UI_FIELD_ALPN"), Options: common.OutboundALPNOptions(lang), SupportedEngines: sbEng, GridColumn: "col-6"},
							common.BuildOutboundAllowInsecureField(lang, sbEng, nil, "col-6"),
						}, sbfields.BuildOutboundTLSExtraFields(lang)...),
					},
				},
			},
			common.BuildOutboundFallbackTab(lang),
			sbfields.BuildOutboundAdvancedTab(lang, false),
		},
	}
}
