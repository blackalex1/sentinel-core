package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	sbfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/singbox"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetShadowTLSCapability returns ShadowTLS capability matrix definitions for Sing-box 1.14.7.
func GetShadowTLSCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	return types.ProtocolCapability{
		Protocol:            ast.ProtoShadowTLS,
		DisplayName:         "ShadowTLS",
		Description:         i18n.T(loc, "PROTO_SHADOWTLS_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "tls",
		SupportedEngines:    sbEng,
		SupportedTransports: []string{"tcp"},
		EngineTransports:    map[string][]string{"sing-box": {"tcp"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"sing-box": {"tls"}},
		Features:            []string{"shadowtls_v3"},
		Tabs:                []string{"basic", "protocol", "stream", "sniffing", "advanced"},
		TabDefinitions: []types.TabDefinition{
			common.BuildBasicTab(lang, ast.ProtoShadowTLS, 443),
			{
				ID:               "protocol",
				Title:            i18n.T(loc, "UI_TAB_PROTOCOL"),
				Icon:             "fa-shield-halved",
				SupportedEngines: sbEng,
				Groups: []types.FieldGroup{
					{
						ID:               "shadowtls_handshake_group",
						Title:            i18n.T(loc, "UI_GROUP_SHADOWTLS_HS"),
						SupportedEngines: sbEng,
						Fields: []types.FormField{
							{
								ID:               "stls_version",
								TargetField:      "settings.version",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_SHADOWTLS_VERSION"),
								Default:          "3",
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
								Options:          sbfields.OutboundShadowTLSVersionOptions(),
							},
							{
								ID:               "stls_handshake_server",
								TargetField:      "settings.handshakeServer",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SHADOWTLS_SNI"),
								Placeholder:      "handshake.example.com",
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
							},
							{
								ID:               "stls_handshake_port",
								TargetField:      "streamSettings.shadowtls.handshakePort",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_STLS_HS_PORT"),
								Default:          443,
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
							},
							{
								ID:               "stls_password",
								TargetField:      "settings.password",
								Type:             "password",
								Label:            i18n.T(loc, "UI_FIELD_PASSWORD"),
								GridColumn:       "col-6",
								SupportedEngines: sbEng,
							},
							{
								ID:               "stls_wildcard_sni",
								TargetField:      "settings.wildcard_sni",
								Type:             "select",
								Label:            i18n.T(loc, "UI_FIELD_STLS_WILDCARD_SNI"),
								Default:          "off",
								GridColumn:       "col-4",
								SupportedEngines: sbEng,
								Options: []types.SelectOption{
									{Value: "off", Label: "off", SupportedEngines: sbEng},
									{Value: "authed", Label: "authed", SupportedEngines: sbEng},
									{Value: "all", Label: "all", SupportedEngines: sbEng},
								},
							},
							{
								ID:               "stls_strict_mode",
								TargetField:      "settings.strict_mode",
								Type:             "checkbox",
								Label:            i18n.T(loc, "UI_FIELD_STLS_STRICT_MODE"),
								Default:          true,
								GridColumn:       "col-2",
								SupportedEngines: sbEng,
							},
							{
								ID:               "stls_hs_for_sni",
								TargetField:      "settings.handshake_for_server_name",
								Type:             "json_editor",
								Label:            i18n.T(loc, "UI_FIELD_STLS_HS_FOR_SNI"),
								Default:          "{}",
								GridColumn:       "col-12",
								SupportedEngines: sbEng,
							},
						},
					},
				},
			},
			{
				ID:               "stream",
				Title:            i18n.T(loc, "UI_TAB_STREAM"),
				Icon:             "fa-wave-square",
				SupportedEngines: sbEng,
				Groups:           sbfields.BuildInboundDialerMuxGroup(lang, false),
			},
			common.BuildSniffingTab(lang),
			common.BuildAdvancedTab(lang),
		},
	}
}
