package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/fields/common"
	xrfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/xray"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// GetOutboundMasqueCapability returns the capability definition for MASQUE outbound (Xray).
func GetOutboundMasqueCapability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	engineTransports := map[string][]string{"xray-core": {"masque"}}
	engineSecurity := map[string][]string{"xray-core": {"tls"}}
	return types.ProtocolCapability{
		Protocol:            ast.ProtoMasque,
		DisplayName:         "MASQUE",
		Description:         "HTTP/3 MASQUE CONNECT-UDP/CONNECT-IP tunnel outbound",
		DefaultPort:         443,
		DefaultTransport:    "masque",
		DefaultSecurity:     "tls",
		SupportedEngines:    []string{"xray-core"},
		SupportedTransports: []string{"masque"},
		SupportedSecurity:   []string{"tls"},
		EngineTransports:    engineTransports,
		EngineSecurity:      engineSecurity,
		Tabs:                []string{"basic", "security", "fallbacks", "xray_advanced"},
		TabDefinitions: []types.TabDefinition{
			{
				ID:               "basic",
				Title:            i18n.T(loc, "UI_TAB_BASIC"),
				Icon:             "fa-sliders",
				SupportedEngines: []string{"xray-core"},
				Groups: []types.FieldGroup{
					{
						ID:               "basic_group",
						SupportedEngines: []string{"xray-core"},
						Fields: []types.FormField{
							{
								ID:               "ob-remark",
								TargetField:      "remark",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_REMARK"),
								Placeholder:      "masque-proxy",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-tag",
								TargetField:      "tag",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_TAG"),
								Placeholder:      "masque-out",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-host",
								TargetField:      "host",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SERVER_HOST"),
								Placeholder:      "1.1.1.1 or masque.example.com",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-8",
							},
							{
								ID:               "ob-port",
								TargetField:      "port",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_PORT"),
								Default:          443,
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-4",
							},
							{
								ID:               "ob-local-address",
								TargetField:      "localAddress",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_LOCAL_ADDRESS"),
								Default:          "10.0.0.2/32",
								Placeholder:      "10.0.0.2/32",
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-mtu",
								TargetField:      "mtu",
								Type:             "number",
								Label:            i18n.T(loc, "UI_FIELD_MTU"),
								Default:          1280,
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-private-key",
								TargetField:      "secretKey",
								Type:             "password",
								Label:            i18n.T(loc, "UI_FIELD_PRIVATE_KEY"),
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							{
								ID:               "ob-peer-public-key",
								TargetField:      "publicKey",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_PEER_PUBLIC_KEY"),
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
						},
					},
				},
			},
			{
				ID:               "security",
				Title:            i18n.T(loc, "UI_TAB_SECURITY"),
				Icon:             "fa-lock",
				SupportedEngines: []string{"xray-core"},
				Groups: []types.FieldGroup{
					{
						ID:               "security_group",
						SupportedEngines: []string{"xray-core"},
						Fields: append([]types.FormField{
							{
								ID:               "ob-sni",
								TargetField:      "sni",
								Type:             "text",
								Label:            i18n.T(loc, "UI_FIELD_SNI"),
								SupportedEngines: []string{"xray-core"},
								GridColumn:       "col-6",
							},
							common.BuildOutboundPinSHA256Field(lang, []string{"xray-core"}, nil),
						}, xrfields.BuildOutboundSecurityExtraFields(lang, false)...),
					},
				},
			},
			common.BuildOutboundFallbackTab(lang),
			xrfields.BuildOutboundAdvancedTab(lang),
		},
	}
}
