package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildOutboundAdvancedTab builds the Sing-box Dialer and optional Multiplex tab for outbound schemas.
func BuildOutboundAdvancedTab(lang string, includeMux bool) types.TabDefinition {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	groups := []types.FieldGroup{
		{
			ID:               "ob_sb_dialer_group",
			Title:            i18n.T(loc, "UI_GROUP_SB_DIALER"),
			SupportedEngines: sbEng,
			Fields: []types.FormField{
				{
					ID:               "ob-sb-detour",
					TargetField:      "detour",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_DETOUR"),
					Placeholder:      "proxy-hop",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-interface",
					TargetField:      "interface",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_BIND_INTERFACE"),
					Placeholder:      "eth0",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-connect-timeout",
					TargetField:      "connectTimeout",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_CONNECT_TIMEOUT"),
					Placeholder:      "5s",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-domain-resolver",
					TargetField:      "domainResolver",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_DOMAIN_RESOLVER"),
					Placeholder:      "dns_local",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-routing-mark",
					TargetField:      "sockoptMark",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_ROUTING_MARK"),
					Placeholder:      "255",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-tfo",
					TargetField:      "tcpFastOpen",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_TFO"),
					Default:          false,
					GridColumn:       "col-3",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-mptcp",
					TargetField:      "tcpMptcp",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_MPTCP"),
					Default:          false,
					GridColumn:       "col-3",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-udp-fragment",
					TargetField:      "udpFragment",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_UDP_FRAGMENT"),
					Default:          false,
					GridColumn:       "col-3",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-reuse-addr",
					TargetField:      "reuseAddr",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_REUSE_ADDR"),
					Default:          false,
					GridColumn:       "col-3",
					SupportedEngines: sbEng,
				},
			},
		},
	}

	if includeMux {
		groups = append(groups, types.FieldGroup{
			ID:               "ob_sb_multiplex_group",
			Title:            i18n.T(loc, "UI_GROUP_SB_MULTIPLEX"),
			SupportedEngines: sbEng,
			Fields: []types.FormField{
				{
					ID:               "ob-sb-mux",
					TargetField:      "mux",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_ENABLED"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "ob-sb-mux-protocol",
					TargetField:      "multiplexProtocol",
					Type:             "select",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_PROTOCOL"),
					Default:          "h2mux",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"mux": true},
					Options: []types.SelectOption{
						{Value: "h2mux", Label: "h2mux", SupportedEngines: sbEng},
						{Value: "smux", Label: "smux", SupportedEngines: sbEng},
						{Value: "yamux", Label: "yamux", SupportedEngines: sbEng},
					},
				},
				{
					ID:               "ob-sb-mux-padding",
					TargetField:      "muxPadding",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_PADDING"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"mux": true},
				},
				{
					ID:               "ob-sb-mux-max-conn",
					TargetField:      "muxMaxConnections",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_MAX_CONN"),
					Placeholder:      "4",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"mux": true},
				},
				{
					ID:               "ob-sb-mux-min-streams",
					TargetField:      "muxMinStreams",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_MIN_STREAMS"),
					Placeholder:      "4",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"mux": true},
				},
				{
					ID:               "ob-sb-mux-max-streams",
					TargetField:      "muxMaxStreams",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_MAX_STREAMS"),
					Placeholder:      "0",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"mux": true},
				},
				{
					ID:               "ob-sb-mux-brutal",
					TargetField:      "muxBrutal",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_BRUTAL"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"mux": true},
				},
				{
					ID:               "ob-sb-mux-brutal-up",
					TargetField:      "muxBrutalUp",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_BRUTAL_UP"),
					Placeholder:      "100",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"muxBrutal": true},
				},
				{
					ID:               "ob-sb-mux-brutal-down",
					TargetField:      "muxBrutalDown",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_BRUTAL_DOWN"),
					Placeholder:      "100",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"muxBrutal": true},
				},
			},
		})
	}

	return types.TabDefinition{
		ID:               "singbox_advanced",
		Title:            i18n.T(loc, "UI_TAB_SB_ADVANCED"),
		Icon:             "fa-sliders",
		SupportedEngines: sbEng,
		Groups:           groups,
	}
}
