package singbox

import (
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildInboundDialerMuxGroup returns Sing-box common inbound Dialer (and optional Multiplex) groups.
func BuildInboundDialerMuxGroup(lang string, allowMux bool) []types.FieldGroup {
	loc := i18n.Locale(lang)
	sbEng := []string{"sing-box"}

	groups := []types.FieldGroup{
		{
			ID:               "sb_inbound_dialer_group",
			Title:            i18n.T(loc, "UI_GROUP_SB_DIALER"),
			SupportedEngines: sbEng,
			Fields: []types.FormField{
				{
					ID:               "sb_in_detour",
					TargetField:      "settings.detour",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_DETOUR"),
					Placeholder:      "outbound-tag",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_bind_interface",
					TargetField:      "settings.bind_interface",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_BIND_INTERFACE"),
					Placeholder:      "eth0",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_routing_mark",
					TargetField:      "settings.routing_mark",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_ROUTING_MARK"),
					Placeholder:      "255",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_netns",
					TargetField:      "settings.netns",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_NETNS"),
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_udp_timeout",
					TargetField:      "settings.udp_timeout",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_UDP_TIMEOUT"),
					Placeholder:      "5m",
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_tfo",
					TargetField:      "settings.tcp_fast_open",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_TFO"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_mptcp",
					TargetField:      "settings.tcp_multi_path",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SOCKOPT_MPTCP"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_udp_fragment",
					TargetField:      "settings.udp_fragment",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_UDP_FRAGMENT"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_reuse_addr",
					TargetField:      "settings.reuse_addr",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_REUSE_ADDR"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_disable_tcp_ka",
					TargetField:      "settings.disable_tcp_keep_alive",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_TCP_KEEPALIVE_DIS"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_tcp_ka",
					TargetField:      "settings.tcp_keep_alive",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_TCP_KEEPALIVE"),
					Placeholder:      "5m",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_tcp_ka_int",
					TargetField:      "settings.tcp_keep_alive_interval",
					Type:             "text",
					Label:            i18n.T(loc, "UI_FIELD_SB_TCP_KEEPALIVE_INT"),
					Placeholder:      "75s",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
				},
			},
		},
	}

	if allowMux {
		groups = append(groups, types.FieldGroup{
			ID:               "sb_inbound_multiplex_group",
			Title:            i18n.T(loc, "UI_GROUP_SB_MULTIPLEX"),
			SupportedEngines: sbEng,
			Fields: []types.FormField{
				{
					ID:               "sb_in_mux_enabled",
					TargetField:      "settings.multiplex.enabled",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_ENABLED"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
				},
				{
					ID:               "sb_in_mux_padding",
					TargetField:      "settings.multiplex.padding",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_PADDING"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"settings.multiplex.enabled": true},
				},
				{
					ID:               "sb_in_mux_brutal",
					TargetField:      "settings.multiplex.brutal.enabled",
					Type:             "checkbox",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_BRUTAL"),
					Default:          false,
					GridColumn:       "col-4",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"settings.multiplex.enabled": true},
				},
				{
					ID:               "sb_in_mux_brutal_up",
					TargetField:      "settings.multiplex.brutal.up_mbps",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_BRUTAL_UP"),
					Placeholder:      "100",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"settings.multiplex.enabled": true},
				},
				{
					ID:               "sb_in_mux_brutal_down",
					TargetField:      "settings.multiplex.brutal.down_mbps",
					Type:             "number",
					Label:            i18n.T(loc, "UI_FIELD_SB_MUX_BRUTAL_DOWN"),
					Placeholder:      "100",
					GridColumn:       "col-6",
					SupportedEngines: sbEng,
					ShowIf:           map[string]interface{}{"settings.multiplex.enabled": true},
				},
			},
		})
	}

	return groups
}
