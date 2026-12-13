package common

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

// BuildBasicTab returns the standard Basic settings tab.
func BuildBasicTab(lang string, proto string, defaultPort int) types.TabDefinition {
	return BuildBasicTabCustom(lang, proto, defaultPort, true, true)
}

// BuildBasicTabCustom builds the Basic tab with optional port and clients manager visibility.
func BuildBasicTabCustom(lang string, proto string, defaultPort int, showPort bool, showClients bool) types.TabDefinition {
	loc := i18n.Locale(lang)
	basicFields := []types.FormField{
		{
			ID:          "remark",
			TargetField: "remark",
			Type:        "text",
			Label:       i18n.T(loc, "UI_FIELD_REMARK"),
			Placeholder: proto,
			GridColumn:  "col-12",
		},
	}
	if showPort {
		basicFields = append(basicFields, types.FormField{
			ID:          "port",
			TargetField: "port",
			Type:        "port_generator",
			Label:       i18n.T(loc, "UI_FIELD_PORT"),
			Default:     defaultPort,
			GridColumn:  "col-4",
		})
	}
	basicFields = append(basicFields,
		types.FormField{
			ID:          "protocol",
			TargetField: "protocol",
			Type:        "select",
			Label:       i18n.T(loc, "UI_FIELD_PROTOCOL"),
			Default:     proto,
			GridColumn:  "col-4",
		},
		types.FormField{
			ID:          "core",
			TargetField: "core",
			Type:        "select",
			Label:       i18n.T(loc, "UI_FIELD_CORE"),
			GridColumn:  "col-4",
		},
		types.FormField{
			ID:          "total",
			TargetField: "total",
			Type:        "number",
			Label:       i18n.T(loc, "UI_FIELD_TOTAL_TRAFFIC"),
			Default:     0,
			GridColumn:  "col-4",
		},
		types.FormField{
			ID:          "expiryTime",
			TargetField: "expiryTime",
			Type:        "number",
			Label:       i18n.T(loc, "UI_FIELD_EXPIRY_DATE"),
			Default:     0,
			GridColumn:  "col-4",
		},
		types.FormField{
			ID:          "enable",
			TargetField: "enable",
			Type:        "checkbox",
			Label:       i18n.T(loc, "UI_FIELD_ENABLE"),
			Default:     true,
			GridColumn:  "col-4",
		},
		types.FormField{
			ID:          "externalHost",
			TargetField: "externalHost",
			Type:        "text",
			Label:       i18n.T(loc, "UI_FIELD_EXTERNAL_HOST"),
			GridColumn:  "col-12",
		},
	)
	if showClients {
		basicFields = append(basicFields, types.FormField{
			ID:          "clients",
			TargetField: "settings.clients",
			Type:        "clients_manager",
			Label:       i18n.T(loc, "UI_FIELD_CLIENTS"),
			GridColumn:  "col-12",
		})
	}

	return types.TabDefinition{
		ID:    "basic",
		Title: i18n.T(loc, "UI_TAB_BASIC"),
		Icon:  "fa-sliders",
		Groups: []types.FieldGroup{
			{
				ID:     "basic_group",
				Fields: basicFields,
			},
		},
	}
}

// BuildSniffingTab returns the universal Sniffing settings tab.
func BuildSniffingTab(lang string) types.TabDefinition {
	loc := i18n.Locale(lang)
	return types.TabDefinition{
		ID:    "sniffing",
		Title: i18n.T(loc, "UI_TAB_SNIFFING"),
		Icon:  "fa-magnifying-glass",
		Groups: []types.FieldGroup{
			{
				ID: "sniffing_group",
				Fields: []types.FormField{
					{
						ID:          "sniffing_enabled",
						TargetField: "sniffing.enabled",
						Type:        "checkbox",
						Label:       i18n.T(loc, "UI_FIELD_SNIFFING_ENABLE"),
						Default:     true,
						GridColumn:  "col-12",
					},
					{
						ID:          "destOverride",
						TargetField: "sniffing.destOverride",
						Type:        "select_multi",
						Label:       i18n.T(loc, "UI_FIELD_SNIFFING_PROTOCOLS"),
						Default:     []string{"tls", "http", "quic", "fakedns"},
						Options: []types.SelectOption{
							{Value: "tls", Label: "TLS (SNI)"},
							{Value: "http", Label: "HTTP (Host)"},
							{Value: "quic", Label: "QUIC (SNI)"},
							{Value: "fakedns", Label: "FakeDNS"},
						},
						ShowIf:     map[string]interface{}{"sniffing.enabled": true},
						GridColumn: "col-12",
					},
					{
						ID:          "routeOnly",
						TargetField: "sniffing.routeOnly",
						Type:        "checkbox",
						Label:       i18n.T(loc, "UI_FIELD_SNIFFING_ROUTEONLY"),
						Default:     false,
						ShowIf:      map[string]interface{}{"sniffing.enabled": true},
						GridColumn:  "col-12",
					},
				},
			},
		},
	}
}

// BuildAdvancedTab returns the Raw JSON editor tab.
func BuildAdvancedTab(lang string) types.TabDefinition {
	loc := i18n.Locale(lang)
	_ = ast.ProtoVLESS // keep consistent package conventions
	return types.TabDefinition{
		ID:    "advanced",
		Title: i18n.T(loc, "UI_TAB_JSON"),
		Icon:  "fa-code",
		Groups: []types.FieldGroup{
			{
				ID: "json_group",
				Fields: []types.FormField{
					{
						ID:          "rawJson",
						TargetField: "rawJson",
						Type:        "json_editor",
						Label:       i18n.T(loc, "UI_FIELD_RAW_JSON"),
						GridColumn:  "col-12",
					},
				},
			},
		},
	}
}
