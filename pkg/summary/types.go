package summary

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// SelectOption represents a dropdown option in the logging controls UI.
type SelectOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// LogControl describes an interactive logging selector in the summary header.
type LogControl struct {
	ID             string         `json:"id"`
	Label          string         `json:"label"`
	Field          string         `json:"field"`
	Value          string         `json:"value"`
	BlankAsConsole *bool          `json:"blank_as_console,omitempty"`
	Options        []SelectOption `json:"options"`
}

// MetaRow represents a key/value metadata entry.
type MetaRow struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// LoggingSection normalizes core log settings for the UI renderer.
type LoggingSection struct {
	Controls   []LogControl `json:"controls"`
	Meta       []MetaRow    `json:"meta"`
	JSONTarget string       `json:"json_target"`
}

// DetailRow represents a single row inside a card, inbound, or outbound summary.
type DetailRow struct {
	Label     string `json:"label"`
	Value     string `json:"value"`
	Code      *bool  `json:"code,omitempty"`
	Highlight bool   `json:"highlight,omitempty"`
	Strong    bool   `json:"strong,omitempty"`
	I18n      string `json:"i18n,omitempty"`
	Tone      string `json:"tone,omitempty"`
}

// SystemCard represents a top-level system card (DNS, Experimental, Hysteria sections).
type SystemCard struct {
	Title      string      `json:"title"`
	Icon       string      `json:"icon"`
	Accent     string      `json:"accent"`
	Rows       []DetailRow `json:"rows"`
	JSONTarget *string     `json:"json_target"`
}

// UserRow represents an authorized client/user row.
type UserRow struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
	Extra  string `json:"extra"`
}

// InboundSummary represents a summarized inbound block.
type InboundSummary struct {
	Index         int         `json:"index"`
	Protocol      string      `json:"protocol"`
	Listen        string      `json:"listen"`
	Port          any         `json:"port"`
	Tag           string      `json:"tag"`
	Security      string      `json:"security"`
	SecurityBadge string      `json:"security_badge"`
	Details       []DetailRow `json:"details"`
	Users         []UserRow   `json:"users"`
	UsersNote     string      `json:"users_note"`
	UsersNoteI18n string      `json:"users_note_i18n,omitempty"`
	JSONTarget    string      `json:"json_target"`
}

// InboundsSection holds all inbound summaries and capability flags.
type InboundsSection struct {
	Visible    bool             `json:"visible"`
	CanAdd     bool             `json:"can_add"`
	CanEditAll bool             `json:"can_edit_all"`
	Items      []InboundSummary `json:"items"`
}

// AuthUsersSection holds standalone Hysteria auth user summaries.
type AuthUsersSection struct {
	Visible    bool      `json:"visible"`
	Items      []UserRow `json:"items"`
	JSONTarget *string   `json:"json_target"`
}

// OutboundSummary represents a summarized outbound or endpoint entry.
type OutboundSummary struct {
	Index      int         `json:"index"`
	Protocol   string      `json:"protocol"`
	Tag        string      `json:"tag"`
	Badge      string      `json:"badge"`
	Details    []DetailRow `json:"details"`
	JSONTarget string      `json:"json_target"`
}

// OutboundsSection holds outbound summaries and capability flags.
type OutboundsSection struct {
	Visible    bool              `json:"visible"`
	CanAdd     bool              `json:"can_add"`
	CanEditAll bool              `json:"can_edit_all"`
	Items      []OutboundSummary `json:"items"`
}

// RuleCondition represents one predicate within a routing rule.
type RuleCondition struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// RoutingRuleSummary represents one summarized routing rule row.
type RoutingRuleSummary struct {
	Conditions  []RuleCondition `json:"conditions"`
	Target      string          `json:"target"`
	TargetBadge string          `json:"target_badge"`
}

// RoutingSection holds routing metadata and parsed rules.
type RoutingSection struct {
	Visible    bool                 `json:"visible"`
	JSONTarget *string              `json:"json_target"`
	Meta       []MetaRow            `json:"meta"`
	Rules      []RoutingRuleSummary `json:"rules"`
}

// SummaryEnvelope is the canonical CoreConfigSummary JSON payload consumed by the UI.
type SummaryEnvelope struct {
	Core        string           `json:"core"`
	Logging     LoggingSection   `json:"logging"`
	SystemCards []SystemCard     `json:"system_cards"`
	Inbounds    InboundsSection  `json:"inbounds"`
	AuthUsers   AuthUsersSection `json:"auth_users"`
	Outbounds   OutboundsSection `json:"outbounds"`
	Routing     RoutingSection   `json:"routing"`
}

// DecodeJSONMap decodes a JSON object preserving integer precision via UseNumber.
func DecodeJSONMap(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if out == nil {
		return map[string]any{}, nil
	}
	return out, nil
}

// DecodeJSONClients decodes an optional JSON array of client objects preserving numbers.
func DecodeJSONClients(raw []byte) ([]map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var out []map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// SummarizeCoreConfig dispatches raw core config to the requested core summarizer.
func SummarizeCoreConfig(core string, config map[string]any, clients []map[string]any) (*SummaryEnvelope, error) {
	norm := strings.ToLower(strings.TrimSpace(core))
	switch norm {
	case "xray":
		return SummarizeXrayConfig(config), nil
	case "singbox", "sing-box":
		return SummarizeSingboxConfig(config), nil
	case "hysteria", "hysteria2":
		return SummarizeHysteriaConfig(config, clients), nil
	default:
		return nil, fmt.Errorf("unsupported core for config summary: %s", core)
	}
}

// BuildSummaryEnvelope fills default non-nil collections so JSON serialization never emits null arrays.
func BuildSummaryEnvelope(
	core string,
	loggingSec LoggingSection,
	systemCards []SystemCard,
	inbounds *InboundsSection,
	authUsers *AuthUsersSection,
	outbounds *OutboundsSection,
	routing *RoutingSection,
) *SummaryEnvelope {
	if systemCards == nil {
		systemCards = []SystemCard{}
	}
	ib := InboundsSection{Items: []InboundSummary{}}
	if inbounds != nil {
		ib = *inbounds
		if ib.Items == nil {
			ib.Items = []InboundSummary{}
		}
	}
	au := AuthUsersSection{Items: []UserRow{}}
	if authUsers != nil {
		au = *authUsers
		if au.Items == nil {
			au.Items = []UserRow{}
		}
	}
	ob := OutboundsSection{Items: []OutboundSummary{}}
	if outbounds != nil {
		ob = *outbounds
		if ob.Items == nil {
			ob.Items = []OutboundSummary{}
		}
	}
	rt := RoutingSection{Meta: []MetaRow{}, Rules: []RoutingRuleSummary{}}
	if routing != nil {
		rt = *routing
		if rt.Meta == nil {
			rt.Meta = []MetaRow{}
		}
		if rt.Rules == nil {
			rt.Rules = []RoutingRuleSummary{}
		}
	}
	return &SummaryEnvelope{
		Core:        core,
		Logging:     loggingSec,
		SystemCards: systemCards,
		Inbounds:    ib,
		AuthUsers:   au,
		Outbounds:   ob,
		Routing:     rt,
	}
}
