package summary

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseLogSection extracts normalized logging controls and metadata.
func ParseLogSection(
	cfg map[string]any,
	selectID string,
	jsonTarget string,
	defaultLevel string,
	levels []string,
	fieldName string,
	extraControls []LogControl,
) LoggingSection {
	logCfg := asMap(cfg["log"])
	rawCandidate := logCfg[fieldName]
	if !isTruthy(rawCandidate) {
		rawCandidate = logCfg["level"]
	}
	if !isTruthy(rawCandidate) {
		rawCandidate = logCfg["loglevel"]
	}
	if !isTruthy(rawCandidate) {
		rawCandidate = defaultLevel
	}
	rawLevel := strings.ToLower(strings.TrimSpace(toStr(rawCandidate)))

	hasWarn := false
	hasWarning := false
	for _, lvl := range levels {
		if lvl == "warn" {
			hasWarn = true
		} else if lvl == "warning" {
			hasWarning = true
		}
	}
	if rawLevel == "warn" && hasWarning && !hasWarn {
		rawLevel = "warning"
	} else if rawLevel == "warning" && hasWarn && !hasWarning {
		rawLevel = "warn"
	}

	opts := make([]SelectOption, len(levels))
	for i, lvl := range levels {
		opts[i] = SelectOption{Value: lvl, Label: lvl}
	}

	controls := make([]LogControl, 0, 1+len(extraControls))
	controls = append(controls, LogControl{
		ID:      selectID,
		Label:   "LogLevel",
		Field:   fieldName,
		Value:   rawLevel,
		Options: opts,
	})
	controls = append(controls, extraControls...)

	meta := make([]MetaRow, 0, 3)
	if isTruthy(logCfg["output"]) {
		meta = append(meta, MetaRow{Label: "Output", Value: toStr(logCfg["output"])})
	}
	if tsVal, exists := logCfg["timestamp"]; exists {
		v := "false"
		if isTruthy(tsVal) {
			v = "true"
		}
		meta = append(meta, MetaRow{Label: "Timestamp", Value: v})
	}
	if dis, ok := logCfg["disabled"].(bool); ok && dis {
		meta = append(meta, MetaRow{Label: "Disabled", Value: "true"})
	}

	return LoggingSection{
		Controls:   controls,
		Meta:       meta,
		JSONTarget: jsonTarget,
	}
}

func formatDNSServer(entry any) string {
	if s, ok := entry.(string); ok {
		return s
	}
	m := asMap(entry)
	if m == nil {
		return toStr(entry)
	}
	tag := toStr(m["tag"])
	srv := toStr(m["server"])
	if srv == "" {
		srv = toStr(m["address"])
	}
	port := m["server_port"]
	srvType := toStr(m["type"])
	if srv != "" && isTruthy(port) {
		pStr := toStr(port)
		if pStr != "53" && pStr != "443" {
			srv = fmt.Sprintf("%s:%s", srv, pStr)
		}
	} else if srv == "" && srvType == "fakeip" {
		srv = toStr(m["inet4_range"])
		if srv == "" {
			srv = toStr(m["inet6_range"])
		}
		if srv == "" {
			srv = "fakeip"
		}
	}
	if tag != "" && srv != "" {
		prefix := tag
		if srvType != "" {
			prefix = fmt.Sprintf("%s (%s)", tag, srvType)
		}
		return fmt.Sprintf("%s: %s", prefix, srv)
	}
	if isTruthy(m["domains"]) && srv != "" {
		return fmt.Sprintf("%s [%s]", srv, FormatListPreview(m["domains"], 2))
	}
	if srv != "" {
		return srv
	}
	return tag
}

// ParseDNSCard builds a unified DNS & Resolver summary card from Xray dns, Sing-box dns, or Hysteria resolver.
func ParseDNSCard(cfg map[string]any, jsonTarget *string) *SystemCard {
	dnsCfg := asMap(cfg["dns"])
	resolverCfg := asMap(cfg["resolver"])
	rows := make([]DetailRow, 0)

	if len(dnsCfg) > 0 {
		if servers := asSlice(dnsCfg["servers"]); len(servers) > 0 {
			formatted := make([]string, 0, len(servers))
			for _, item := range servers {
				if f := formatDNSServer(item); f != "" {
					formatted = append(formatted, f)
				}
			}
			if len(formatted) > 0 {
				rows = append(rows, DetailRow{Label: "Servers", Value: strings.Join(formatted, ", "), Code: boolPtr(true)})
			}
		}
		strategy := dnsCfg["strategy"]
		if !isTruthy(strategy) {
			strategy = dnsCfg["queryStrategy"]
		}
		if isTruthy(strategy) {
			rows = append(rows, DetailRow{Label: "Strategy", Value: toStr(strategy), Code: boolPtr(true)})
		}
		if isTruthy(dnsCfg["final"]) {
			rows = append(rows, DetailRow{Label: "Final", Value: toStr(dnsCfg["final"]), Code: boolPtr(true)})
		}
		if rules := asSlice(dnsCfg["rules"]); len(rules) > 0 {
			rows = append(rows, DetailRow{Label: "DNS Rules", Value: strconv.Itoa(len(rules)), Code: boolPtr(true)})
		}
		if ic, ok := dnsCfg["independent_cache"].(bool); ok && ic {
			rows = append(rows, DetailRow{Label: "Independent Cache", Value: "true", Code: boolPtr(true)})
		}
	} else if len(resolverCfg) > 0 {
		rType := toStr(resolverCfg["type"])
		if rType == "" {
			rType = "—"
		}
		rows = append(rows, DetailRow{Label: "Type", Value: rType, Code: boolPtr(true)})
		nested := asMap(resolverCfg[rType])
		if isTruthy(nested["addr"]) {
			rows = append(rows, DetailRow{Label: "Address", Value: toStr(nested["addr"]), Code: boolPtr(true)})
		}
		if isTruthy(nested["sni"]) {
			rows = append(rows, DetailRow{Label: "SNI", Value: toStr(nested["sni"]), Code: boolPtr(true)})
		}
		if isTruthy(nested["timeout"]) {
			rows = append(rows, DetailRow{Label: "Timeout", Value: toStr(nested["timeout"]), Code: boolPtr(true)})
		}
	}

	if len(rows) == 0 {
		return nil
	}
	return &SystemCard{
		Title:      "DNS & Resolver",
		Icon:       "fa-solid fa-earth-americas",
		Accent:     "blue",
		Rows:       rows,
		JSONTarget: jsonTarget,
	}
}

// ParseClientsRows normalizes client/user rows across Xray, Sing-box, and Hysteria.
func ParseClientsRows(rawClients any) []UserRow {
	rows := make([]UserRow, 0)
	list := asSlice(rawClients)
	if list == nil {
		return rows
	}
	for _, itemAny := range list {
		item := asMap(itemAny)
		if item == nil {
			continue
		}
		rows = append(rows, clientMapToUserRow(item))
	}
	return rows
}

// ParseClientMaps converts typed []map[string]any client records to UserRows.
func ParseClientMaps(clients []map[string]any) []UserRow {
	rows := make([]UserRow, 0, len(clients))
	for _, item := range clients {
		if item == nil {
			continue
		}
		rows = append(rows, clientMapToUserRow(item))
	}
	return rows
}

func clientMapToUserRow(item map[string]any) UserRow {
	name := firstTruthy(item, "email", "name", "username", "user")
	if name == "" {
		name = "—"
	}
	secret := firstTruthy(item, "id", "uuid", "password", "client_uuid_or_pwd")
	if secret == "" {
		secret = "—"
	}
	flow := ""
	if isTruthy(item["flow"]) {
		flow = toStr(item["flow"])
	} else if aid, exists := item["alterId"]; exists && aid != nil {
		flow = fmt.Sprintf("AlterId: %s", toStr(aid))
	}
	if flow == "" {
		flow = "—"
	}
	return UserRow{Name: name, Secret: secret, Extra: flow}
}
