package summary

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// ParseSecurityAndTransport extracts security mode, badge, and detail rows for Xray or Sing-box.
func ParseSecurityAndTransport(obj map[string]any, isOutbound bool) (string, string, []DetailRow) {
	if ss := asMap(obj["streamSettings"]); len(ss) > 0 {
		return parseXraySecurityAndTransport(ss, isOutbound)
	}
	return parseSingboxSecurityAndTransport(obj)
}

func parseXraySecurityAndTransport(ss map[string]any, isOutbound bool) (string, string, []DetailRow) {
	details := make([]DetailRow, 0)
	net := ss["network"]
	sec := strings.TrimSpace(toStr(ss["security"]))
	securityLabel := "None"
	if sec != "" {
		securityLabel = sec
	} else if isOutbound {
		securityLabel = "none"
	}

	if isTruthy(net) {
		netStr := toStr(net)
		details = append(details, DetailRow{Label: "Transport", Value: netStr, Code: boolPtr(true)})
		netCfg := asMap(ss[netStr+"Settings"])
		if isTruthy(netCfg["path"]) {
			details = append(details, DetailRow{Label: "Path", Value: toStr(netCfg["path"]), Code: boolPtr(true)})
		}
		if isTruthy(netCfg["serviceName"]) {
			details = append(details, DetailRow{Label: "ServiceName", Value: toStr(netCfg["serviceName"]), Code: boolPtr(true)})
		}
		if isTruthy(netCfg["host"]) {
			details = append(details, DetailRow{Label: "Host", Value: FormatListPreview(netCfg["host"], 4), Code: boolPtr(true)})
		}
	}

	switch strings.ToLower(sec) {
	case "reality":
		if rs := asMap(ss["realitySettings"]); rs != nil {
			dest := toStr(rs["dest"])
			if dest == "" && isTruthy(rs["serverName"]) {
				sp := rs["serverPort"]
				if !isTruthy(sp) {
					sp = 443
				}
				dest = fmt.Sprintf("%s:%s", toStr(rs["serverName"]), toStr(sp))
			}
			if dest != "" {
				details = append(details, DetailRow{Label: "Reality Dest", Value: dest, Code: boolPtr(true), Highlight: true})
			}
			if isTruthy(rs["serverNames"]) {
				details = append(details, DetailRow{Label: "ServerNames", Value: FormatListPreview(rs["serverNames"], 4), Code: boolPtr(true)})
			} else if isTruthy(rs["serverName"]) {
				details = append(details, DetailRow{Label: "SNI", Value: toStr(rs["serverName"]), Code: boolPtr(true)})
			}
			if isTruthy(rs["shortIds"]) {
				details = append(details, DetailRow{Label: "ShortIDs", Value: FormatListPreview(rs["shortIds"], 3), Code: boolPtr(true)})
			} else if isTruthy(rs["shortId"]) {
				details = append(details, DetailRow{Label: "ShortID", Value: toStr(rs["shortId"]), Code: boolPtr(true)})
			}
		}
	case "tls":
		if ts := asMap(ss["tlsSettings"]); ts != nil {
			if isTruthy(ts["serverName"]) {
				details = append(details, DetailRow{Label: "TLS SNI", Value: toStr(ts["serverName"]), Code: boolPtr(true), Highlight: true})
			}
			if isTruthy(ts["alpn"]) {
				details = append(details, DetailRow{Label: "ALPN", Value: FormatListPreview(ts["alpn"], 4), Code: boolPtr(true)})
			}
			if ins, ok := ts["allowInsecure"].(bool); ok && ins {
				details = append(details, DetailRow{Label: "Insecure", Value: "true", Code: boolPtr(true)})
			}
		}
	}

	return securityLabel, ClassifyBadge(securityLabel), details
}

func parseSingboxSecurityAndTransport(obj map[string]any) (string, string, []DetailRow) {
	details := make([]DetailRow, 0)
	securityLabel := "None"

	if transport := asMap(obj["transport"]); transport != nil && isTruthy(transport["type"]) {
		details = append(details, DetailRow{Label: "Transport", Value: toStr(transport["type"]), Code: boolPtr(true)})
		if isTruthy(transport["path"]) {
			details = append(details, DetailRow{Label: "Path", Value: toStr(transport["path"]), Code: boolPtr(true)})
		}
		if isTruthy(transport["service_name"]) {
			details = append(details, DetailRow{Label: "ServiceName", Value: toStr(transport["service_name"]), Code: boolPtr(true)})
		}
		if isTruthy(transport["host"]) {
			details = append(details, DetailRow{Label: "Host", Value: FormatListPreview(transport["host"], 4), Code: boolPtr(true)})
		}
	}

	if tls := asMap(obj["tls"]); tls != nil && isTruthy(tls["enabled"]) {
		reality := asMap(tls["reality"])
		if isTruthy(reality["enabled"]) {
			securityLabel = "reality"
			if isTruthy(tls["server_name"]) {
				details = append(details, DetailRow{Label: "TLS SNI", Value: toStr(tls["server_name"]), Code: boolPtr(true), Highlight: true})
			}
			hs := asMap(reality["handshake"])
			if isTruthy(hs["server"]) {
				hsPort := hs["server_port"]
				if !isTruthy(hsPort) {
					hsPort = 443
				}
				details = append(details, DetailRow{Label: "Reality Dest", Value: fmt.Sprintf("%s:%s", toStr(hs["server"]), toStr(hsPort)), Code: boolPtr(true), Highlight: true})
			}
			if isTruthy(reality["short_id"]) {
				details = append(details, DetailRow{Label: "ShortID", Value: FormatListPreview(reality["short_id"], 3), Code: boolPtr(true)})
			}
			if isTruthy(reality["public_key"]) {
				pk := toStr(reality["public_key"])
				shown := pk
				if len(pk) > 15 {
					shown = pk[:12] + "..."
				}
				details = append(details, DetailRow{Label: "PublicKey", Value: shown, Code: boolPtr(true)})
			}
		} else {
			securityLabel = "tls"
			if isTruthy(tls["server_name"]) {
				details = append(details, DetailRow{Label: "TLS SNI", Value: toStr(tls["server_name"]), Code: boolPtr(true), Highlight: true})
			}
			if ins, ok := tls["insecure"].(bool); ok && ins {
				details = append(details, DetailRow{Label: "Insecure", Value: "true", Code: boolPtr(true)})
			}
			if isTruthy(tls["alpn"]) {
				details = append(details, DetailRow{Label: "ALPN", Value: FormatListPreview(tls["alpn"], 4), Code: boolPtr(true)})
			}
		}
		utls := asMap(tls["utls"])
		if isTruthy(utls["enabled"]) && isTruthy(utls["fingerprint"]) {
			details = append(details, DetailRow{Label: "uTLS", Value: toStr(utls["fingerprint"]), Code: boolPtr(true)})
		}
	}

	return securityLabel, ClassifyBadge(securityLabel), details
}

var routingMatchFields = []struct {
	Label string
	Keys  []string
}{
	{"Inbound", []string{"inboundTag", "inbound"}},
	{"Domain", []string{"domain"}},
	{"Domain Suffix", []string{"domain_suffix"}},
	{"Domain Regex", []string{"domain_regex"}},
	{"Domain Keyword", []string{"domain_keyword"}},
	{"IP", []string{"ip", "ip_cidr"}},
	{"Port", []string{"port"}},
	{"Network", []string{"network"}},
	{"Protocol", []string{"protocol"}},
	{"RuleSet", []string{"rule_set"}},
	{"User", []string{"user", "auth_user"}},
	{"Process", []string{"process_name"}},
	{"Clash Mode", []string{"clash_mode"}},
	{"Query Type", []string{"query_type"}},
}

// ParseRoutingRules parses Xray / Sing-box routing rules via shared alias mapping.
func ParseRoutingRules(rawRules any, anyLabel string) []RoutingRuleSummary {
	parsed := make([]RoutingRuleSummary, 0)
	rules := asSlice(rawRules)
	if rules == nil {
		return parsed
	}
	if anyLabel == "" {
		anyLabel = i18n.TGlobal("SUMMARY_ANY_TRAFFIC")
	}

	for _, rAny := range rules {
		rule := asMap(rAny)
		if rule == nil {
			continue
		}
		conditions := make([]RuleCondition, 0)
		for _, mf := range routingMatchFields {
			for _, key := range mf.Keys {
				val, exists := rule[key]
				if !exists || isEmptyMatchVal(val) {
					continue
				}
				preview := FormatListPreview(val, 3)
				if preview != "" {
					conditions = append(conditions, RuleCondition{Label: mf.Label, Value: preview})
					break
				}
			}
		}
		if priv, ok := rule["ip_is_private"].(bool); ok && priv {
			conditions = append(conditions, RuleCondition{Label: "IP", Value: "Private / LAN"})
		}
		if len(conditions) == 0 {
			conditions = append(conditions, RuleCondition{Label: "", Value: anyLabel})
		}

		var target, badge string
		if isTruthy(rule["action"]) {
			act := toStr(rule["action"])
			target = "action:" + act
			badge = ClassifyBadge(act)
		} else if isTruthy(rule["balancerTag"]) {
			target = "balancer:" + toStr(rule["balancerTag"])
			badge = "warp"
		} else {
			ob := toStr(rule["outboundTag"])
			if ob == "" {
				ob = toStr(rule["outbound"])
			}
			if ob == "" {
				ob = "—"
			}
			target = ob
			badge = ClassifyBadge(target)
		}

		parsed = append(parsed, RoutingRuleSummary{
			Conditions:  conditions,
			Target:      target,
			TargetBadge: badge,
		})
	}
	return parsed
}
