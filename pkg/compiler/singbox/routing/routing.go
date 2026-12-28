package routing

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// Is114OrNewer reports whether version targets Sing-box 1.14+ (default true when empty).
func Is114OrNewer(version string) bool {
	if version == "" {
		return true // Default to modern sing-box (1.14+)
	}
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(version)), "v")
	if idx := strings.IndexAny(v, "-+"); idx != -1 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return true
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 1 || (major == 1 && minor >= 14)
}

func hasProcessNameRules(spec *ast.ConfigSpec) bool {
	if spec == nil || spec.Routing == nil {
		return false
	}
	for _, r := range spec.Routing.Rules {
		if r.IsEnabled() && len(r.ProcessNames) > 0 {
			return true
		}
	}
	return false
}

func hasRemoteRuleSetRefs(spec *ast.ConfigSpec) bool {
	if spec == nil || spec.Routing == nil {
		return false
	}
	for _, r := range spec.Routing.Rules {
		if !r.IsEnabled() {
			continue
		}
		for _, d := range r.Domains {
			if strings.HasPrefix(d, "geosite:") {
				return true
			}
		}
		for _, ip := range r.IPs {
			if strings.HasPrefix(ip, "geoip:") && strings.TrimPrefix(ip, "geoip:") != "private" {
				return true
			}
		}
	}
	return false
}

// BuildRoute generates the route object and any required top-level http_clients for Sing-box.
func BuildRoute(spec *ast.ConfigSpec) (map[string]interface{}, []map[string]interface{}, error) {
	isV114 := Is114OrNewer(spec.CoreVersion)
	activeMirror := DefaultMirrors[0]
	isDirect := false
	if hasRemoteRuleSetRefs(spec) {
		activeMirror, isDirect = GetActiveRuleMirrorWithStatus()
	}
	var httpClients []map[string]interface{}

	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": "dns-direct",
	}
	isDesktopTun := spec.ClientInbound != nil && spec.ClientInbound.Mode == ast.InboundModeDesktopTun
	isNonDesktop := spec.ClientInbound != nil && (spec.ClientInbound.Mode == ast.InboundModeMobileVpn || spec.ClientInbound.Mode == ast.InboundModeServer)
	if isDesktopTun || (!isNonDesktop && hasProcessNameRules(spec)) {
		route["find_process"] = true
	}

	rules := make([]map[string]interface{}, 0)
	ruleSetMap := make(map[string]map[string]interface{})

	if spec.ClientInbound != nil {
		rules = append(rules,
			map[string]interface{}{"action": "hijack-dns", "port": uint16(53)},
			map[string]interface{}{"action": "hijack-dns", "protocol": "dns"},
		)
	}

	if sniffRule := buildSniffRule(spec); sniffRule != nil {
		rules = append(rules, sniffRule)
	}
	rules = append(rules, buildInboundResolveRules(spec)...)

	// Evaluate Clash Direct mode before custom/inbound rules so toggling Direct mode isn't shadowed by inbound catch-alls.
	if spec.ClashAPIAddress != "" {
		rules = append(rules, map[string]interface{}{
			"clash_mode": "Direct",
			"outbound":   "direct",
		})
	}

	downloadDetour, finalTag := resolveDownloadDetourAndFinal(spec, isDirect)
	if finalTag != "" {
		route["final"] = finalTag
	}

	if spec.Routing != nil {
		for _, r := range spec.Routing.Rules {
			if !r.IsEnabled() {
				continue
			}
			compiled, err := compileRoutingRule(r, spec, activeMirror, downloadDetour, isV114, ruleSetMap)
			if err != nil {
				return nil, nil, err
			}
			rules = append(rules, compiled...)
		}
	}

	route["rules"] = rules

	if len(ruleSetMap) > 0 {
		ruleSets := make([]map[string]interface{}, 0, len(ruleSetMap))
		for _, rs := range ruleSetMap {
			ruleSets = append(ruleSets, rs)
		}
		route["rule_set"] = ruleSets

		if isV114 {
			route["default_http_client"] = "rules-client"
			clientObj := map[string]interface{}{"tag": "rules-client"}
			if downloadDetour != "direct" && downloadDetour != "" {
				clientObj["detour"] = downloadDetour
			}
			httpClients = append(httpClients, clientObj)
		}
	}

	return route, httpClients, nil
}

func buildSniffRule(spec *ast.ConfigSpec) map[string]interface{} {
	var sniffingInbounds []string
	if spec.ClientInbound != nil && (spec.ClientInbound.Mode == ast.InboundModeDesktopTun || spec.ClientInbound.Mode == ast.InboundModeMobileVpn) {
		sniffingInbounds = append(sniffingInbounds, "tun-in")
	}
	for _, sb := range spec.ServerInbounds {
		sniffEnabled := true
		if len(sb.Sniffing) > 0 {
			if enabled, ok := sb.Sniffing["enabled"].(bool); ok {
				sniffEnabled = enabled
			}
		}
		if sniffEnabled {
			tag := sb.Tag
			if tag == "" {
				tag = fmt.Sprintf("inbound-%d", sb.Port)
			}
			sniffingInbounds = append(sniffingInbounds, tag)
		}
	}
	if len(sniffingInbounds) == 0 {
		return nil
	}
	rule := map[string]interface{}{"action": "sniff"}
	if len(sniffingInbounds) == 1 {
		rule["inbound"] = sniffingInbounds[0]
	} else {
		rule["inbound"] = sniffingInbounds
	}
	return rule
}

func buildInboundResolveRules(spec *ast.ConfigSpec) []map[string]interface{} {
	var rules []map[string]interface{}
	for _, sb := range spec.ServerInbounds {
		if sb.RawSettings == nil {
			continue
		}
		ds, ok := sb.RawSettings["domain_strategy"].(string)
		if !ok || ds == "" {
			continue
		}
		tag := sb.Tag
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", sb.Port)
		}
		rules = append(rules, map[string]interface{}{
			"inbound":  tag,
			"action":   "resolve",
			"strategy": ds,
		})
	}
	return rules
}

func resolveDownloadDetourAndFinal(spec *ast.ConfigSpec, isDirect bool) (string, string) {
	defaultFinal := ""
	if spec.Routing != nil {
		switch spec.Routing.DefaultAction {
		case ast.ActionDirect:
			defaultFinal = "direct"
		case ast.ActionBlock:
			defaultFinal = "block"
		}
	}

	if len(spec.ChainNodes) >= 2 {
		lastNode := spec.ChainNodes[len(spec.ChainNodes)-1]
		exitTag := fmt.Sprintf("chain-hop-%d", len(spec.ChainNodes))
		if lastNode.Name != "" {
			exitTag = fmt.Sprintf("chain-%d-%s", len(spec.ChainNodes), lastNode.Name)
		}
		finalTag := exitTag
		if defaultFinal != "" {
			finalTag = defaultFinal
		}
		if !isDirect {
			return exitTag, finalTag
		}
		return "direct", finalTag
	}
	if spec.ServerNode != nil {
		if !isDirect {
			if spec.ServerNode.Name != "" {
				return spec.ServerNode.Name, defaultFinal
			}
			return "proxy", defaultFinal
		}
		return "direct", defaultFinal
	}
	if spec.Routing == nil {
		return "direct", ""
	}

	detour := "direct"
	for _, ob := range spec.Routing.Outbounds {
		tag, _ := ob["tag"].(string)
		obType, _ := ob["type"].(string)
		if tag == "" || tag == "direct" || tag == "block" || obType == "direct" || obType == "block" {
			continue
		}
		sMap := common.ParseMapOrJSON(ob["settings"])
		validBackups, _, _, _ := common.ExtractFallbackSettings(sMap, tag)
		if obType == "urltest" || obType == "selector" || len(validBackups) > 0 {
			return tag, defaultFinal
		}
		if detour == "direct" {
			detour = tag
		}
	}
	if detour == "direct" {
		for _, r := range spec.Routing.Rules {
			if r.IsEnabled() && r.OutboundTag != "" && r.OutboundTag != "direct" && r.OutboundTag != "block" {
				return r.OutboundTag, defaultFinal
			}
		}
	}
	return detour, defaultFinal
}
