package routing

import (
	"fmt"
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// Build creates the routing block for Xray-core.
func Build(spec *ast.ConfigSpec) map[string]interface{} {
	rules := make([]map[string]interface{}, 0)

	// Ensure DNS queries (port 53) are routed to Xray's DNS engine
	rules = append(rules, map[string]interface{}{
		"type":        "field",
		"outboundTag": "dns-out",
		"port":        "53",
		"network":     "udp,tcp",
	})

	if srvRule := buildDirectServerRule(spec); srvRule != nil {
		rules = append(rules, srvRule)
	}

	// Drop link-local, multicast, broadcast, and NetBIOS in desktop TUN mode to avoid Windows routing loops
	if spec.ClientInbound != nil && spec.ClientInbound.Mode == ast.InboundModeDesktopTun {
		rules = append(rules,
			map[string]interface{}{
				"type":        "field",
				"outboundTag": "block",
				"ip": []string{
					"169.254.0.0/16",
					"224.0.0.0/4",
					"255.255.255.255/32",
					"fe80::/10",
					"ff00::/8",
					"::1",
				},
			},
			map[string]interface{}{
				"type":        "field",
				"outboundTag": "block",
				"port":        "137,138,1900,5353",
				"network":     "udp",
			},
		)
	}

	if spec.Routing != nil {
		for _, r := range spec.Routing.Rules {
			if !r.IsEnabled() {
				continue
			}
			rules = append(rules, compileRoutingRule(r, spec)...)
		}

		// Honor DefaultAction for unmatched traffic in Xray routing.
		switch spec.Routing.DefaultAction {
		case ast.ActionDirect:
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"network":     "tcp,udp",
				"outboundTag": "direct",
			})
		case ast.ActionBlock:
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"network":     "tcp,udp",
				"outboundTag": "block",
			})
		}
	}

	return map[string]interface{}{
		"domainStrategy": "IPIfNonMatch",
		"rules":          rules,
	}
}

// Finalize merges bridge/api/balancer rules into the compiled routing block.
func Finalize(spec *ast.ConfigSpec, bridgeRoutingRules, balancers []map[string]interface{}, backupOutboundMap map[string]string) map[string]interface{} {
	routing := Build(spec)
	if len(bridgeRoutingRules) > 0 {
		if existingRules, ok := routing["rules"].([]map[string]interface{}); ok {
			routing["rules"] = append(bridgeRoutingRules, existingRules...)
		} else {
			routing["rules"] = bridgeRoutingRules
		}
	}
	if len(spec.ServerInbounds) > 0 {
		apiRule := map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		}
		if existingRules, ok := routing["rules"].([]map[string]interface{}); ok {
			routing["rules"] = append([]map[string]interface{}{apiRule}, existingRules...)
		} else {
			routing["rules"] = []map[string]interface{}{apiRule}
		}
	}
	if len(balancers) > 0 {
		routing["balancers"] = balancers
		if rules, ok := routing["rules"].([]map[string]interface{}); ok {
			for _, r := range rules {
				if obTag, ok := r["outboundTag"].(string); ok {
					if balTag, found := backupOutboundMap[obTag]; found {
						delete(r, "outboundTag")
						r["balancerTag"] = balTag
					}
				}
			}
		}
	}
	return routing
}

func buildDirectServerRule(spec *ast.ConfigSpec) map[string]interface{} {
	var serverAddr string
	if len(spec.ChainNodes) >= 2 && spec.ChainNodes[0] != nil {
		serverAddr = spec.ChainNodes[0].Address
	} else if spec.ServerNode != nil {
		serverAddr = spec.ServerNode.Address
	}
	if serverAddr == "" {
		return nil
	}
	rule := map[string]interface{}{
		"type":        "field",
		"outboundTag": "direct",
	}
	if net.ParseIP(serverAddr) != nil {
		rule["ip"] = []string{serverAddr}
	} else {
		rule["domain"] = []string{serverAddr}
	}
	return rule
}

func hasCustomOutboundTag(spec *ast.ConfigSpec, tag string) bool {
	if spec == nil || spec.Routing == nil || tag == "" {
		return false
	}
	for _, ob := range spec.Routing.Outbounds {
		if t, _ := ob["tag"].(string); t == tag {
			return true
		}
	}
	return false
}

func resolveOutboundTag(r ast.RoutingRule, spec *ast.ConfigSpec) string {
	if r.OutboundTag != "" {
		if r.OutboundTag == "proxy" && !hasCustomOutboundTag(spec, "proxy") {
			if len(spec.ChainNodes) >= 2 {
				lastNode := spec.ChainNodes[len(spec.ChainNodes)-1]
				if lastNode.Name != "" {
					return fmt.Sprintf("chain-%d-%s", len(spec.ChainNodes), lastNode.Name)
				}
				return fmt.Sprintf("chain-hop-%d", len(spec.ChainNodes))
			} else if spec.ServerNode != nil && spec.ServerNode.Name != "" {
				return spec.ServerNode.Name
			}
		}
		return r.OutboundTag
	}
	switch r.Action {
	case ast.ActionProxy:
		if len(spec.ChainNodes) >= 2 {
			last := spec.ChainNodes[len(spec.ChainNodes)-1]
			if last.Name != "" {
				return fmt.Sprintf("chain-%d-%s", len(spec.ChainNodes), last.Name)
			}
			return fmt.Sprintf("chain-hop-%d", len(spec.ChainNodes))
		}
		if spec.ServerNode != nil && spec.ServerNode.Name != "" {
			return spec.ServerNode.Name
		}
		return "proxy"
	case ast.ActionDirect:
		return "direct"
	case ast.ActionBlock:
		return "block"
	default:
		return string(r.Action)
	}
}

func splitProtocols(protocols []string) (networks, allApps, nonBTApps []string, hasBT bool) {
	for _, p := range protocols {
		pLower := strings.ToLower(p)
		if pLower == "tcp" || pLower == "udp" {
			networks = append(networks, pLower)
			continue
		}
		allApps = append(allApps, pLower)
		if pLower == "bittorrent" {
			hasBT = true
		} else {
			nonBTApps = append(nonBTApps, pLower)
		}
	}
	return networks, allApps, nonBTApps, hasBT
}

func compileRoutingRule(r ast.RoutingRule, spec *ast.ConfigSpec) []map[string]interface{} {
	ips := append([]string(nil), r.IPs...)
	if r.IPVersion == 6 {
		hasV6 := false
		for _, ip := range ips {
			if ip == "::/0" {
				hasV6 = true
				break
			}
		}
		if !hasV6 {
			ips = append(ips, "::/0")
		}
	}

	tag := resolveOutboundTag(r, spec)
	combinedProtos := r.Protocols
	if len(r.NetworkProtocols) > 0 {
		combinedProtos = make([]string, 0, len(r.Protocols)+len(r.NetworkProtocols))
		combinedProtos = append(combinedProtos, r.Protocols...)
		combinedProtos = append(combinedProtos, r.NetworkProtocols...)
	}
	networks, allAppProtocols, nonBitTorrentAppProtocols, hasBitTorrent := splitProtocols(combinedProtos)

	createBaseRule := func(appProtos []string) map[string]interface{} {
		ruleMap := map[string]interface{}{
			"type":        "field",
			"outboundTag": tag,
		}
		if len(r.Ports) > 0 {
			ruleMap["port"] = strings.Join(r.Ports, ",")
		}
		if len(networks) > 0 {
			ruleMap["network"] = strings.Join(networks, ",")
		}
		if len(appProtos) > 0 {
			ruleMap["protocol"] = append([]string(nil), appProtos...)
		}
		if len(r.Users) > 0 {
			ruleMap["user"] = r.Users
		}
		if len(r.InboundTags) > 0 {
			ruleMap["inboundTag"] = r.InboundTags
		}
		return ruleMap
	}

	var cleanDomains []string
	for _, d := range r.Domains {
		if d == "geosite:ru" {
			cleanDomains = append(cleanDomains, "geosite:category-ru")
		} else {
			cleanDomains = append(cleanDomains, d)
		}
	}

	hasDomains := len(cleanDomains) > 0
	hasIPs := len(ips) > 0
	splitBitTorrent := hasBitTorrent && (hasDomains || hasIPs)

	var out []map[string]interface{}
	ruleAppProtos := allAppProtocols
	if splitBitTorrent {
		out = append(out, createBaseRule([]string{"bittorrent"}))
		ruleAppProtos = nonBitTorrentAppProtocols
	}
	if hasDomains {
		domainRule := createBaseRule(ruleAppProtos)
		domainRule["domain"] = cleanDomains
		out = append(out, domainRule)
	}
	if hasIPs {
		ipRule := createBaseRule(ruleAppProtos)
		ipRule["ip"] = ips
		out = append(out, ipRule)
	}
	if !hasDomains && !hasIPs && !splitBitTorrent {
		baseRule := createBaseRule(ruleAppProtos)
		if len(baseRule) > 2 {
			out = append(out, baseRule)
		}
	}
	return out
}
