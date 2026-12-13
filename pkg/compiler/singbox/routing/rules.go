package routing

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func resolveRuleOutbound(r ast.RoutingRule, spec *ast.ConfigSpec) string {
	outbound := string(r.Action)
	usePrimaryTarget := false
	if r.OutboundTag != "" {
		if r.OutboundTag == "proxy" && !hasCustomOutboundTag(spec, "proxy") &&
			(len(spec.ChainNodes) >= 2 || (spec.ServerNode != nil && spec.ServerNode.Name != "")) {
			usePrimaryTarget = true
		} else {
			outbound = r.OutboundTag
		}
	} else if r.Action == ast.ActionProxy {
		usePrimaryTarget = true
	}

	if usePrimaryTarget {
		if len(spec.ChainNodes) >= 2 {
			lastNode := spec.ChainNodes[len(spec.ChainNodes)-1]
			outbound = fmt.Sprintf("chain-hop-%d", len(spec.ChainNodes))
			if lastNode.Name != "" {
				outbound = fmt.Sprintf("chain-%d-%s", len(spec.ChainNodes), lastNode.Name)
			}
		} else if spec.ServerNode != nil && spec.ServerNode.Name != "" {
			outbound = spec.ServerNode.Name
		} else {
			outbound = "proxy"
		}
	}
	if outbound == "blocked" {
		return "block"
	}
	return outbound
}

func classifyProtocols(protocols []string) (networks, allApps, nonBTApps []string, hasBT bool) {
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

func applyPorts(base map[string]interface{}, ports []string) {
	if len(ports) == 0 {
		return
	}
	var intPorts []uint16
	var rangePorts []string
	for _, p := range ports {
		pTrim := strings.TrimSpace(p)
		if num, err := strconv.ParseUint(pTrim, 10, 16); err == nil && num > 0 {
			intPorts = append(intPorts, uint16(num))
		} else if pTrim != "" {
			rangePorts = append(rangePorts, pTrim)
		}
	}
	if len(intPorts) == 1 && len(rangePorts) == 0 {
		base["port"] = intPorts[0]
	} else if len(intPorts) > 0 {
		base["port"] = intPorts
	}
	if len(rangePorts) > 0 {
		base["port_range"] = rangePorts
	}
}

func ensureRemoteRuleSet(ruleSetMap map[string]map[string]interface{}, tag, urlPattern, downloadDetour string, isV114 bool, workDir string) (string, error) {
	safeTag, err := common.SanitizeRuleSetTag(tag)
	if err != nil {
		return "", err
	}
	if _, exists := ruleSetMap[safeTag]; exists {
		return safeTag, nil
	}
	rs := map[string]interface{}{
		"tag":    safeTag,
		"type":   "remote",
		"format": "binary",
		"url":    fmt.Sprintf(urlPattern, safeTag),
	}
	if isV114 {
		rs["http_client"] = "rules-client"
		initPath, err := common.ResolveSingBoxDataPath(workDir, "rules", safeTag+".srs")
		if err != nil {
			return "", err
		}
		rs["initial_path"] = initPath
	} else {
		rs["download_detour"] = downloadDetour
	}
	ruleSetMap[safeTag] = rs
	return safeTag, nil
}

func compileRoutingRule(
	r ast.RoutingRule,
	spec *ast.ConfigSpec,
	activeMirror RuleMirror,
	downloadDetour string,
	isV114 bool,
	ruleSetMap map[string]map[string]interface{},
) ([]map[string]interface{}, error) {
	outbound := resolveRuleOutbound(r, spec)
	combinedProtos := r.Protocols
	if len(r.NetworkProtocols) > 0 {
		combinedProtos = make([]string, 0, len(r.Protocols)+len(r.NetworkProtocols))
		combinedProtos = append(combinedProtos, r.Protocols...)
		combinedProtos = append(combinedProtos, r.NetworkProtocols...)
	}
	networks, allAppProtocols, nonBitTorrentAppProtocols, hasBitTorrent := classifyProtocols(combinedProtos)

	createBaseRule := func(appProtos []string) map[string]interface{} {
		base := map[string]interface{}{}
		if outbound == "block" || r.Action == ast.ActionBlock {
			base["action"] = "reject"
		} else {
			base["outbound"] = outbound
		}
		if r.IPVersion != 0 {
			base["ip_version"] = r.IPVersion
		}
		if len(r.InboundTags) > 0 {
			base["inbound"] = r.InboundTags
		}
		applyPorts(base, r.Ports)
		if len(networks) > 0 {
			base["network"] = networks
		}
		if len(appProtos) > 0 {
			base["protocol"] = append([]string(nil), appProtos...)
		}
		if len(r.Users) > 0 {
			base["auth_user"] = r.Users
		}
		if len(r.PackageUIDs) > 0 {
			var uidInts []uint32
			for _, u := range r.PackageUIDs {
				if uid, err := strconv.ParseUint(strings.TrimSpace(u), 10, 32); err == nil {
					uidInts = append(uidInts, uint32(uid))
				}
			}
			if len(uidInts) > 0 {
				base["user_id"] = uidInts
			}
		}
		if len(r.ProcessNames) > 0 {
			base["process_name"] = r.ProcessNames
		}
		return base
	}

	var domainRuleSets, regexList, suffixDomains, exactDomains, keywordList []string
	for _, d := range r.Domains {
		switch {
		case strings.HasPrefix(d, "geosite:"):
			tag := "geosite-" + strings.TrimPrefix(d, "geosite:")
			safeTag, err := ensureRemoteRuleSet(ruleSetMap, tag, activeMirror.GeositePattern, downloadDetour, isV114, spec.WorkDir)
			if err != nil {
				return nil, err
			}
			domainRuleSets = append(domainRuleSets, safeTag)
		case strings.HasPrefix(d, "regexp:"):
			regexList = append(regexList, strings.TrimPrefix(d, "regexp:"))
		case strings.HasPrefix(d, "regex:"):
			regexList = append(regexList, strings.TrimPrefix(d, "regex:"))
		case strings.HasPrefix(d, "domain:"):
			suffixDomains = append(suffixDomains, strings.TrimPrefix(d, "domain:"))
		case strings.HasPrefix(d, "full:"):
			exactDomains = append(exactDomains, strings.TrimPrefix(d, "full:"))
		case strings.HasPrefix(d, "suffix:"):
			suffixDomains = append(suffixDomains, strings.TrimPrefix(d, "suffix:"))
		case strings.HasPrefix(d, "keyword:"):
			keywordList = append(keywordList, strings.TrimPrefix(d, "keyword:"))
		default:
			suffixDomains = append(suffixDomains, d)
		}
	}

	var ipRuleSets, rawIPs []string
	hasIPv6All := r.IPVersion == 6
	for _, ip := range r.IPs {
		if ip == "::/0" {
			hasIPv6All = true
			continue
		}
		if strings.HasPrefix(ip, "geoip:") {
			country := strings.TrimPrefix(ip, "geoip:")
			if country == "private" {
				rawIPs = append(rawIPs, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")
			} else {
				tag := "geoip-" + country
				safeTag, err := ensureRemoteRuleSet(ruleSetMap, tag, activeMirror.GeoipPattern, downloadDetour, isV114, spec.WorkDir)
				if err != nil {
					return nil, err
				}
				ipRuleSets = append(ipRuleSets, safeTag)
			}
		} else {
			rawIPs = append(rawIPs, strings.TrimPrefix(ip, "ip:"))
		}
	}

	hasDomainMatchers := len(regexList) > 0 || len(suffixDomains) > 0 || len(exactDomains) > 0 || len(keywordList) > 0 || len(domainRuleSets) > 0
	hasIPMatchers := len(rawIPs) > 0 || len(ipRuleSets) > 0 || hasIPv6All
	splitBitTorrent := hasBitTorrent && (hasDomainMatchers || hasIPMatchers)

	var out []map[string]interface{}
	ruleAppProtos := allAppProtocols
	if splitBitTorrent {
		btRule := createBaseRule(nil)
		btRule["protocol"] = []string{"bittorrent"}
		out = append(out, btRule)
		ruleAppProtos = nonBitTorrentAppProtocols
	}
	if hasDomainMatchers {
		dRule := createBaseRule(ruleAppProtos)
		if len(regexList) > 0 {
			dRule["domain_regex"] = regexList
		}
		if len(suffixDomains) > 0 {
			dRule["domain_suffix"] = suffixDomains
		}
		if len(exactDomains) > 0 {
			dRule["domain"] = exactDomains
		}
		if len(keywordList) > 0 {
			dRule["domain_keyword"] = keywordList
		}
		if len(domainRuleSets) > 0 {
			dRule["rule_set"] = domainRuleSets
		}
		out = append(out, dRule)
	}
	if hasIPMatchers {
		if len(rawIPs) > 0 || len(ipRuleSets) > 0 {
			iRule := createBaseRule(ruleAppProtos)
			if len(rawIPs) > 0 {
				iRule["ip_cidr"] = rawIPs
			}
			if len(ipRuleSets) > 0 {
				iRule["rule_set"] = ipRuleSets
			}
			out = append(out, iRule)
		}
		if hasIPv6All {
			iRule6 := createBaseRule(ruleAppProtos)
			iRule6["ip_version"] = 6
			out = append(out, iRule6)
		}
	}
	if !hasDomainMatchers && !hasIPMatchers && !splitBitTorrent {
		baseRule := createBaseRule(ruleAppProtos)
		if len(baseRule) > 1 || r.OutboundTag != "" || r.Action != "" {
			out = append(out, baseRule)
		}
	}
	return out, nil
}
