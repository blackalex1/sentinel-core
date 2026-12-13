package adapter

import (
	"sort"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/routing"
)

func compileSnapshotRoutingAndOutbounds(snap PanelSnapshot, coreNorm string, standardInboundTags []string, hysteriaOutTags map[string]bool, hyBridgeTagMap map[string]string) ([]ast.RoutingRule, []map[string]interface{}, bool) {
	var optInputs []routing.RoutingRuleRow
	type compiledRuleMeta struct {
		rule      ast.RoutingRule
		sortOrder int
	}
	var sortedMeta []compiledRuleMeta

	for idx, r := range snap.RoutingRules {
		ibTags := parseALPNList(r.InboundAlt)
		if len(ibTags) == 0 {
			ibTags = parseALPNList(r.InboundTags)
		}
		if coreNorm == string(ast.CoreXray) && len(ibTags) > 0 && len(hyBridgeTagMap) > 0 {
			mapped := make([]string, 0, len(ibTags))
			seenTag := make(map[string]bool, len(ibTags))
			for _, t := range ibTags {
				resolved := t
				if brTag, ok := hyBridgeTagMap[t]; ok && brTag != "" {
					resolved = brTag
				}
				if !seenTag[resolved] {
					seenTag[resolved] = true
					mapped = append(mapped, resolved)
				}
			}
			ibTags = mapped
		}
		outTag := r.OutboundAlt
		if outTag == "" {
			outTag = r.OutboundTag
		}
		if outTag == "" {
			outTag = "direct"
		}
		if coreNorm == string(ast.CoreXray) && hysteriaOutTags[outTag] && len(ibTags) == 0 {
			ibTags = standardInboundTags
		}
		if coreNorm == string(ast.CoreSingBox) && outTag == "blocked" {
			outTag = "block"
		} else if coreNorm == string(ast.CoreXray) && outTag == "block" {
			outTag = "blocked"
		}

		ips := parseALPNList(r.IPs)
		if len(ips) == 0 {
			ips = parseALPNList(r.IP)
		}
		domains := parseALPNList(r.Domains)
		protos := parseALPNList(r.Protocols)
		ports := parseALPNList(r.Ports)
		users := parseALPNList(r.Users)
		if len(ibTags) > 0 {
			allSocks := true
			for _, t := range ibTags {
				if !strings.HasSuffix(t, "-socks") {
					allSocks = false
					break
				}
			}
			if allSocks {
				users = nil
			}
		}
		ipVer := r.IPVerCamel
		if ipVer == 0 {
			ipVer = r.IPVersion
		}
		for _, ipItem := range ips {
			if ipItem == "::/0" {
				ipVer = 6
				break
			}
		}

		en := isEnabledFlag(r.Enable, true)
		enCopy := en
		sortOrd := r.SortCamel
		if sortOrd == 0 {
			sortOrd = r.SortOrder
		}
		action := ast.ActionDirect
		if outTag == "block" || outTag == "blocked" {
			action = ast.ActionBlock
		}
		rr := ast.RoutingRule{
			Action:      action,
			OutboundTag: outTag,
			Domains:     domains,
			IPs:         ips,
			Ports:       ports,
			Protocols:   protos,
			Users:       users,
			InboundTags: ibTags,
			IPVersion:   ipVer,
			Enable:      &enCopy,
		}
		sortedMeta = append(sortedMeta, compiledRuleMeta{rule: rr, sortOrder: sortOrd})
		if en && (len(domains) > 0 || len(ips) > 0) {
			optInputs = append(optInputs, routing.RoutingRuleRow{
				ID:      strconv.Itoa(idx),
				Order:   sortOrd,
				Name:    r.Remark,
				Enabled: true,
				Target:  outTag,
				Domains: domains,
				IPs:     ips,
				Ports:   ports,
			})
		}
	}

	sort.SliceStable(sortedMeta, func(i, j int) bool {
		return sortedMeta[i].sortOrder < sortedMeta[j].sortOrder
	})

	if len(optInputs) > 0 {
		optMap := map[string]routing.RoutingRuleRow{}
		for _, or := range routing.OptimizeRules(optInputs) {
			optMap[or.ID] = or
		}
		for i := range sortedMeta {
			if !sortedMeta[i].rule.IsEnabled() {
				continue
			}
			if len(sortedMeta[i].rule.Domains) > 0 {
				sortedMeta[i].rule.Domains = routing.OptimizeDomains(sortedMeta[i].rule.Domains)
			}
			if len(sortedMeta[i].rule.IPs) > 0 {
				sortedMeta[i].rule.IPs = routing.OptimizeCIDRs(sortedMeta[i].rule.IPs)
			}
		}
		_ = optMap
	}

	referencedOutbounds := map[string]bool{}
	var finalRules []ast.RoutingRule
	for _, m := range sortedMeta {
		finalRules = append(finalRules, m.rule)
		if m.rule.IsEnabled() && m.rule.OutboundTag != "" {
			referencedOutbounds[m.rule.OutboundTag] = true
		}
	}

	for {
		added := false
		for _, ob := range snap.Outbounds {
			if !isEnabledFlag(ob.Enable, true) || !referencedOutbounds[ob.Tag] {
				continue
			}
			for _, dep := range collectOutboundDependencies(ob) {
				if dep != "" && !referencedOutbounds[dep] {
					referencedOutbounds[dep] = true
					added = true
				}
			}
		}
		if !added {
			break
		}
	}

	sortedOutbounds, hasCustomObs := filterAndOrderOutbounds(snap.Outbounds, coreNorm, referencedOutbounds)
	return finalRules, sortedOutbounds, hasCustomObs
}

// collectOutboundDependencies returns all outbound tags referenced by failover, detour, or dialerProxy settings.
func collectOutboundDependencies(ob PanelOutboundRecord) []string {
	st := parseJSONOrMap(ob.Settings)
	deps := parseALPNList(st["backup_outbounds"])
	if fb := strVal(st["fallback_outbound"]); fb != "" {
		deps = append(deps, fb)
	}
	for _, k := range []string{"detour", "dialerProxy", "dialer_proxy"} {
		if v := strings.TrimSpace(strVal(st[k])); v != "" {
			deps = append(deps, v)
		}
	}
	if ss := outboundStreamMap(ob); len(ss) > 0 {
		for _, k := range []string{"detour", "dialerProxy", "dialer_proxy"} {
			if v := strings.TrimSpace(strVal(ss[k])); v != "" {
				deps = append(deps, v)
			}
		}
		if so := parseJSONOrMap(ss["sockopt"]); len(so) > 0 {
			for _, k := range []string{"detour", "dialerProxy", "dialer_proxy"} {
				if v := strings.TrimSpace(strVal(so[k])); v != "" {
					deps = append(deps, v)
				}
			}
		}
	}
	return deps
}

func filterAndOrderOutbounds(outbounds []PanelOutboundRecord, coreNorm string, referencedOutbounds map[string]bool) ([]map[string]interface{}, bool) {
	var directOb, blockOb map[string]interface{}
	var customObs []map[string]interface{}
	for _, ob := range outbounds {
		if !isEnabledFlag(ob.Enable, true) {
			continue
		}
		lp := strings.ToLower(strings.TrimSpace(ob.Protocol))
		if ob.Tag == "direct" || lp == "freedom" || lp == "direct" {
			if directOb == nil {
				directOb = map[string]interface{}{"tag": "direct", "protocol": "freedom", "settings": map[string]interface{}{}, "streamSettings": map[string]interface{}{}}
			}
			continue
		}
		if ob.Tag == "blocked" || ob.Tag == "block" || lp == "blackhole" || lp == "block" {
			if blockOb == nil {
				tName, pName := "blocked", "blackhole"
				if coreNorm == string(ast.CoreSingBox) {
					tName, pName = "block", "block"
				}
				blockOb = map[string]interface{}{"tag": tName, "protocol": pName, "settings": map[string]interface{}{}, "streamSettings": map[string]interface{}{}}
			}
			continue
		}
		if coreNorm == string(ast.CoreXray) && (lp == "tuic" || lp == "shadowtls") {
			continue
		}
		if coreNorm == string(ast.CoreSingBox) && (lp == "loopback" || lp == "masque" || lp == "dokodemo-door" || lp == "tunnel" || lp == "dns") {
			continue
		}
		if referencedOutbounds[ob.Tag] {
			st := parseJSONOrMap(ob.Settings)
			ss := outboundStreamMap(ob)
			customObs = append(customObs, map[string]interface{}{
				"id":              ob.ID,
				"remark":          ob.Remark,
				"tag":             ob.Tag,
				"protocol":        ob.Protocol,
				"enable":          ob.Enable,
				"settings":        st,
				"streamSettings":  ss,
				"stream_settings": ss,
			})
		}
	}

	if directOb == nil {
		directOb = map[string]interface{}{"tag": "direct", "protocol": "freedom", "settings": map[string]interface{}{}, "streamSettings": map[string]interface{}{}}
	}
	if blockOb == nil {
		tName, pName := "blocked", "blackhole"
		if coreNorm == string(ast.CoreSingBox) {
			tName, pName = "block", "block"
		}
		blockOb = map[string]interface{}{"tag": tName, "protocol": pName, "settings": map[string]interface{}{}, "streamSettings": map[string]interface{}{}}
	}

	sortedOutbounds := []map[string]interface{}{directOb, blockOb}
	sortedOutbounds = append(sortedOutbounds, customObs...)
	return sortedOutbounds, len(customObs) > 0
}
