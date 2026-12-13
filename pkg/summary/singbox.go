package summary

import (
	"fmt"
	"strconv"
)

// SummarizeSingboxConfig produces the unified summary payload for a Sing-box server config.
func SummarizeSingboxConfig(cfg map[string]any) *SummaryEnvelope {
	if cfg == nil {
		cfg = map[string]any{}
	}

	loggingSec := ParseLogSection(
		cfg,
		"singbox-loglevel-select",
		"singbox-log",
		"debug",
		[]string{"trace", "debug", "info", "warn", "error", "fatal", "panic"},
		"level",
		nil,
	)

	systemCards := make([]SystemCard, 0, 2)
	if dnsCard := ParseDNSCard(cfg, strPtr("singbox-dns")); dnsCard != nil {
		systemCards = append(systemCards, *dnsCard)
	}

	if exp := asMap(cfg["experimental"]); len(exp) > 0 {
		expRows := make([]DetailRow, 0, 2)
		clashAPI := asMap(exp["clash_api"])
		if isTruthy(clashAPI["external_controller"]) {
			expRows = append(expRows, DetailRow{Label: "Clash API", Value: toStr(clashAPI["external_controller"]), Code: boolPtr(true)})
		}
		cacheFile := asMap(exp["cache_file"])
		if isTruthy(cacheFile["enabled"]) {
			val := toStr(cacheFile["path"])
			if val == "" {
				val = "enabled"
			}
			expRows = append(expRows, DetailRow{Label: "Cache File", Value: val, Code: boolPtr(true)})
		}
		if len(expRows) > 0 {
			systemCards = append(systemCards, SystemCard{
				Title:      "Experimental",
				Icon:       "fa-solid fa-flask",
				Accent:     "purple",
				Rows:       expRows,
				JSONTarget: strPtr("singbox-experimental"),
			})
		}
	}

	inboundItems := make([]InboundSummary, 0)
	for idx, ibAny := range asSlice(cfg["inbounds"]) {
		ib := asMap(ibAny)
		if ib == nil {
			continue
		}
		ibType := toStr(ib["type"])
		if ibType == "" {
			ibType = "inbound"
		}
		listenAddr := toStr(ib["listen"])
		if listenAddr == "" {
			listenAddr = "::"
		}
		var portVal any = "—"
		if isTruthy(ib["listen_port"]) {
			portVal = ib["listen_port"]
		} else if isTruthy(ib["port"]) {
			portVal = ib["port"]
		}

		secLabel, secBadge, secDetails := ParseSecurityAndTransport(ib, false)
		details := make([]DetailRow, 0, 1+len(secDetails)+4)
		details = append(details, DetailRow{Label: "Listen", Value: fmt.Sprintf("%s:%s", listenAddr, toStr(portVal)), Code: boolPtr(true)})
		details = append(details, secDetails...)

		if isTruthy(ib["method"]) {
			details = append(details, DetailRow{Label: "Method", Value: toStr(ib["method"]), Code: boolPtr(true)})
		}
		if isTruthy(ib["up_mbps"]) || isTruthy(ib["down_mbps"]) {
			upVal := "∞"
			if v, ok := ib["up_mbps"]; ok {
				upVal = toStr(v)
			}
			downVal := "∞"
			if v, ok := ib["down_mbps"]; ok {
				downVal = toStr(v)
			}
			details = append(details, DetailRow{Label: "Bandwidth", Value: fmt.Sprintf("↑ %s / ↓ %s Mbps", upVal, downVal), Code: boolPtr(true)})
		}
		if obfs := asMap(ib["obfs"]); obfs != nil && isTruthy(obfs["type"]) {
			details = append(details, DetailRow{Label: "Obfs", Value: toStr(obfs["type"]), Code: boolPtr(true)})
		}
		if masq := asMap(ib["masquerade"]); masq != nil && isTruthy(masq["type"]) {
			mType := toStr(masq["type"])
			mVal := toStr(masq["url"])
			if mVal == "" {
				mVal = toStr(masq["dir"])
			}
			if mVal == "" {
				mVal = toStr(masq["status_code"])
			}
			if mVal == "" {
				mVal = mType
			}
			details = append(details, DetailRow{Label: "Masquerade", Value: fmt.Sprintf("%s (%s)", mType, mVal), Code: boolPtr(true)})
		}

		users := ParseClientsRows(ib["users"])
		if len(users) == 0 && ibType == "shadowsocks" && isTruthy(ib["password"]) {
			extra := toStr(ib["method"])
			if extra == "" {
				extra = "—"
			}
			users = []UserRow{{Name: "default", Secret: toStr(ib["password"]), Extra: extra}}
		}

		tag := toStr(ib["tag"])
		if tag == "" {
			tag = "—"
		}

		inboundItems = append(inboundItems, InboundSummary{
			Index:         idx,
			Protocol:      ibType,
			Listen:        listenAddr,
			Port:          portVal,
			Tag:           tag,
			Security:      secLabel,
			SecurityBadge: secBadge,
			Details:       details,
			Users:         users,
			UsersNote:     "",
			JSONTarget:    "singbox-inbound",
		})
	}

	outboundItems := make([]OutboundSummary, 0)
	for idx, obAny := range asSlice(cfg["outbounds"]) {
		ob := asMap(obAny)
		if ob == nil {
			continue
		}
		obType := toStr(ob["type"])
		if obType == "" {
			obType = "outbound"
		}
		tag := toStr(ob["tag"])
		if tag == "" {
			tag = "—"
		}
		details := make([]DetailRow, 0)

		if isTruthy(ob["server"]) {
			portStr := toStr(ob["server_port"])
			if portStr == "" {
				if isTruthy(ob["server_ports"]) {
					portStr = FormatListPreview(ob["server_ports"], 4)
				} else {
					portStr = "—"
				}
			}
			details = append(details, DetailRow{Label: "Server", Value: fmt.Sprintf("%s:%s", toStr(ob["server"]), portStr), Strong: true})
		}
		if isTruthy(ob["detour"]) {
			details = append(details, DetailRow{Label: "Detour", Value: toStr(ob["detour"]), Code: boolPtr(true)})
		}
		if members := asSlice(ob["outbounds"]); len(members) > 0 {
			details = append(details, DetailRow{Label: "Members", Value: FormatListPreview(members, 4), Code: boolPtr(true)})
		}

		_, _, secDetails := ParseSecurityAndTransport(ob, true)
		details = append(details, secDetails...)

		badgeTarget := obType
		if tag == "direct" || tag == "block" {
			badgeTarget = tag
		}
		outboundItems = append(outboundItems, OutboundSummary{
			Index:      idx,
			Protocol:   obType,
			Tag:        tag,
			Badge:      ClassifyBadge(badgeTarget),
			Details:    details,
			JSONTarget: "singbox-outbound",
		})
	}

	for _, epAny := range asSlice(cfg["endpoints"]) {
		ep := asMap(epAny)
		if ep == nil {
			continue
		}
		epType := toStr(ep["type"])
		if epType == "" {
			epType = "endpoint"
		}
		epTag := toStr(ep["tag"])
		if epTag == "" {
			epTag = "—"
		}
		details := []DetailRow{{Label: "Kind", Value: "endpoint", Code: boolPtr(true)}}
		if isTruthy(ep["address"]) {
			details = append(details, DetailRow{Label: "Address", Value: FormatListPreview(ep["address"], 2), Code: boolPtr(true)})
		}
		if peers := asSlice(ep["peers"]); len(peers) > 0 {
			peersPreview := make([]string, 0, len(peers))
			for _, pAny := range peers {
				if p := asMap(pAny); p != nil {
					addr := toStr(p["address"])
					if addr == "" {
						addr = toStr(p["endpoint"])
					}
					if addr == "" {
						addr = "—"
					}
					peersPreview = append(peersPreview, addr)
				}
			}
			if len(peersPreview) > 0 {
				details = append(details, DetailRow{Label: "Peers", Value: joinComma(peersPreview), Code: boolPtr(true)})
			}
		}
		outboundItems = append(outboundItems, OutboundSummary{
			Index:      -1,
			Protocol:   epType,
			Tag:        epTag,
			Badge:      "warp",
			Details:    details,
			JSONTarget: "singbox-endpoints",
		})
	}

	routeCfg := asMap(cfg["route"])
	routingMeta := make([]MetaRow, 0, 3)
	if isTruthy(routeCfg["final"]) {
		routingMeta = append(routingMeta, MetaRow{Label: "final", Value: toStr(routeCfg["final"])})
	}
	if isTruthy(routeCfg["default_domain_resolver"]) {
		routingMeta = append(routingMeta, MetaRow{Label: "resolver", Value: toStr(routeCfg["default_domain_resolver"])})
	}
	if rs := asSlice(routeCfg["rule_set"]); len(rs) > 0 {
		routingMeta = append(routingMeta, MetaRow{Label: "rule_set", Value: strconv.Itoa(len(rs))})
	}

	return BuildSummaryEnvelope(
		"singbox",
		loggingSec,
		systemCards,
		&InboundsSection{Visible: true, CanAdd: false, CanEditAll: true, Items: inboundItems},
		nil,
		&OutboundsSection{Visible: true, CanAdd: false, CanEditAll: true, Items: outboundItems},
		&RoutingSection{
			Visible:    true,
			JSONTarget: strPtr("singbox-routing"),
			Meta:       routingMeta,
			Rules:      ParseRoutingRules(routeCfg["rules"], ""),
		},
	)
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}
