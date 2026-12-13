package summary

import "sort"

// SummarizeHysteriaConfig produces the unified summary payload for a Hysteria 2 inbound config.
func SummarizeHysteriaConfig(cfg map[string]any, clients []map[string]any) *SummaryEnvelope {
	if cfg == nil {
		cfg = map[string]any{}
	}

	loggingSec := ParseLogSection(
		cfg,
		"hysteria-loglevel-select",
		"hysteria-log",
		"info",
		[]string{"debug", "info", "warn", "error"},
		"level",
		nil,
	)

	systemCards := make([]SystemCard, 0, 6)

	// 1. Listen & Obfs
	obfs := asMap(cfg["obfs"])
	hasObfs := isTruthy(obfs["type"])
	obfsVal := "Disabled"
	if hasObfs {
		obfsVal = toStr(obfs["type"])
	}
	listenRows := []DetailRow{
		{Label: "Address/Port", Value: orDash(cfg["listen"]), Strong: true},
		{Label: "Obfuscation", Value: obfsVal, Code: boolPtr(hasObfs)},
	}
	if sal := asMap(obfs["salamander"]); sal != nil && isTruthy(sal["password"]) {
		listenRows = append(listenRows, DetailRow{Label: "Obfs Password", Value: toStr(sal["password"]), Code: boolPtr(true)})
	}
	systemCards = append(systemCards, SystemCard{
		Title:      "Listen Options",
		Icon:       "fa-solid fa-ear-listen",
		Accent:     "blue",
		Rows:       listenRows,
		JSONTarget: strPtr("hysteria-general"),
	})

	// 2. TLS Certificates
	tlsCfg := asMap(cfg["tls"])
	tlsRows := []DetailRow{
		{Label: "Cert", Value: orDash(tlsCfg["cert"]), Code: boolPtr(true)},
		{Label: "Key", Value: orDash(tlsCfg["key"]), Code: boolPtr(true)},
	}
	if isTruthy(tlsCfg["sni"]) {
		tlsRows = append(tlsRows, DetailRow{Label: "SNI", Value: toStr(tlsCfg["sni"]), Code: boolPtr(true), Highlight: true})
	}
	systemCards = append(systemCards, SystemCard{
		Title:      "TLS Certificates",
		Icon:       "fa-solid fa-lock",
		Accent:     "purple",
		Rows:       tlsRows,
		JSONTarget: strPtr("hysteria-general"),
	})

	// 3. Masquerade (Decoy)
	masq := asMap(cfg["masquerade"])
	masqType := toStr(masq["type"])
	if masqType == "" {
		masqType = "none"
	}
	masqRows := []DetailRow{{Label: "Type", Value: masqType, Code: boolPtr(true)}}
	switch masqType {
	case "proxy":
		if p := asMap(masq["proxy"]); p != nil {
			masqRows = append(masqRows, DetailRow{Label: "Proxy to", Value: orDash(p["url"]), Code: boolPtr(true)})
		}
	case "string":
		if sCfg := asMap(masq["string"]); sCfg != nil {
			if sc, ok := sCfg["statusCode"]; ok && sc != nil {
				masqRows = append(masqRows, DetailRow{Label: "Status Code", Value: toStr(sc), Code: boolPtr(true)})
			}
			if isTruthy(sCfg["content"]) {
				masqRows = append(masqRows, DetailRow{Label: "Content", Value: toStr(sCfg["content"]), Code: boolPtr(true)})
			}
		}
	case "status":
		if st := asMap(masq["status"]); st != nil {
			masqRows = append(masqRows, DetailRow{Label: "Status Code", Value: orDash(st["code"]), Code: boolPtr(true)})
		}
	case "file":
		if f := asMap(masq["file"]); f != nil {
			masqRows = append(masqRows, DetailRow{Label: "Dir", Value: orDash(f["dir"]), Code: boolPtr(true)})
		}
	}
	systemCards = append(systemCards, SystemCard{
		Title:      "Masquerade (Decoy)",
		Icon:       "fa-solid fa-mask",
		Accent:     "orange",
		Rows:       masqRows,
		JSONTarget: strPtr("hysteria-general"),
	})

	// 4. Bandwidth, QUIC & TrafficStats
	bw := asMap(cfg["bandwidth"])
	maxUp := "Unlimited"
	if isTruthy(bw["up"]) {
		maxUp = toStr(bw["up"])
	}
	maxDown := "Unlimited"
	if isTruthy(bw["down"]) {
		maxDown = toStr(bw["down"])
	}
	bwRows := []DetailRow{
		{Label: "Max Up", Value: maxUp, Strong: true},
		{Label: "Max Down", Value: maxDown, Strong: true},
	}
	if ts := asMap(cfg["trafficStats"]); ts != nil && isTruthy(ts["listen"]) {
		bwRows = append(bwRows, DetailRow{Label: "Stats API", Value: toStr(ts["listen"]), Code: boolPtr(true)})
	}
	if quic := asMap(cfg["quic"]); quic != nil && isTruthy(quic["initStreamReceiveWindow"]) {
		bwRows = append(bwRows, DetailRow{Label: "QUIC Stream", Value: toStr(quic["initStreamReceiveWindow"]), Code: boolPtr(true)})
	}
	systemCards = append(systemCards, SystemCard{
		Title:      "Bandwidth & QUIC",
		Icon:       "fa-solid fa-gauge-high",
		Accent:     "rose",
		Rows:       bwRows,
		JSONTarget: strPtr("hysteria-general"),
	})

	// 5. Auth Mode + Resolver card
	auth := asMap(cfg["auth"])
	if len(auth) > 0 {
		authType := toStr(auth["type"])
		if authType == "" {
			authType = "userpass"
		}
		authRows := []DetailRow{{Label: "Type", Value: authType, Code: boolPtr(true)}}
		if authType == "http" {
			if httpCfg := asMap(auth["http"]); httpCfg != nil && isTruthy(httpCfg["url"]) {
				authRows = append(authRows, DetailRow{Label: "Webhook URL", Value: toStr(httpCfg["url"]), Code: boolPtr(true)})
			}
		}
		systemCards = append(systemCards, SystemCard{
			Title:      "Auth Mode",
			Icon:       "fa-solid fa-key",
			Accent:     "green",
			Rows:       authRows,
			JSONTarget: strPtr("hysteria-auth"),
		})
	}

	if dnsCard := ParseDNSCard(cfg, strPtr("hysteria-resolver")); dnsCard != nil {
		systemCards = append(systemCards, *dnsCard)
	}

	// Auth Users table (DB clients first, fallback to config.auth.userpass)
	userRows := ParseClientMaps(clients)
	if len(userRows) == 0 {
		if userpass := asMap(auth["userpass"]); len(userpass) > 0 {
			keys := make([]string, 0, len(userpass))
			for k := range userpass {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, email := range keys {
				userRows = append(userRows, UserRow{Name: email, Secret: toStr(userpass[email]), Extra: "—"})
			}
		}
	}

	// Hysteria Outbounds
	outboundItems := make([]OutboundSummary, 0)
	for idx, obAny := range asSlice(cfg["outbounds"]) {
		ob := asMap(obAny)
		if ob == nil {
			continue
		}
		obType := toStr(ob["type"])
		if obType == "" {
			obType = "socks5"
		}
		obName := toStr(ob["name"])
		if obName == "" {
			obName = "—"
		}
		details := make([]DetailRow, 0, 1)
		if s5 := asMap(ob["socks5"]); s5 != nil {
			addr := orDash(s5["addr"])
			if isTruthy(s5["username"]) {
				addr += " (" + toStr(s5["username"]) + ")"
			}
			details = append(details, DetailRow{Label: "Address (Proxy)", Value: addr, Code: boolPtr(true)})
		}
		outboundItems = append(outboundItems, OutboundSummary{
			Index:      idx,
			Protocol:   obType,
			Tag:        obName,
			Badge:      ClassifyBadge(obType),
			Details:    details,
			JSONTarget: "hysteria-outbounds",
		})
	}

	// Hysteria ACL Routing
	acl := asMap(cfg["acl"])
	aclMeta := make([]MetaRow, 0, 3)
	if isTruthy(acl["file"]) {
		aclMeta = append(aclMeta, MetaRow{Label: "file", Value: toStr(acl["file"])})
	}
	if isTruthy(acl["geoip"]) {
		aclMeta = append(aclMeta, MetaRow{Label: "geoip", Value: toStr(acl["geoip"])})
	}
	if isTruthy(acl["geosite"]) {
		aclMeta = append(aclMeta, MetaRow{Label: "geosite", Value: toStr(acl["geosite"])})
	}

	inlineRules := asSlice(acl["inline"])
	aclRules := make([]RoutingRuleSummary, 0, len(inlineRules))
	for _, r := range inlineRules {
		aclRules = append(aclRules, RoutingRuleSummary{
			Conditions:  []RuleCondition{{Label: "ACL", Value: FormatListPreview(r, 4)}},
			Target:      "ACL Rule",
			TargetBadge: "proxy",
		})
	}

	return BuildSummaryEnvelope(
		"hysteria",
		loggingSec,
		systemCards,
		&InboundsSection{Visible: false, CanAdd: false, CanEditAll: false, Items: []InboundSummary{}},
		&AuthUsersSection{Visible: true, Items: userRows, JSONTarget: strPtr("hysteria-auth")},
		&OutboundsSection{Visible: true, CanAdd: false, CanEditAll: true, Items: outboundItems},
		&RoutingSection{
			Visible:    true,
			JSONTarget: strPtr("hysteria-routing"),
			Meta:       aclMeta,
			Rules:      aclRules,
		},
	)
}
