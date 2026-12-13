package summary

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// SummarizeXrayConfig produces the unified summary payload for an Xray server config.
func SummarizeXrayConfig(cfg map[string]any) *SummaryEnvelope {
	if cfg == nil {
		cfg = map[string]any{}
	}
	logCfg := asMap(cfg["log"])

	rawAccess := "none"
	if v, ok := logCfg["access"]; ok && v != nil {
		rawAccess = strings.TrimSpace(toStr(v))
	}
	normAccess := rawAccess
	if rawAccess == "" || rawAccess == "console" || rawAccess == "stdout" {
		normAccess = "console"
	}

	rawError := ""
	if v, ok := logCfg["error"]; ok && v != nil {
		rawError = strings.TrimSpace(toStr(v))
	}
	normError := rawError
	if rawError == "" || rawError == "console" || rawError == "stderr" {
		normError = "console"
	}

	loggingSec := ParseLogSection(
		cfg,
		"xray-loglevel-select",
		"xray-log",
		"warning",
		[]string{"debug", "info", "warning", "error", "none"},
		"loglevel",
		[]LogControl{
			{
				ID:             "xray-access-select",
				Label:          "Access Log",
				Field:          "access",
				Value:          normAccess,
				BlankAsConsole: boolPtr(true),
				Options: []SelectOption{
					{Value: "none", Label: i18n.TGlobal("SUMMARY_OPT_NONE")},
					{Value: "console", Label: i18n.TGlobal("SUMMARY_OPT_CONSOLE")},
					{Value: "/var/log/xray/access.log", Label: "/var/log/xray/access.log"},
				},
			},
			{
				ID:             "xray-error-select",
				Label:          "Error Log",
				Field:          "error",
				Value:          normError,
				BlankAsConsole: boolPtr(true),
				Options: []SelectOption{
					{Value: "console", Label: i18n.TGlobal("SUMMARY_OPT_CONSOLE")},
					{Value: "none", Label: i18n.TGlobal("SUMMARY_OPT_NONE")},
					{Value: "/var/log/xray/error.log", Label: "/var/log/xray/error.log"},
				},
			},
		},
	)

	systemCards := make([]SystemCard, 0, 2)
	if dnsCard := ParseDNSCard(cfg, strPtr("xray-dns")); dnsCard != nil {
		systemCards = append(systemCards, *dnsCard)
	}

	telemetryRows := make([]DetailRow, 0, 3)
	if apiCfg := asMap(cfg["api"]); apiCfg != nil && isTruthy(apiCfg["services"]) {
		telemetryRows = append(telemetryRows, DetailRow{
			Label: "API Services",
			Value: FormatListPreview(apiCfg["services"], 4),
			Code:  boolPtr(true),
		})
	}
	if _, ok := cfg["stats"].(map[string]any); ok {
		telemetryRows = append(telemetryRows, DetailRow{Label: "Stats", Value: "enabled", Code: boolPtr(true)})
	}
	if obs := asMap(cfg["observatory"]); obs != nil && isTruthy(obs["subjectSelector"]) {
		telemetryRows = append(telemetryRows, DetailRow{
			Label: "Observatory",
			Value: FormatListPreview(obs["subjectSelector"], 4),
			Code:  boolPtr(true),
		})
	}
	if len(telemetryRows) > 0 {
		systemCards = append(systemCards, SystemCard{
			Title:      "API & Telemetry",
			Icon:       "fa-solid fa-sliders",
			Accent:     "purple",
			Rows:       telemetryRows,
			JSONTarget: nil,
		})
	}

	inboundItems := make([]InboundSummary, 0)
	for idx, ibAny := range asSlice(cfg["inbounds"]) {
		ib := asMap(ibAny)
		if ib == nil {
			continue
		}
		proto := toStr(ib["protocol"])
		if proto == "" {
			proto = "unknown"
		}
		secLabel, secBadge, details := ParseSecurityAndTransport(ib, false)
		settings := asMap(ib["settings"])

		if proto == "shadowsocks" && isTruthy(settings["method"]) {
			details = append(details, DetailRow{Label: "Method", Value: toStr(settings["method"]), Code: boolPtr(true)})
		}
		if fb := asSlice(settings["fallbacks"]); len(fb) > 0 {
			details = append(details, DetailRow{Label: "Fallbacks", Value: strconv.Itoa(len(fb)), Code: boolPtr(true)})
		}
		if sniff := asMap(ib["sniffing"]); sniff != nil && isTruthy(sniff["enabled"]) {
			destOv := FormatListPreview(sniff["destOverride"], 4)
			if destOv == "" {
				destOv = "enabled"
			}
			details = append(details, DetailRow{Label: "Sniffing", Value: destOv, Code: boolPtr(true)})
		}

		users := ParseClientsRows(settings["clients"])
		usersNote := ""
		usersNoteI18n := ""
		if len(users) == 0 {
			if proto == "dokodemo-door" {
				usersNote = "Management gRPC API"
				usersNoteI18n = "config_grpc_api"
			} else if accounts := asSlice(settings["accounts"]); len(accounts) > 0 {
				accNames := make([]string, 0, len(accounts))
				for _, aAny := range accounts {
					if a := asMap(aAny); a != nil {
						u := toStr(a["user"])
						if u == "" {
							u = "unknown"
						}
						accNames = append(accNames, u)
					}
				}
				if len(accNames) > 0 {
					usersNote = "Socks5 Auth: " + strings.Join(accNames, ", ")
				}
			} else if proto == "shadowsocks" && isTruthy(settings["password"]) {
				extra := toStr(settings["method"])
				if extra == "" {
					extra = "—"
				}
				users = []UserRow{{Name: "default", Secret: toStr(settings["password"]), Extra: extra}}
			}
		}

		var portVal any = "—"
		if isTruthy(ib["port"]) {
			portVal = ib["port"]
		} else if isTruthy(ib["listen"]) {
			portVal = ib["listen"]
		}
		tag := toStr(ib["tag"])
		if tag == "" {
			tag = "—"
		}

		inboundItems = append(inboundItems, InboundSummary{
			Index:         idx,
			Protocol:      proto,
			Listen:        toStr(ib["listen"]),
			Port:          portVal,
			Tag:           tag,
			Security:      secLabel,
			SecurityBadge: secBadge,
			Details:       details,
			Users:         users,
			UsersNote:     usersNote,
			UsersNoteI18n: usersNoteI18n,
			JSONTarget:    "xray-inbound",
		})
	}

	outboundItems := make([]OutboundSummary, 0)
	for idx, obAny := range asSlice(cfg["outbounds"]) {
		ob := asMap(obAny)
		if ob == nil {
			continue
		}
		proto := toStr(ob["protocol"])
		if proto == "" {
			proto = "unknown"
		}
		tag := toStr(ob["tag"])
		if tag == "" {
			tag = "—"
		}
		settings := asMap(ob["settings"])
		details := make([]DetailRow, 0)

		if vnext := asSlice(settings["vnext"]); len(vnext) > 0 {
			for _, vAny := range vnext {
				v := asMap(vAny)
				if v == nil {
					continue
				}
				addr := orDash(v["address"])
				port := orDash(v["port"])
				details = append(details, DetailRow{Label: "Server", Value: fmt.Sprintf("%s:%s", addr, port), Strong: true})
				if vUsers := asSlice(v["users"]); len(vUsers) > 0 {
					uParts := make([]string, 0, len(vUsers))
					for _, uAny := range vUsers {
						if u := asMap(uAny); u != nil {
							uid := toStr(u["id"])
							if uid == "" {
								uid = toStr(u["email"])
							}
							if uid == "" {
								uid = "—"
							}
							uParts = append(uParts, uid)
						}
					}
					if len(uParts) > 0 {
						details = append(details, DetailRow{Label: "Users", Value: strings.Join(uParts, ", "), Code: boolPtr(true)})
					}
				}
			}
		} else if servers := asSlice(settings["servers"]); len(servers) > 0 {
			for _, sAny := range servers {
				if s := asMap(sAny); s != nil {
					details = append(details, DetailRow{
						Label:  "Server",
						Value:  fmt.Sprintf("%s:%s", orDash(s["address"]), orDash(s["port"])),
						Strong: true,
					})
				}
			}
		} else if proto == "wireguard" {
			if peers := asSlice(settings["peers"]); len(peers) > 0 {
				endpoints := make([]string, 0, len(peers))
				for _, pAny := range peers {
					if p := asMap(pAny); p != nil {
						endpoints = append(endpoints, orDash(p["endpoint"]))
					}
				}
				details = append(details, DetailRow{Label: "Peers", Value: strings.Join(endpoints, ", "), Code: boolPtr(true)})
			}
		} else if proto == "freedom" {
			details = append(details, DetailRow{Label: "", Value: i18n.TGlobal("SUMMARY_OUTBOUND_DIRECT"), I18n: "xray_outbound_direct", Tone: "green"})
		} else if proto == "blackhole" {
			details = append(details, DetailRow{Label: "", Value: i18n.TGlobal("SUMMARY_OUTBOUND_BLOCKED"), I18n: "xray_outbound_blocked", Tone: "rose"})
		}

		_, _, secDetails := ParseSecurityAndTransport(ob, true)
		details = append(details, secDetails...)

		badgeTarget := proto
		if tag == "blocked" || tag == "warp" || tag == "api" {
			badgeTarget = tag
		}

		outboundItems = append(outboundItems, OutboundSummary{
			Index:      idx,
			Protocol:   proto,
			Tag:        tag,
			Badge:      ClassifyBadge(badgeTarget),
			Details:    details,
			JSONTarget: "xray-outbound",
		})
	}

	routingCfg := asMap(cfg["routing"])
	routingMeta := make([]MetaRow, 0, 2)
	if isTruthy(routingCfg["domainStrategy"]) {
		routingMeta = append(routingMeta, MetaRow{Label: "domainStrategy", Value: toStr(routingCfg["domainStrategy"])})
	}
	if bals := asSlice(routingCfg["balancers"]); len(bals) > 0 {
		routingMeta = append(routingMeta, MetaRow{Label: "balancers", Value: strconv.Itoa(len(bals))})
	}

	return BuildSummaryEnvelope(
		"xray",
		loggingSec,
		systemCards,
		&InboundsSection{Visible: true, CanAdd: true, CanEditAll: false, Items: inboundItems},
		nil,
		&OutboundsSection{Visible: true, CanAdd: true, CanEditAll: false, Items: outboundItems},
		&RoutingSection{
			Visible:    true,
			JSONTarget: strPtr("xray-routing"),
			Meta:       routingMeta,
			Rules:      ParseRoutingRules(routingCfg["rules"], ""),
		},
	)
}

func orDash(v any) string {
	if isTruthy(v) {
		return toStr(v)
	}
	return "—"
}
