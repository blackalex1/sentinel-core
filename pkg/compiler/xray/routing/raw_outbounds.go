package routing

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/outbounds"
	"github.com/blackalex1/sentinel-core/pkg/matrix"
)

func isUnsupportedRoutingProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case ast.ProtoTUIC, ast.ProtoShadowTLS:
		return true
	}
	return false
}

// AppendRoutingOutbounds compiles raw routing outbounds into Xray outbound objects, balancers, and observatory settings.
func AppendRoutingOutbounds(spec *ast.ConfigSpec, outboundsList *[]map[string]interface{}) (map[string]interface{}, []map[string]interface{}, map[string]string, []matrix.NegotiationWarning, error) {
	backupOutboundMap := make(map[string]string)
	if spec.Routing == nil || len(spec.Routing.Outbounds) == 0 {
		return nil, nil, backupOutboundMap, nil, nil
	}

	var observatorySubjects []string
	var balancers []map[string]interface{}
	var warnings []matrix.NegotiationWarning
	probeURL := "https://www.gstatic.com/generate_204"
	probeInterval := "10s"

	for _, ob := range spec.Routing.Outbounds {
		tag, _ := ob["tag"].(string)
		if tag == "" {
			continue
		}
		proto, _ := ob["protocol"].(string)
		if proto == "" {
			proto = "freedom"
		}
		if isUnsupportedRoutingProtocol(proto) {
			warnings = append(warnings, matrix.NegotiationWarning{
				Feature: matrix.FeatureRouting,
				Message: fmt.Sprintf("skipped routing outbound %q: protocol %q is not supported by xray-core", tag, proto),
				Action:  "SKIPPED_UNSUPPORTED_OUTBOUND",
			})
			continue
		}

		settingsMap := common.ParseMapField(ob["settings"])
		if settingsMap == nil {
			settingsMap = make(map[string]interface{})
		} else {
			settingsMap = common.CloneMap(settingsMap)
		}

		streamSettingsMap := common.ParseMapField(ob["streamSettings"])
		if streamSettingsMap == nil {
			streamSettingsMap = common.ParseMapField(ob["stream_settings"])
		}
		if streamSettingsMap != nil {
			streamSettingsMap = common.CloneMap(streamSettingsMap)
		}

		backups, pURL, pInt, strat := outbounds.ExtractFallbackSettings(settingsMap, tag)
		if len(backups) > 0 {
			balancerTag := fmt.Sprintf("balancer-%s", tag)
			backupOutboundMap[tag] = balancerTag
			probeURL = pURL
			probeInterval = pInt
			observatorySubjects = append(observatorySubjects, tag)
			observatorySubjects = append(observatorySubjects, backups...)
			balancers = append(balancers, outbounds.BuildBalancer(tag, balancerTag, backups, strat))
		}
		// Strip panel-only failover fields from Xray outbound settings
		for _, k := range []string{"fallback_outbound", "backup_outbounds", "fallback_strategy", "health_check_interval", "health_check_url"} {
			delete(settingsMap, k)
		}

		muxObj := extractAndCleanMux(settingsMap)
		sockoptObj := extractAndCleanSockopt(proto, settingsMap)
		flatFinalMask, _ := settingsMap["finalmask"].(map[string]interface{})
		delete(settingsMap, "finalmask")

		proto, settingsMap, streamSettingsMap = normalizeRoutingOutbound(proto, settingsMap, streamSettingsMap, spec.CoreVersion)
		if len(flatFinalMask) > 0 {
			if streamSettingsMap == nil {
				streamSettingsMap = map[string]interface{}{"network": "tcp", "security": "none"}
			}
			if _, exists := streamSettingsMap["finalmask"]; !exists {
				streamSettingsMap["finalmask"] = flatFinalMask
			}
		}
		if len(sockoptObj) > 0 {
			if streamSettingsMap == nil {
				streamSettingsMap = map[string]interface{}{"network": "tcp", "security": "none"}
			}
			if existingSO, ok := streamSettingsMap["sockopt"].(map[string]interface{}); ok && len(existingSO) > 0 {
				mergedSO := common.CloneMap(existingSO)
				for k, v := range sockoptObj {
					if _, has := mergedSO[k]; !has {
						mergedSO[k] = v
					}
				}
				streamSettingsMap["sockopt"] = mergedSO
			} else {
				streamSettingsMap["sockopt"] = sockoptObj
			}
		}

		if streamSettingsMap != nil {
			normalizeRoutingSockopt(streamSettingsMap)
			normalizeRoutingStreamSettings(streamSettingsMap)
			if spec.StrictMode {
				secStr, _ := streamSettingsMap["security"].(string)
				if secStr == "tls" {
					ts, _ := streamSettingsMap["tlsSettings"].(map[string]interface{})
					if sn, _ := ts["serverName"].(string); strings.TrimSpace(sn) == "" {
						return nil, nil, backupOutboundMap, nil, fmt.Errorf("outbound %q (TLS): SNI (serverName) is required", tag)
					}
				} else if secStr == "reality" {
					rs, _ := streamSettingsMap["realitySettings"].(map[string]interface{})
					if sn, _ := rs["serverName"].(string); strings.TrimSpace(sn) == "" {
						return nil, nil, backupOutboundMap, nil, fmt.Errorf("outbound %q (REALITY): SNI (serverName) is required", tag)
					}
				}
			}
		}

		normalizeVlessOrVmessUsers(proto, settingsMap, streamSettingsMap, spec.CoreVersion)

		xrayOb := map[string]interface{}{"protocol": proto, "tag": tag}
		if len(settingsMap) > 0 {
			xrayOb["settings"] = settingsMap
		}
		if streamSettingsMap != nil {
			xrayOb["streamSettings"] = streamSettingsMap
		}
		if len(muxObj) > 0 {
			xrayOb["mux"] = muxObj
		}
		*outboundsList = append(*outboundsList, xrayOb)
	}

	var observatory map[string]interface{}
	if len(observatorySubjects) > 0 {
		observatory = outbounds.BuildObservatory(observatorySubjects, probeURL, probeInterval)
	}
	return observatory, balancers, backupOutboundMap, warnings, nil
}

func extractAndCleanMux(settingsMap map[string]interface{}) map[string]interface{} {
	muxEnabled, hasMux := settingsMap["mux"].(bool)
	muxConc, hasConc := settingsMap["muxConcurrency"]
	xudpConc, hasXudp := settingsMap["xudpConcurrency"]
	xudpProxy, _ := settingsMap["xudpProxyUDP443"].(string)

	for _, k := range []string{"mux", "muxConcurrency", "xudpConcurrency", "xudpProxyUDP443"} {
		delete(settingsMap, k)
	}
	if !muxEnabled && !hasConc && !hasXudp && xudpProxy == "" {
		return nil
	}
	if hasMux && !muxEnabled && !hasConc && !hasXudp && xudpProxy == "" {
		return nil
	}
	out := map[string]interface{}{"enabled": muxEnabled}
	if hasConc {
		out["concurrency"] = muxConc
	}
	if hasXudp {
		out["xudpConcurrency"] = xudpConc
	}
	if xudpProxy != "" {
		out["xudpProxyUDP443"] = xudpProxy
	}
	return out
}

func extractAndCleanSockopt(proto string, settingsMap map[string]interface{}) map[string]interface{} {
	so := map[string]interface{}{}
	if m, ok := settingsMap["mark"]; ok {
		if mInt := common.ParseIntValue(m); mInt > 0 {
			so["mark"] = mInt
		}
		delete(settingsMap, "mark")
	}
	if sm, ok := settingsMap["sockoptMark"]; ok {
		if _, hasMark := so["mark"]; !hasMark {
			if smInt := common.ParseIntValue(sm); smInt > 0 {
				so["mark"] = smInt
			}
		}
		delete(settingsMap, "sockoptMark")
	}
	if tfo, ok := settingsMap["tcpFastOpen"]; ok {
		if b, isB := tfo.(bool); !isB || b {
			so["tcpFastOpen"] = tfo
		}
		delete(settingsMap, "tcpFastOpen")
	}
	dp := ""
	for _, k := range []string{"dialerProxy", "dialer_proxy", "detour"} {
		if v, ok := settingsMap[k].(string); ok && strings.TrimSpace(v) != "" && dp == "" {
			dp = strings.TrimSpace(v)
		}
		delete(settingsMap, k)
	}
	if dp != "" {
		so["dialerProxy"] = dp
	}
	if iface, ok := settingsMap["interface"].(string); ok && iface != "" {
		so["interface"] = iface
		delete(settingsMap, "interface")
	} else {
		delete(settingsMap, "interface")
	}
	if mptcp, ok := settingsMap["tcpMptcp"].(bool); ok {
		if mptcp {
			so["tcpMptcp"] = true
		}
		delete(settingsMap, "tcpMptcp")
	}
	if strings.ToLower(proto) != "freedom" && strings.ToLower(proto) != "direct" {
		if ds, ok := settingsMap["domainStrategy"].(string); ok && ds != "" {
			so["domainStrategy"] = ds
		}
		delete(settingsMap, "domainStrategy")
	}
	if len(so) == 0 {
		return nil
	}
	return so
}

func normalizeRoutingOutbound(proto string, settingsMap, streamSettingsMap map[string]interface{}, coreVersion string) (string, map[string]interface{}, map[string]interface{}) {
	pLower := strings.ToLower(strings.TrimSpace(proto))
	switch pLower {
	case "direct":
		pLower = "freedom"
	case "block":
		pLower = "blackhole"
	case "socks5":
		pLower = "socks"
	case "ss":
		pLower = "shadowsocks"
	case "wg", "warp":
		pLower = "wireguard"
	}

	if pLower == "hysteria2" || pLower == "hysteria" {
		if streamSettingsMap == nil {
			streamSettingsMap = map[string]interface{}{"network": "hysteria", "security": "tls"}
		}
		if netVal, _ := streamSettingsMap["network"].(string); netVal == "" || netVal == "quic" {
			streamSettingsMap["network"] = "hysteria"
		}
		hs, _ := streamSettingsMap["hysteriaSettings"].(map[string]interface{})
		if hs == nil {
			hs = map[string]interface{}{}
		}
		if _, hasVer := hs["version"]; !hasVer {
			hs["version"] = 2
		}

		// Convert flat DB/panel hysteria2 keys into Xray 26 hysteria format if present
		addr, _ := settingsMap["address"].(string)
		if addr == "" {
			addr, _ = settingsMap["server"].(string)
		}
		auth := ""
		if a, ok := settingsMap["auth"].(string); ok && a != "" {
			auth = a
		} else if pwd, ok := settingsMap["password"].(string); ok && pwd != "" {
			auth = pwd
		}
		if _, hasAuth := hs["auth"]; !hasAuth && auth != "" {
			hs["auth"] = auth
		}
		streamSettingsMap["hysteriaSettings"] = hs

		brutalUp, _ := settingsMap["brutalUp"].(string)
		brutalDown, _ := settingsMap["brutalDown"].(string)
		if brutalUp == "" {
			if upM, ok := settingsMap["up_mbps"]; ok && upM != nil {
				brutalUp = common.FormatBrutalBandwidth(fmt.Sprintf("%v", upM))
			}
		} else {
			brutalUp = common.FormatBrutalBandwidth(brutalUp)
		}
		if brutalDown == "" {
			if downM, ok := settingsMap["down_mbps"]; ok && downM != nil {
				brutalDown = common.FormatBrutalBandwidth(fmt.Sprintf("%v", downM))
			}
		} else {
			brutalDown = common.FormatBrutalBandwidth(brutalDown)
		}

		obfsType, _ := settingsMap["obfs_type"].(string)
		obfsPass, _ := settingsMap["obfs_password"].(string)
		if obfsPass == "" {
			if obfsObj, ok := settingsMap["obfs"].(map[string]interface{}); ok {
				obfsType, _ = obfsObj["type"].(string)
				obfsPass, _ = obfsObj["password"].(string)
			}
		}
		portHopping, _ := settingsMap["port_hopping"].(string)
		if portHopping == "" {
			portHopping, _ = settingsMap["portHopping"].(string)
		}

		var udpMasks []interface{}
		if obfsPass != "" && (obfsType == "" || strings.EqualFold(obfsType, "salamander")) {
			udpMasks = append(udpMasks, map[string]interface{}{
				"type":     "salamander",
				"settings": map[string]interface{}{"password": obfsPass},
			})
		}
		if common.SupportsXrayUdpHop(coreVersion) && portHopping != "" {
			udpMasks = append(udpMasks, map[string]interface{}{
				"type":     "udphop",
				"settings": map[string]interface{}{"mode": "intervalremote", "ports": portHopping, "interval": 30},
			})
		}

		if len(udpMasks) > 0 || brutalUp != "" || brutalDown != "" {
			fm, _ := streamSettingsMap["finalmask"].(map[string]interface{})
			if fm == nil {
				fm = map[string]interface{}{}
			}
			if len(udpMasks) > 0 {
				if _, exists := fm["udp"]; !exists {
					fm["udp"] = udpMasks
				}
			}
			if brutalUp != "" || brutalDown != "" {
				qp, _ := fm["quicParams"].(map[string]interface{})
				if qp == nil {
					qp = map[string]interface{}{}
				}
				if brutalUp != "" {
					qp["brutalUp"] = brutalUp
				}
				if brutalDown != "" {
					qp["brutalDown"] = brutalDown
				}
				fm["quicParams"] = qp
			}
			streamSettingsMap["finalmask"] = fm
		}

		cleanSettings := map[string]interface{}{"version": 2}
		if addr != "" {
			cleanSettings["address"] = addr
		}
		if p, exists := settingsMap["port"]; exists && p != nil {
			if ps, ok := p.(string); ok {
				if pi, err := strconv.Atoi(strings.Split(ps, "-")[0]); err == nil && pi > 0 {
					cleanSettings["port"] = pi
				}
			} else {
				cleanSettings["port"] = p
			}
		}
		return "hysteria", cleanSettings, streamSettingsMap
	}

	if pLower == "blackhole" {
		if rt, ok := settingsMap["responseType"].(string); ok && rt != "" {
			settingsMap["response"] = map[string]interface{}{"type": rt}
		}
		delete(settingsMap, "responseType")
		return "blackhole", settingsMap, streamSettingsMap
	}

	if pLower == "masque" {
		if streamSettingsMap == nil {
			streamSettingsMap = map[string]interface{}{}
		}
		streamSettingsMap["network"] = "masque"
		if sec, _ := streamSettingsMap["security"].(string); sec == "" {
			streamSettingsMap["security"] = "tls"
		}
		return "masque", settingsMap, streamSettingsMap
	}

	protoOut, normSettings := normalizeOutboundSettings(pLower, settingsMap, coreVersion)
	return protoOut, normSettings, streamSettingsMap
}

// normalizeRoutingSockopt normalizes detour/dialer_proxy aliases on streamSettings and sockopt into Xray's sockopt.dialerProxy.
func normalizeRoutingSockopt(streamSettingsMap map[string]interface{}) {
	if streamSettingsMap == nil {
		return
	}
	streamDetour := ""
	for _, k := range []string{"detour", "dialerProxy", "dialer_proxy"} {
		if v, ok := streamSettingsMap[k].(string); ok && strings.TrimSpace(v) != "" && streamDetour == "" {
			streamDetour = strings.TrimSpace(v)
		}
		delete(streamSettingsMap, k)
	}
	so, hasSO := streamSettingsMap["sockopt"].(map[string]interface{})
	if streamDetour == "" && !hasSO {
		return
	}
	if so == nil {
		so = map[string]interface{}{}
	}
	for _, k := range []string{"dialerProxy", "dialer_proxy", "detour"} {
		if v, ok := so[k].(string); ok && strings.TrimSpace(v) != "" {
			if cur, _ := so["dialerProxy"].(string); strings.TrimSpace(cur) == "" {
				so["dialerProxy"] = strings.TrimSpace(v)
			}
		}
		if k != "dialerProxy" {
			delete(so, k)
		}
	}
	if cur, _ := so["dialerProxy"].(string); strings.TrimSpace(cur) == "" && streamDetour != "" {
		so["dialerProxy"] = streamDetour
	}
	if len(so) > 0 {
		streamSettingsMap["sockopt"] = so
	} else {
		delete(streamSettingsMap, "sockopt")
	}
}

func normalizeRoutingStreamSettings(streamSettingsMap map[string]interface{}) {
	if netVal, _ := streamSettingsMap["network"].(string); netVal == "kcp" {
		streamSettingsMap["network"] = "mkcp"
	} else if netVal == "h2" {
		streamSettingsMap["network"] = "xhttp"
	}
	if ts, ok := streamSettingsMap["tlsSettings"].(map[string]interface{}); ok && ts != nil {
		delete(ts, "allowInsecure")
		if rawALPN, ok := ts["alpn"].(string); ok {
			if parts := common.ToStringSlice(rawALPN); len(parts) > 0 {
				ts["alpn"] = parts
			} else {
				delete(ts, "alpn")
			}
		}
		if rawCurves, ok := ts["curves"].(string); ok {
			if parts := common.ToStringSlice(rawCurves); len(parts) > 0 {
				ts["curves"] = parts
			} else {
				delete(ts, "curves")
			}
		}
	}
}

func normalizeOutboundSettings(proto string, settingsMap map[string]interface{}, coreVersion string) (string, map[string]interface{}) {
	if proto == "hysteria2" || proto == "hysteria" {
		if v, ok := settingsMap["version"]; !ok || v == nil || v == 0 || v == float64(0) {
			settingsMap["version"] = 2
		}
		return "hysteria", settingsMap
	}
	if common.SupportsXrayFlatOutbounds(coreVersion) {
		settingsMap = common.FlattenLegacyXrayOutboundSettings(proto, settingsMap)
		if proto == "socks" {
			if addr, _ := settingsMap["address"].(string); addr == "" {
				settingsMap["address"] = "127.0.0.1"
			}
			if _, hasPort := settingsMap["port"]; !hasPort {
				settingsMap["port"] = 10808
			}
		}
		return proto, settingsMap
	}
	if proto == "socks" {
		if _, ok := settingsMap["servers"]; !ok {
			addr, _ := settingsMap["address"].(string)
			if addr == "" {
				addr = "127.0.0.1"
			}
			port := 10808
			if p, ok := settingsMap["port"].(float64); ok && p > 0 {
				port = int(p)
			} else if p, ok := settingsMap["port"].(int); ok && p > 0 {
				port = p
			}
			settingsMap = map[string]interface{}{
				"servers": []map[string]interface{}{{"address": addr, "port": port}},
			}
		}
	}
	return proto, settingsMap
}

func normalizeVlessOrVmessUsers(proto string, settingsMap, streamSettingsMap map[string]interface{}, coreVersion string) {
	if proto != "vless" && proto != "vmess" {
		return
	}
	secVal := ""
	if streamSettingsMap != nil {
		secVal, _ = streamSettingsMap["security"].(string)
	}
	if common.SupportsXrayFlatOutbounds(coreVersion) {
		if proto == "vless" {
			if enc, ok := settingsMap["encryption"].(string); !ok || enc == "" {
				settingsMap["encryption"] = "none"
			}
			if secVal != "tls" && secVal != "reality" {
				delete(settingsMap, "flow")
			}
		} else if sec, ok := settingsMap["security"].(string); !ok || sec == "" {
			settingsMap["security"] = "auto"
		}
		if _, hasID := settingsMap["id"]; !hasID {
			settingsMap["id"] = "00000000-0000-0000-0000-000000000000"
		}
		return
	}
	vnextList, ok := settingsMap["vnext"].([]interface{})
	if !ok {
		return
	}
	for _, vn := range vnextList {
		vnMap, ok := vn.(map[string]interface{})
		if !ok {
			continue
		}
		users, ok := vnMap["users"].([]interface{})
		if !ok || len(users) == 0 {
			if proto == "vless" {
				vnMap["users"] = []map[string]interface{}{{"id": "00000000-0000-0000-0000-000000000000", "encryption": "none"}}
			} else {
				vnMap["users"] = []map[string]interface{}{{"id": "00000000-0000-0000-0000-000000000000", "security": "auto"}}
			}
			continue
		}
		for _, u := range users {
			uMap, ok := u.(map[string]interface{})
			if !ok {
				continue
			}
			if proto == "vless" {
				if enc, ok := uMap["encryption"].(string); !ok || enc == "" {
					uMap["encryption"] = "none"
				}
				if secVal != "tls" && secVal != "reality" {
					delete(uMap, "flow")
				}
			} else if sec, ok := uMap["security"].(string); !ok || sec == "" {
				uMap["security"] = "auto"
			}
		}
	}
}
