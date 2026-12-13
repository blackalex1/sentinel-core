package adapter

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func toHysteriaInboundSpec(ib PanelInboundRecord, settings PanelSettings, adminPort int) ast.ServerInboundSpec {
	ss := inboundStreamMap(ib)
	ho := parseJSONOrMap(ss["hysteria"])
	certMode := strings.ToLower(strVal(ho["certMode"]))
	if certMode == "" {
		certMode = "self"
	}
	certPath := strVal(ho["certPath"])
	keyPath := strVal(ho["keyPath"])
	if certMode == "self" && (certPath == "" || keyPath == "") {
		certPath = settings.HysteriaCertPath
		keyPath = settings.HysteriaKeyPath
	}
	if certMode == "acme" {
		certPath = ""
		keyPath = ""
	}

	panelProto := "http"
	if settings.UseHTTPS {
		panelProto = "https"
	}
	panelPort := settings.PanelPort
	if panelPort <= 0 {
		panelPort = 2053
	}
	authURL := fmt.Sprintf("%s://127.0.0.1:%d/api/hysteria/auth?secret=%s", panelProto, panelPort, settings.HysteriaInternalSecret)

	rawMasqType, hasMasqType := ho["masqType"]
	masqType := strVal(rawMasqType)
	masqValue := strVal(ho["masqValue"])
	masqStatusCode := paramInt(ho, "masqStatusCode")

	if !hasMasqType || masqType == "" {
		decoyType := strings.TrimSpace(settings.DecoyType)
		if decoyType == "" {
			decoyType = "none"
		}
		switch decoyType {
		case "drop":
			masqType = "status"
			masqStatusCode = 444
		case "proxy":
			if strings.TrimSpace(settings.DecoyValue) != "" {
				masqType = "proxy"
				masqValue = strings.TrimSpace(settings.DecoyValue)
			}
		case "none":
			masqType = "status"
			masqStatusCode = 404
		}
	}
	if masqType == "status" && masqStatusCode == 0 && masqValue != "" {
		if n, err := strconv.Atoi(masqValue); err == nil {
			masqStatusCode = n
		}
	}

	obfsPassword := strVal(ho["obfsPassword"])
	rawObfsType := strVal(ho["obfsType"])
	obfsType := ""
	switch {
	case strings.EqualFold(rawObfsType, "none"):
		obfsType = "none"
	case rawObfsType != "":
		obfsType = rawObfsType
	case obfsPassword != "":
		obfsType = "salamander"
	}

	socksPort := 0
	socksUser := ""
	socksPass := ""
	if paramBool(ho, "routingViaXray") || paramBool(ss, "routing_via_xray") {
		socksPort = 20000 + ib.ID
		socksUser = strVal(ho["socksUsername"])
		socksPass = strVal(ho["socksPassword"])
	}

	upStr := formatMbpsValue(strVal(ho["upMbps"]))
	downStr := formatMbpsValue(strVal(ho["downMbps"]))

	var clients []ast.ServerInboundClient
	for _, c := range ib.Clients {
		if !isEnabledFlag(c.Enable, true) {
			continue
		}
		pwd := c.Password
		if pwd == "" {
			pwd = c.ClientUUIDOrPwd
		}
		if pwd == "" {
			pwd = strVal(c.ID)
		}
		clients = append(clients, ast.ServerInboundClient{
			Email:    c.Email,
			Password: pwd,
			ID:       pwd,
			UUID:     pwd,
		})
	}

	var masqHeaders map[string]string
	if mh := parseJSONOrMap(ho["masqHeaders"]); len(mh) > 0 {
		masqHeaders = make(map[string]string, len(mh))
		for k, v := range mh {
			masqHeaders[k] = strVal(v)
		}
	}

	var quicSpec *ast.HysteriaQUICSpec
	if qm := parseJSONOrMap(ho["quic"]); len(qm) > 0 {
		if qb, err := json.Marshal(qm); err == nil {
			var q ast.HysteriaQUICSpec
			if json.Unmarshal(qb, &q) == nil {
				quicSpec = &q
			}
		}
	}

	masqRewrite := true
	if _, has := ho["masqRewriteHost"]; has {
		masqRewrite = paramBool(ho, "masqRewriteHost")
	}

	if adminPort <= 0 {
		adminPort = ib.AdminPort
	}
	if adminPort <= 0 {
		adminPort = 10100 + ((ib.ID*97 + ib.Port) % 40000)
	}

	tag := ib.Tag
	if tag == "" {
		tag = fmt.Sprintf("inbound-%d", ib.ID)
	}

	return ast.ServerInboundSpec{
		Tag:                   tag,
		Protocol:              "hysteria2",
		Port:                  ib.Port,
		CertMode:              certMode,
		CertPath:              certPath,
		KeyPath:               keyPath,
		SNI:                   strVal(ho["sni"]),
		SNIGuard:              strVal(ho["sniGuard"]),
		ClientCA:              strVal(ho["clientCA"]),
		ECHKeyPath:            strVal(ho["echKeyPath"]),
		ECHConfigList:         strVal(ho["echConfigList"]),
		AuthURL:               authURL,
		AdminPort:             adminPort,
		TrafficStatsSecret:    strVal(ho["trafficStatsSecret"]),
		PortHop:               strVal(ho["hop"]),
		ObfsType:              obfsType,
		ObfsPassword:          obfsPassword,
		IgnoreClientBandwidth: paramBool(ho, "ignoreClientBandwidth"),
		BandwidthUp:           upStr,
		BandwidthDown:         downStr,
		DisableUDP:            paramBool(ho, "disableUDP"),
		UDPIdleTimeout:        strVal(ho["udpIdleTimeout"]),
		SpeedTest:             paramBool(ho, "speedTest"),
		MasqType:              masqType,
		MasqValue:             masqValue,
		MasqStatusCode:        masqStatusCode,
		MasqHeaders:           masqHeaders,
		MasqRewriteHost:       masqRewrite,
		MasqInsecure:          paramBool(ho, "masqInsecure"),
		MasqListenHTTP:        strVal(ho["masqListenHTTP"]),
		MasqListenHTTPS:       strVal(ho["masqListenHTTPS"]),
		MasqForceHTTPS:        paramBool(ho, "masqForceHTTPS"),
		SocksPort:             socksPort,
		SocksUsername:         socksUser,
		SocksPassword:         socksPass,
		QUIC:                  quicSpec,
		StreamSettings:        ss,
		Clients:               clients,
	}
}

func compileSnapshotInbounds(snap PanelSnapshot, coreNorm string) ([]string, []ast.ServerInboundSpec, map[string]string) {
	var standardInboundTags []string
	var serverInbounds []ast.ServerInboundSpec
	hyBridgeTagMap := make(map[string]string)
	for _, ib := range snap.Inbounds {
		if !isEnabledFlag(ib.Enable, true) {
			continue
		}
		ibProto := strings.ToLower(strings.TrimSpace(ib.Protocol))
		ibTag := ib.Tag
		if ibTag == "" {
			ibTag = fmt.Sprintf("inbound-%d", ib.ID)
		}
		if ibProto != "hysteria2" {
			standardInboundTags = append(standardInboundTags, ibTag)
		}

		ibCore := DetectInboundCore(ibProto, ib.Core)
		if coreNorm == string(ast.CoreXray) {
			if ibCore == "singbox" {
				continue
			}
			if ibProto == "hysteria2" {
				bridges := buildActiveHysteriaSocksBridgesSpec([]PanelInboundRecord{ib})
				for _, br := range bridges {
					hyBridgeTagMap[ibTag] = br.Tag
				}
				serverInbounds = append(serverInbounds, bridges...)
				continue
			}
		} else if coreNorm == string(ast.CoreSingBox) {
			if ibCore == "xray" || ibCore == "hysteria" {
				continue
			}
		}

		st := parseJSONOrMap(ib.Settings)
		ss := inboundStreamMap(ib)
		sn := parseJSONOrMap(ib.Sniffing)

		var certPath, keyPath string
		if ibProto == "hysteria2" && coreNorm == string(ast.CoreSingBox) {
			hy := parseJSONOrMap(ss["hysteria"])
			cm := strings.ToLower(strVal(hy["certMode"]))
			if cm == "" {
				cm = "self"
			}
			if cm == "self" && (strVal(hy["certPath"]) == "" || strVal(hy["keyPath"]) == "") {
				certPath = snap.Settings.HysteriaCertPath
				keyPath = snap.Settings.HysteriaKeyPath
			}
		}

		if ibProto == "vless" {
			dec := strVal(st["decryption"])
			if !strings.HasPrefix(dec, "mlkem768x25519plus.") {
				st["decryption"] = "none"
			}
			delete(st, "encryption")
		}

		decStr := strings.ToLower(strings.TrimSpace(strVal(st["decryption"])))
		hasVlessDecryption := ibProto == "vless" && decStr != "" && decStr != "none"
		var fallbacks []map[string]interface{}
		if hasVlessDecryption {
			delete(st, "fallbacks")
		} else if rawFBs, ok := st["fallbacks"].([]interface{}); ok && len(rawFBs) > 0 {
			for _, item := range rawFBs {
				if fm, ok := item.(map[string]interface{}); ok {
					fallbacks = append(fallbacks, fm)
				}
			}
		} else if ibProto == "vless" && strings.EqualFold(strVal(ss["security"]), "tls") {
			if strings.TrimSpace(snap.Settings.DecoyType) != "" {
				pPort := snap.Settings.PanelPort
				if pPort <= 0 {
					pPort = 8000
				}
				fb := map[string]interface{}{"dest": pPort}
				st["fallbacks"] = []interface{}{fb}
				fallbacks = append(fallbacks, fb)
			}
		}

		clientList, clientMaps := normalizeInboundClients(ib, st)
		if len(clientList) > 0 {
			st["clients"] = clientMaps
			if ibProto == "shadowsocks" {
				if ssPwd := clientList[0].Password; ssPwd != "" {
					st["password"] = ssPwd
				}
				if coreNorm == string(ast.CoreXray) && !strings.HasPrefix(strings.ToLower(strVal(st["method"])), "2022-blake3-aes-") {
					delete(st, "clients")
				}
			}
		}

		serverInbounds = append(serverInbounds, ast.ServerInboundSpec{
			Tag:            ibTag,
			Port:           ib.Port,
			Protocol:       ib.Protocol,
			ListenAddress:  ib.ListenAddress,
			CertPath:       certPath,
			KeyPath:        keyPath,
			Fallbacks:      fallbacks,
			Clients:        clientList,
			RawSettings:    st,
			StreamSettings: ss,
			Sniffing:       sn,
		})
	}
	return standardInboundTags, serverInbounds, hyBridgeTagMap
}

func normalizeInboundClients(ib PanelInboundRecord, st map[string]interface{}) ([]ast.ServerInboundClient, []interface{}) {
	rawClientsMap := map[string]map[string]interface{}{}
	if rcList, ok := st["clients"].([]interface{}); ok {
		for _, item := range rcList {
			if rc, ok := item.(map[string]interface{}); ok {
				if em := strVal(rc["email"]); em != "" {
					rawClientsMap[em] = rc
				}
				if idv := strVal(rc["id"]); idv != "" {
					rawClientsMap[idv] = rc
				}
			}
		}
	}

	var clientList []ast.ServerInboundClient
	var clientMaps []interface{}
	for _, c := range ib.Clients {
		if !isEnabledFlag(c.Enable, true) {
			continue
		}
		uid := c.ClientUUIDOrPwd
		if uid == "" {
			uid = c.Password
		}
		if uid == "" {
			uid = strVal(c.ID)
		}
		pwd := c.Password
		if pwd == "" {
			pwd = uid
		}
		rc := rawClientsMap[c.Email]
		if rc == nil {
			rc = rawClientsMap[uid]
		}
		flow := c.Flow
		if flow == "" && rc != nil {
			flow = strVal(rc["flow"])
		}
		if flow == "" {
			flow = strVal(st["flow"])
		}
		allowedIPs := parseALPNList(c.AllowedIPs)
		if len(allowedIPs) == 0 && rc != nil {
			if rawAllowed := rc["allowed_ips"]; rawAllowed != nil {
				allowedIPs = parseALPNList(rawAllowed)
			} else if rawAllowed := rc["allowedIPs"]; rawAllowed != nil {
				allowedIPs = parseALPNList(rawAllowed)
			}
		}
		entry := ast.ServerInboundClient{
			ID:         uid,
			UUID:       uid,
			Password:   pwd,
			Email:      c.Email,
			Flow:       flow,
			AllowedIPs: allowedIPs,
		}
		entryMap := map[string]interface{}{
			"id":       uid,
			"uuid":     uid,
			"password": pwd,
			"email":    c.Email,
			"enable":   true,
		}
		if len(allowedIPs) > 0 {
			entryMap["allowed_ips"] = allowedIPs
			entryMap["allowedIPs"] = allowedIPs
		}
		if flow != "" {
			entryMap["flow"] = flow
		}
		if rc != nil {
			if rc["alterId"] != nil {
				aid := paramInt(rc, "alterId")
				entry.AlterID = aid
				entryMap["alterId"] = aid
			}
			if sec := strVal(rc["security"]); sec != "" {
				entry.Security = sec
				entryMap["security"] = sec
			}
			if psk := strVal(rc["preSharedKey"]); psk != "" {
				entry.PreSharedKey = psk
				entryMap["pre_shared_key"] = psk
			} else if psk := strVal(rc["pre_shared_key"]); psk != "" {
				entry.PreSharedKey = psk
				entryMap["pre_shared_key"] = psk
			} else if psk := strVal(rc["preshared_key"]); psk != "" {
				entry.PreSharedKey = psk
				entryMap["pre_shared_key"] = psk
			}
			if ka := paramInt(rc, "keepAlive", "keep_alive", "persistent_keepalive"); ka > 0 {
				entry.KeepAlive = ka
				entryMap["persistent_keepalive_interval"] = ka
			}
		}
		clientList = append(clientList, entry)
		clientMaps = append(clientMaps, entryMap)
	}
	return clientList, clientMaps
}
