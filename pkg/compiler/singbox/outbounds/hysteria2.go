package outbounds

import (
	"net"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	shared "github.com/blackalex1/sentinel-core/pkg/common"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func applyHysteriaPorts(out map[string]interface{}, portHopping string, fallbackPort int, hopInterval string, extra map[string]interface{}) {
	trimmedHop := strings.TrimSpace(portHopping)
	if trimmedHop != "" {
		if strings.ContainsAny(trimmedHop, "-,:") {
			parts := strings.Split(trimmedHop, ",")
			var ports []string
			for _, p := range parts {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					// Normalize 40000-50000 into 40000:50000
					ports = append(ports, strings.ReplaceAll(trimmed, "-", ":"))
				}
			}
			if len(ports) > 0 {
				out["server_ports"] = ports
				resolvedInterval := strings.TrimSpace(hopInterval)
				if resolvedInterval == "" && extra != nil {
					resolvedInterval = common.FirstMapStr(extra, "hop_interval", "hopInterval", "hop-interval")
				}
				if normInterval := common.ParseDurationField(resolvedInterval); normInterval != "" {
					resolvedInterval = normInterval
				}
				if resolvedInterval == "" {
					resolvedInterval = "300s"
				}
				out["hop_interval"] = resolvedInterval
				return
			}
		} else if pInt := common.ParseIntValue(trimmedHop); pInt > 0 {
			out["server_port"] = pInt
			return
		}
	}
	if fallbackPort <= 0 {
		fallbackPort = 443
	}
	out["server_port"] = fallbackPort
}

// buildHysteria2Outbound compiles an ast.ServerProfile into a Sing-box Hysteria 2 outbound object.
func buildHysteria2Outbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	authPass := node.Password
	if node.Username != "" && node.Password != "" {
		authPass = node.Username + ":" + node.Password
	} else if node.Password == "" && node.Username != "" {
		authPass = node.Username
	}

	out := map[string]interface{}{
		"type":   "hysteria2",
		"tag":    tag,
		"server": node.Address,
	}
	if authPass != "" {
		out["password"] = authPass
	}

	applyHysteriaPorts(out, node.PortHopping, node.Port, node.HopInterval, node.Extra)

	bwUp := strings.TrimSpace(node.BandwidthUp)
	if bwUp == "" {
		bwUp = strings.TrimSpace(node.QuicBrutalUp)
	}
	if up := common.ParseBandwidth(bwUp); up > 0 {
		out["up_mbps"] = up
	}

	bwDown := strings.TrimSpace(node.BandwidthDown)
	if bwDown == "" {
		bwDown = strings.TrimSpace(node.QuicBrutalDown)
	}
	if down := common.ParseBandwidth(bwDown); down > 0 {
		out["down_mbps"] = down
	}

	if node.ObfsPassword != "" && !strings.EqualFold(node.ObfsType, "none") {
		obfsType := strings.TrimSpace(node.ObfsType)
		if obfsType == "" {
			obfsType = "salamander"
		}
		out["obfs"] = map[string]interface{}{
			"type":     obfsType,
			"password": node.ObfsPassword,
		}
	}

	if node.HopIntervalMax != "" {
		out["hop_interval_max"] = node.HopIntervalMax
	}
	if node.BBRProfile != "" {
		out["bbr_profile"] = node.BBRProfile
	}
	if node.BrutalDebug {
		out["brutal_debug"] = true
	}
	if node.DisableChromeParrot {
		out["disable_chrome_parrot"] = true
	}
	if node.QUICMaxIdleTimeout != "" {
		out["idle_timeout"] = node.QUICMaxIdleTimeout
	}
	if node.QUICKeepAlivePeriod != "" {
		out["keep_alive_period"] = node.QUICKeepAlivePeriod
	}
	if node.QUICInitStreamReceiveWindow > 0 {
		out["stream_receive_window"] = node.QUICInitStreamReceiveWindow
	}
	if node.QUICInitConnReceiveWindow > 0 {
		out["connection_receive_window"] = node.QUICInitConnReceiveWindow
	}
	if node.DisablePathMTUDiscovery {
		out["disable_path_mtu_discovery"] = true
	}
	if node.Extra != nil {
		if hm := common.FirstMapStr(node.Extra, "hop_interval_max", "hopIntervalMax"); hm != "" {
			out["hop_interval_max"] = hm
		}
		if bp := common.FirstMapStr(node.Extra, "bbr_profile", "bbrProfile"); bp != "" {
			out["bbr_profile"] = bp
		}
		if bd, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "brutal_debug", "brutalDebug")); ok && bd {
			out["brutal_debug"] = true
		}
		if dcp, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "disable_chrome_parrot", "disableChromeParrot")); ok && dcp {
			out["disable_chrome_parrot"] = true
		}
		if realm := common.ParseMapOrJSON(node.Extra["realm"]); len(realm) > 0 {
			out["realm"] = realm
		}
		if mcs := common.ParseIntValue(common.FirstMapVal(node.Extra, "max_concurrent_streams", "maxConcurrentStreams")); mcs > 0 {
			out["max_concurrent_streams"] = mcs
		}
		if ips := common.ParseIntValue(common.FirstMapVal(node.Extra, "initial_packet_size", "initialPacketSize")); ips > 0 {
			out["initial_packet_size"] = ips
		}
	}

	// Hysteria 2 always uses TLS (never REALITY or uTLS in sing-box)
	tlsNode := *node
	tlsNode.Security = ast.SecurityTLS
	tlsNode.PublicKey = ""
	tlsNode.ShortID = ""
	tlsNode.SpiderX = ""
	tlsNode.Mldsa65Verify = ""
	tlsMap := buildTLS(&tlsNode)
	if tlsMap == nil {
		tlsMap = map[string]interface{}{"enabled": true}
	}
	delete(tlsMap, "utls")
	delete(tlsMap, "reality")
	if _, hasSN := tlsMap["server_name"]; !hasSN && !node.DisableSNI && node.Address != "" && net.ParseIP(node.Address) == nil {
		tlsMap["server_name"] = node.Address
	}
	out["tls"] = tlsMap

	applyDialerOptions(out, node)
	return out, nil
}

// compileRawHysteria2Outbound normalizes raw DB/panel dictionaries into an ast.ServerProfile and delegates to buildHysteria2Outbound.
func compileRawHysteria2Outbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoHysteria2,
		Port:     443,
		Security: ast.SecurityTLS,
	}

	var hySet, fmMap map[string]interface{}
	if tsMap != nil {
		hySet = common.ParseMapOrJSON(common.FirstMapVal(tsMap, "hysteriaSettings", "hysteria"))
		fmMap = common.ParseMapOrJSON(tsMap["finalmask"])
	}

	var portRaw interface{}
	if sMap != nil {
		node.Address = common.FirstMapStr(sMap, "server", "address", "host")
		portRaw = common.FirstMapVal(sMap, "port", "server_port")
		node.Username = common.FirstMapStr(sMap, "username", "user")
		node.Password = common.FirstMapStr(sMap, "password", "auth", "auth_str", "auth_password", "uuid")

		extractFromVnextOrServers(sMap, &node.Address, &portRaw, &node.Username, &node.Password)

		node.PortHopping = extractRawPortSpec(sMap, "port_hopping", "portHopping", "server_ports", "serverPorts", "hop", "ports", "mport")
		node.HopInterval = common.ParseDurationField(common.FirstMapVal(sMap, "hop_interval", "hopInterval", "hop-interval"))
		node.HopIntervalMax = common.ParseDurationField(common.FirstMapVal(sMap, "hop_interval_max", "hopIntervalMax"))
		node.BBRProfile = common.FirstMapStr(sMap, "bbr_profile", "bbrProfile")
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "brutal_debug", "brutalDebug")); ok && b {
			node.BrutalDebug = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "disable_chrome_parrot", "disableChromeParrot")); ok && b {
			node.DisableChromeParrot = true
		}
		node.QUICMaxIdleTimeout = common.ParseDurationField(common.FirstMapVal(sMap, "idle_timeout", "idleTimeout", "quic_max_idle_timeout", "quicMaxIdleTimeout"))
		node.QUICKeepAlivePeriod = common.ParseDurationField(common.FirstMapVal(sMap, "keep_alive_period", "keepAlivePeriod", "quic_keep_alive_period", "quicKeepAlivePeriod"))
		if sw := common.ParseIntValue(common.FirstMapVal(sMap, "stream_receive_window", "streamReceiveWindow", "quic_init_stream_receive_window", "quicInitStreamReceiveWindow")); sw > 0 {
			node.QUICInitStreamReceiveWindow = uint64(sw)
		}
		if cw := common.ParseIntValue(common.FirstMapVal(sMap, "connection_receive_window", "connectionReceiveWindow", "quic_init_conn_receive_window", "quicInitConnReceiveWindow")); cw > 0 {
			node.QUICInitConnReceiveWindow = uint64(cw)
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(sMap, "disable_path_mtu_discovery", "disablePathMtuDiscovery")); ok && b {
			node.DisablePathMTUDiscovery = true
		}
		for _, k := range []string{"realm", "max_concurrent_streams", "maxConcurrentStreams", "initial_packet_size", "initialPacketSize"} {
			if v, ok := sMap[k]; ok && v != nil {
				if node.Extra == nil {
					node.Extra = map[string]interface{}{}
				}
				node.Extra[k] = v
			}
		}
	}

	if len(hySet) > 0 {
		if node.Username == "" {
			node.Username = common.FirstMapStr(hySet, "username", "user")
		}
		if node.Password == "" {
			node.Password = common.FirstMapStr(hySet, "auth", "password")
		}
		if node.PortHopping == "" {
			node.PortHopping = extractRawPortSpec(hySet, "hop", "port_hopping", "portHopping", "ports", "mport")
		}
		if node.HopInterval == "" {
			node.HopInterval = common.ParseDurationField(common.FirstMapVal(hySet, "hop_interval", "hopInterval", "hop-interval"))
		}
		if !node.DisablePathMTUDiscovery {
			if b, ok := common.ParseBoolValue(common.FirstMapVal(hySet, "disable_path_mtu_discovery", "disablePathMtuDiscovery")); ok && b {
				node.DisablePathMTUDiscovery = true
			}
		}
	}

	if node.Password == "" && tsMap != nil {
		node.Password = common.FirstMapStr(tsMap, "password", "auth")
	}

	var fmObfsType, fmObfsPwd, fmPorts, fmInterval string
	var fmQP map[string]interface{}
	if len(fmMap) > 0 {
		fmQP = common.ParseMapOrJSON(fmMap["quicParams"])
		for _, mask := range common.UnmarshalAnyMapSlice(fmMap["udp"]) {
			mType := strings.ToLower(strings.TrimSpace(common.FirstMapStr(mask, "type")))
			mSet := common.ParseMapOrJSON(mask["settings"])
			switch mType {
			case "salamander", "gecko":
				if fmObfsPwd == "" {
					if pwd := common.FirstMapStr(mSet, "password"); pwd != "" {
						fmObfsType = mType
						fmObfsPwd = pwd
					}
				}
			case "udphop":
				if fmPorts == "" {
					fmPorts = extractRawPortSpec(mSet, "ports")
				}
				if fmInterval == "" {
					fmInterval = common.ParseDurationField(mSet["interval"])
				}
			}
		}
	}
	if node.PortHopping == "" && fmPorts != "" {
		node.PortHopping = fmPorts
	}
	if node.HopInterval == "" && fmInterval != "" {
		node.HopInterval = fmInterval
	}

	applyRawPortToHysteriaNode(node, portRaw)

	if upMbps := extractRawHysteriaBandwidth(
		[]map[string]interface{}{sMap, hySet},
		[]string{"up_mbps", "upMbps", "bandwidth_up", "bandwidthUp", "up", "brutal_up", "brutalUp"},
		fmQP, "brutalUp", "brutal_up",
	); upMbps > 0 {
		node.BandwidthUp = strconv.Itoa(upMbps) + " mbps"
	}
	if downMbps := extractRawHysteriaBandwidth(
		[]map[string]interface{}{sMap, hySet},
		[]string{"down_mbps", "downMbps", "bandwidth_down", "bandwidthDown", "down", "brutal_down", "brutalDown"},
		fmQP, "brutalDown", "brutal_down",
	); downMbps > 0 {
		node.BandwidthDown = strconv.Itoa(downMbps) + " mbps"
	}

	obfsType, obfsPassword := extractRawHysteria2Obfs(sMap, hySet)
	if obfsPassword == "" && fmObfsPwd != "" && !strings.EqualFold(obfsType, "none") {
		if obfsType == "" {
			obfsType = fmObfsType
		}
		obfsPassword = fmObfsPwd
	}
	if obfsType != "" && !strings.EqualFold(obfsType, "none") {
		node.ObfsType = obfsType
	}
	if obfsPassword != "" && !strings.EqualFold(obfsType, "none") {
		node.ObfsPassword = obfsPassword
	}

	hydrateRawServerProfileTLS(node, sMap, tsMap)
	node.Security = ast.SecurityTLS
	applyRawDialerFieldsToNode(node, sMap, tsMap)

	out, _ := buildHysteria2Outbound(tag, node)
	return out
}

func extractRawPortSpec(m map[string]interface{}, keys ...string) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range keys {
		val, exists := m[k]
		if !exists || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			if tr := strings.TrimSpace(v); tr != "" {
				return tr
			}
		case []string, []interface{}:
			if list := common.ExtractStringList(v); len(list) > 0 {
				return strings.Join(list, ",")
			}
		}
	}
	return ""
}

func applyRawPortToHysteriaNode(node *ast.ServerProfile, portRaw interface{}) {
	if portRaw == nil {
		return
	}
	if pStr, ok := portRaw.(string); ok {
		trimmed := strings.TrimSpace(pStr)
		if trimmed == "" {
			return
		}
		if strings.ContainsAny(trimmed, "-,:") {
			if node.PortHopping == "" {
				node.PortHopping = trimmed
			}
			firstTok := strings.Split(strings.Split(strings.Split(trimmed, ",")[0], "-")[0], ":")[0]
			if p := common.ParseIntValue(firstTok); p > 0 {
				node.Port = p
			}
			return
		}
	}
	if p := common.ParseIntValue(portRaw); p > 0 {
		node.Port = p
	}
}

func extractRawHysteriaBandwidth(maps []map[string]interface{}, keys []string, qp map[string]interface{}, qpKeys ...string) int {
	for _, m := range maps {
		if len(m) == 0 {
			continue
		}
		for _, k := range keys {
			val, exists := m[k]
			if !exists || val == nil {
				continue
			}
			if bw := common.ParseBandwidth(shared.ToStr(val)); bw > 0 {
				return bw
			}
		}
	}
	if len(qp) > 0 {
		for _, k := range qpKeys {
			if val, exists := qp[k]; exists && val != nil {
				if bw := common.ParseBandwidth(shared.ToStr(val)); bw > 0 {
					return bw
				}
			}
		}
	}
	return 0
}

func extractRawHysteria2Obfs(sMap, hySet map[string]interface{}) (string, string) {
	var obfsType, obfsPassword string
	readObfs := func(m map[string]interface{}) {
		if len(m) == 0 {
			return
		}
		if obfsRaw, ok := m["obfs"]; ok && obfsRaw != nil {
			switch v := obfsRaw.(type) {
			case string:
				if obfsType == "" {
					obfsType = strings.TrimSpace(v)
				}
			case map[string]interface{}:
				if obfsType == "" {
					obfsType = strings.TrimSpace(common.FirstMapStr(v, "type"))
				}
				if obfsPassword == "" {
					obfsPassword = strings.TrimSpace(common.FirstMapStr(v, "password"))
				}
				for _, subKey := range []string{"salamander", "gecko"} {
					if sub := common.ParseMapOrJSON(v[subKey]); len(sub) > 0 {
						if obfsType == "" {
							obfsType = subKey
						}
						if obfsPassword == "" {
							obfsPassword = strings.TrimSpace(common.FirstMapStr(sub, "password"))
						}
					}
				}
			}
		}
		if obfsType == "" {
			obfsType = strings.TrimSpace(common.FirstMapStr(m, "obfs_type", "obfsType"))
		}
		if obfsPassword == "" {
			obfsPassword = strings.TrimSpace(common.FirstMapStr(m, "obfs_password", "obfsPassword", "obfs-password"))
		}
	}
	readObfs(sMap)
	readObfs(hySet)
	if strings.EqualFold(obfsType, "none") {
		return "", ""
	}
	return obfsType, obfsPassword
}

func extractFromVnextOrServers(sMap map[string]interface{}, server *string, portRaw *interface{}, username, password *string) {
	if vnextRaw, ok := sMap["vnext"].([]interface{}); ok && len(vnextRaw) > 0 {
		if firstVnext, ok := vnextRaw[0].(map[string]interface{}); ok {
			if *server == "" {
				*server, _ = firstVnext["address"].(string)
			}
			if *portRaw == nil {
				*portRaw = firstVnext["port"]
			}
			if usersRaw, ok := firstVnext["users"].([]interface{}); ok && len(usersRaw) > 0 {
				if firstUser, ok := usersRaw[0].(map[string]interface{}); ok {
					if *username == "" {
						*username = common.FirstMapStr(firstUser, "username", "user")
					}
					if *password == "" {
						*password = common.FirstMapStr(firstUser, "password", "id")
					}
				}
			}
		}
	}
	if serversRaw, ok := sMap["servers"].([]interface{}); ok && len(serversRaw) > 0 {
		if firstSrv, ok := serversRaw[0].(map[string]interface{}); ok {
			if *server == "" {
				*server = common.FirstMapStr(firstSrv, "address", "server")
			}
			if *portRaw == nil {
				*portRaw = common.FirstMapVal(firstSrv, "port", "server_port")
			}
			if *username == "" {
				*username = common.FirstMapStr(firstSrv, "username", "user")
			}
			if *password == "" {
				*password = common.FirstMapStr(firstSrv, "password", "auth")
			}
		}
	}
}
