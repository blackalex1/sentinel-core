package outbounds

import (
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildHysteria2Outbound compiles an ast.ServerProfile into a Sing-box Hysteria 2 outbound object.
func buildHysteria2Outbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	authPass := node.Password
	if node.Username != "" && node.Password != "" {
		authPass = node.Username + ":" + node.Password
	} else if node.Password == "" && node.Username != "" {
		authPass = node.Username
	}

	out := map[string]interface{}{
		"type":     "hysteria2",
		"tag":      tag,
		"server":   node.Address,
		"password": authPass,
	}

	if node.PortHopping != "" {
		if strings.Contains(node.PortHopping, "-") || strings.Contains(node.PortHopping, ",") || strings.Contains(node.PortHopping, ":") {
			parts := strings.Split(node.PortHopping, ",")
			var ports []string
			for _, p := range parts {
				trimmed := strings.TrimSpace(p)
				if trimmed != "" {
					// Normalize 40000-50000 into 40000:50000
					normalized := strings.ReplaceAll(trimmed, "-", ":")
					ports = append(ports, normalized)
				}
			}
			if len(ports) > 0 {
				out["server_ports"] = ports
				hopInterval := strings.TrimSpace(node.HopInterval)
				if hopInterval == "" && node.Extra != nil {
					if val, ok := node.Extra["hop_interval"].(string); ok && val != "" {
						hopInterval = val
					} else if val, ok := node.Extra["hopInterval"].(string); ok && val != "" {
						hopInterval = val
					}
				}
				if hopInterval == "" {
					hopInterval = "300s"
				}
				out["hop_interval"] = hopInterval
			}
		} else {
			var pInt int
			for _, c := range strings.TrimSpace(node.PortHopping) {
				if c >= '0' && c <= '9' {
					pInt = pInt*10 + int(c-'0')
				}
			}
			if pInt > 0 {
				out["server_port"] = pInt
			} else {
				out["server_port"] = node.Port
			}
		}
	} else {
		out["server_port"] = node.Port
	}

	if node.BandwidthUp != "" {
		out["up_mbps"] = common.ParseBandwidth(node.BandwidthUp)
	}
	if node.BandwidthDown != "" {
		out["down_mbps"] = common.ParseBandwidth(node.BandwidthDown)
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

	// TLS Settings (QUIC/UDP protocols like Hysteria 2 do NOT support uTLS in sing-box)
	tlsMap := buildTLS(node)
	if tlsMap != nil {
		delete(tlsMap, "utls")
		out["tls"] = tlsMap
	} else {
		// Hysteria 2 always requires TLS enabled in sing-box
		tlsMap = map[string]interface{}{
			"enabled": true,
		}
		if node.SNI != "" {
			tlsMap["server_name"] = node.SNI
		}
		if node.Insecure {
			tlsMap["insecure"] = true
		}
		out["tls"] = tlsMap
	}

	applyDialerOptions(out, node)
	return out, nil
}

// compileRawHysteria2Outbound compiles a raw settings/streamSettings dictionary into a Sing-box Hysteria 2 outbound object.
func compileRawHysteria2Outbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	hyOb := map[string]interface{}{
		"type": "hysteria2",
		"tag":  tag,
	}

	server, portRaw, password := extractRawHysteria2Base(hyOb, sMap, tsMap)
	hyOb["server"] = server
	if password != "" {
		hyOb["password"] = password
	}
	applyRawHysteria2Ports(hyOb, portRaw, sMap)
	hyOb["tls"] = buildRawHysteria2TLS(server, sMap, tsMap)
	applyRawDialer(hyOb, sMap, tsMap)
	return hyOb
}

func extractRawHysteria2Base(hyOb, sMap, tsMap map[string]interface{}) (server string, portRaw interface{}, password string) {
	if sMap != nil {
		server = common.FirstMapStr(sMap, "server", "address", "host")
		portRaw = common.FirstMapVal(sMap, "port", "server_port", "port_hopping", "hop")
		password = common.FirstMapStr(sMap, "password", "auth", "auth_str", "uuid")

		extractFromVnextOrServers(sMap, &server, &portRaw, &password)
		applyRawHysteria2Obfs(hyOb, sMap)

		if up, ok := sMap["up_mbps"]; ok {
			hyOb["up_mbps"] = up
		}
		if down, ok := sMap["down_mbps"]; ok {
			hyOb["down_mbps"] = down
		}
	}

	if tsMap != nil {
		if hySettings, ok := tsMap["hysteriaSettings"].(map[string]interface{}); ok {
			if portRaw == nil {
				if hop, ok := hySettings["hop"]; ok {
					portRaw = hop
				}
			}
			if password == "" {
				password = common.FirstMapStr(hySettings, "auth", "password")
			}
		}
	}
	return server, portRaw, password
}

func extractFromVnextOrServers(sMap map[string]interface{}, server *string, portRaw *interface{}, password *string) {
	if vnextRaw, ok := sMap["vnext"].([]interface{}); ok && len(vnextRaw) > 0 {
		if firstVnext, ok := vnextRaw[0].(map[string]interface{}); ok {
			if *server == "" {
				*server, _ = firstVnext["address"].(string)
			}
			if *portRaw == nil {
				*portRaw = firstVnext["port"]
			}
			if *password == "" {
				if usersRaw, ok := firstVnext["users"].([]interface{}); ok && len(usersRaw) > 0 {
					if firstUser, ok := usersRaw[0].(map[string]interface{}); ok {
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
			if *password == "" {
				*password = common.FirstMapStr(firstSrv, "password", "auth")
			}
		}
	}
}

func applyRawHysteria2Obfs(hyOb, sMap map[string]interface{}) {
	obfsType, _ := sMap["obfs_type"].(string)
	obfsPassword, _ := sMap["obfs_password"].(string)
	if obfsMapRaw, ok := sMap["obfs"].(map[string]interface{}); ok {
		if ot, ok := obfsMapRaw["type"].(string); ok && ot != "" {
			obfsType = ot
		}
		if op, ok := obfsMapRaw["password"].(string); ok && op != "" {
			obfsPassword = op
		}
		if sal, ok := obfsMapRaw["salamander"].(map[string]interface{}); ok {
			if op, ok := sal["password"].(string); ok && op != "" {
				obfsPassword = op
			}
		}
		if gec, ok := obfsMapRaw["gecko"].(map[string]interface{}); ok {
			if op, ok := gec["password"].(string); ok && op != "" {
				obfsPassword = op
			}
		}
	}
	if obfsType != "" {
		obfsEntry := map[string]interface{}{"type": obfsType}
		if obfsPassword != "" {
			obfsEntry["password"] = obfsPassword
		}
		hyOb["obfs"] = obfsEntry
	}
}

func applyRawHysteria2Ports(hyOb map[string]interface{}, portRaw interface{}, sMap map[string]interface{}) {
	if portRaw == nil {
		return
	}
	switch v := portRaw.(type) {
	case float64:
		hyOb["server_port"] = int(v)
	case int:
		hyOb["server_port"] = v
	case string:
		vTrim := strings.TrimSpace(v)
		if strings.Contains(vTrim, "-") || strings.Contains(vTrim, ",") || strings.Contains(vTrim, ":") {
			var ports []string
			for _, p := range strings.Split(vTrim, ",") {
				if pClean := strings.TrimSpace(p); pClean != "" {
					ports = append(ports, strings.ReplaceAll(pClean, "-", ":"))
				}
			}
			if len(ports) > 0 {
				hyOb["server_ports"] = ports
				hopInterval := common.FirstMapStr(sMap, "hop_interval", "hopInterval")
				if hopInterval == "" {
					hopInterval = "300s"
				}
				hyOb["hop_interval"] = hopInterval
			}
			return
		}
		var pInt int
		for _, c := range vTrim {
			if c >= '0' && c <= '9' {
				pInt = pInt*10 + int(c-'0')
			}
		}
		if pInt > 0 {
			hyOb["server_port"] = pInt
		}
	}
}

func buildRawHysteria2TLS(server string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	tlsMap := map[string]interface{}{"enabled": true}
	var spkiPins []string
	if tsMap != nil {
		if tlsSettings, ok := tsMap["tlsSettings"].(map[string]interface{}); ok {
			if sn, ok := tlsSettings["serverName"].(string); ok && sn != "" {
				tlsMap["server_name"] = sn
			}
			if allowInsecure, ok := tlsSettings["allowInsecure"].(bool); ok && allowInsecure {
				tlsMap["insecure"] = true
			}
			if alpn := common.ExtractStringList(tlsSettings["alpn"]); len(alpn) > 0 {
				tlsMap["alpn"] = alpn
			}
			spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(tlsSettings, "certificatePublicKeySha256", "certificate_public_key_sha256")))
			if len(spkiPins) == 0 {
				spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(tlsSettings, "pinnedPeerCertSha256", "pinSHA256", "pin_sha256")))
			}
		}
		if sName, ok := tsMap["serverName"].(string); ok && sName != "" {
			tlsMap["server_name"] = sName
		}
		if len(spkiPins) == 0 {
			spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(tsMap, "certificatePublicKeySha256", "certificate_public_key_sha256")))
		}
		if len(spkiPins) == 0 {
			spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(tsMap, "pinnedPeerCertSha256", "pinSHA256", "pin_sha256")))
		}
	}
	if sMap != nil {
		if sn := common.FirstMapStr(sMap, "sni", "server_name"); sn != "" {
			tlsMap["server_name"] = sn
		}
		if insecure, ok := sMap["insecure"].(bool); ok && insecure {
			tlsMap["insecure"] = true
		} else if allowInsecure, ok := sMap["allowInsecure"].(bool); ok && allowInsecure {
			tlsMap["insecure"] = true
		}
		if len(spkiPins) == 0 {
			spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(sMap, "certificatePublicKeySha256", "certificate_public_key_sha256")))
		}
		if len(spkiPins) == 0 {
			spkiPins = filterSingboxSPKIPins(common.ExtractStringList(common.FirstMapVal(sMap, "pinnedPeerCertSha256", "pinSHA256", "pin_sha256")))
		}
	}
	if len(spkiPins) > 0 {
		tlsMap["certificate_public_key_sha256"] = spkiPins
	}
	if _, ok := tlsMap["server_name"]; !ok && server != "" && net.ParseIP(server) == nil {
		tlsMap["server_name"] = server
	}
	return tlsMap
}
