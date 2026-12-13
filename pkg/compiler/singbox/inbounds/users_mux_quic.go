package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func inboundListenAddr(sb *ast.ServerInboundSpec) string {
	if sb != nil && strings.TrimSpace(sb.ListenAddress) != "" {
		return strings.TrimSpace(sb.ListenAddress)
	}
	return "::"
}

func clientSecretFromSpec(c ast.ServerInboundClient) string {
	if c.Password != "" {
		return c.Password
	}
	if c.UUID != "" {
		return c.UUID
	}
	return c.ID
}

func extractNamedPasswordUsers(sb *ast.ServerInboundSpec) []map[string]interface{} {
	if sb == nil {
		return nil
	}
	if len(sb.Clients) > 0 {
		users := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			users = append(users, map[string]interface{}{
				"name":     c.Email,
				"password": clientSecretFromSpec(c),
			})
		}
		return users
	}
	if sb.RawSettings == nil {
		return nil
	}
	if rawUsers, ok := sb.RawSettings["users"].([]interface{}); ok && len(rawUsers) > 0 {
		users := make([]map[string]interface{}, 0, len(rawUsers))
		for _, ru := range rawUsers {
			if m, ok := ru.(map[string]interface{}); ok {
				users = append(users, map[string]interface{}{
					"name":     common.FirstMapStr(m, "name", "email", "username"),
					"password": common.FirstMapStr(m, "password", "pass", "uuid", "id"),
				})
			}
		}
		return users
	}
	if rawClients, ok := sb.RawSettings["clients"].([]interface{}); ok && len(rawClients) > 0 {
		users := make([]map[string]interface{}, 0, len(rawClients))
		for _, rc := range rawClients {
			if m, ok := rc.(map[string]interface{}); ok {
				users = append(users, map[string]interface{}{
					"name":     common.FirstMapStr(m, "email", "name", "username"),
					"password": common.FirstMapStr(m, "password", "id", "uuid"),
				})
			}
		}
		return users
	}
	return nil
}

func extractUsernamePasswordUsers(sb *ast.ServerInboundSpec) []map[string]interface{} {
	if sb == nil {
		return nil
	}
	if len(sb.Clients) > 0 {
		users := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			u := c.Email
			if u == "" {
				u = c.ID
			}
			users = append(users, map[string]interface{}{
				"username": u,
				"password": clientSecretFromSpec(c),
			})
		}
		return users
	}
	if sb.RawSettings == nil {
		return nil
	}
	for _, listKey := range []string{"accounts", "users", "clients"} {
		if rawList, ok := sb.RawSettings[listKey].([]interface{}); ok && len(rawList) > 0 {
			users := make([]map[string]interface{}, 0, len(rawList))
			for _, item := range rawList {
				if m, ok := item.(map[string]interface{}); ok {
					u := common.FirstMapStr(m, "username", "user", "email", "name")
					p := common.FirstMapStr(m, "password", "pass", "id", "uuid")
					if u != "" || p != "" {
						users = append(users, map[string]interface{}{
							"username": u,
							"password": p,
						})
					}
				}
			}
			if len(users) > 0 {
				return users
			}
		}
	}
	return nil
}

// buildMultiplexConfig extracts inbound multiplex options including brutal congestion settings.
func buildMultiplexConfig(sb *ast.ServerInboundSpec) map[string]interface{} {
	if sb == nil {
		return nil
	}
	enabled := sb.Multiplex
	var padding bool
	var brutal map[string]interface{}

	if sb.RawSettings != nil {
		if mMap := common.ParseMapOrJSON(sb.RawSettings["multiplex"]); len(mMap) > 0 {
			if e, ok := common.ParseBoolValue(mMap["enabled"]); ok {
				enabled = e
			}
			if p, ok := common.ParseBoolValue(mMap["padding"]); ok {
				padding = p
			}
			if bMap := common.ParseMapOrJSON(mMap["brutal"]); len(bMap) > 0 {
				bEnabled, hasBEnabled := common.ParseBoolValue(bMap["enabled"])
				up := common.ParseIntValue(common.FirstMapVal(bMap, "up_mbps", "upMbps"))
				down := common.ParseIntValue(common.FirstMapVal(bMap, "down_mbps", "downMbps"))
				if (hasBEnabled && bEnabled) || (!hasBEnabled && (up > 0 || down > 0)) {
					brutal = map[string]interface{}{"enabled": true}
					if up > 0 {
						brutal["up_mbps"] = up
					}
					if down > 0 {
						brutal["down_mbps"] = down
					}
				}
			}
		}
		if e, ok := common.ParseBoolValue(sb.RawSettings["muxEnabled"]); ok && e {
			enabled = true
		}
		if p, ok := common.ParseBoolValue(sb.RawSettings["muxPadding"]); ok && p {
			padding = true
		}
		up := common.ParseIntValue(sb.RawSettings["muxBrutalUp"])
		down := common.ParseIntValue(sb.RawSettings["muxBrutalDown"])
		if b, ok := common.ParseBoolValue(sb.RawSettings["muxBrutal"]); (ok && b) || up > 0 || down > 0 {
			brutal = map[string]interface{}{"enabled": true}
			if up > 0 {
				brutal["up_mbps"] = up
			}
			if down > 0 {
				brutal["down_mbps"] = down
			}
		}
	}

	if !enabled {
		return nil
	}
	res := map[string]interface{}{"enabled": true}
	if padding {
		res["padding"] = true
	}
	if brutal != nil {
		res["brutal"] = brutal
	}
	return res
}

// applyQUICTimeoutsAndWindows applies Sing-box QUIC timing and receive window options to TUIC/Hysteria inbounds.
func applyQUICTimeoutsAndWindows(inbound map[string]interface{}, sb *ast.ServerInboundSpec, sections ...map[string]interface{}) {
	lookup := func(keys ...string) interface{} {
		for _, sec := range sections {
			if sec == nil {
				continue
			}
			if v := common.FirstMapVal(sec, keys...); v != nil {
				return v
			}
		}
		if sb != nil && sb.RawSettings != nil {
			if v := common.FirstMapVal(sb.RawSettings, keys...); v != nil {
				return v
			}
		}
		return nil
	}

	if sb != nil && sb.QUIC != nil {
		if sb.QUIC.MaxIdleTimeout != "" {
			inbound["idle_timeout"] = sb.QUIC.MaxIdleTimeout
		}
		if sb.QUIC.InitStreamReceiveWindow > 0 {
			inbound["stream_receive_window"] = sb.QUIC.InitStreamReceiveWindow
		} else if sb.QUIC.MaxStreamReceiveWindow > 0 {
			inbound["stream_receive_window"] = sb.QUIC.MaxStreamReceiveWindow
		}
		if sb.QUIC.InitConnReceiveWindow > 0 {
			inbound["connection_receive_window"] = sb.QUIC.InitConnReceiveWindow
		} else if sb.QUIC.MaxConnReceiveWindow > 0 {
			inbound["connection_receive_window"] = sb.QUIC.MaxConnReceiveWindow
		}
		if sb.QUIC.MaxIncomingStreams > 0 {
			inbound["max_concurrent_streams"] = sb.QUIC.MaxIncomingStreams
		}
		if sb.QUIC.DisablePathMTUDiscovery {
			inbound["disable_path_mtu_discovery"] = true
		}
	}

	if d := common.ParseDurationField(lookup("idle_timeout", "idleTimeout", "maxIdleTimeout")); d != "" {
		inbound["idle_timeout"] = d
	}
	if d := common.ParseDurationField(lookup("keep_alive_period", "keepAlivePeriod")); d != "" {
		inbound["keep_alive_period"] = d
	}
	if v := lookup("stream_receive_window", "streamReceiveWindow"); v != nil {
		if n := common.ParseIntValue(v); n > 0 {
			inbound["stream_receive_window"] = n
		} else if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			inbound["stream_receive_window"] = strings.TrimSpace(s)
		}
	}
	if v := lookup("connection_receive_window", "connectionReceiveWindow"); v != nil {
		if n := common.ParseIntValue(v); n > 0 {
			inbound["connection_receive_window"] = n
		} else if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			inbound["connection_receive_window"] = strings.TrimSpace(s)
		}
	}
	if n := common.ParseIntValue(lookup("max_concurrent_streams", "maxConcurrentStreams")); n > 0 {
		inbound["max_concurrent_streams"] = n
	}
	if n := common.ParseIntValue(lookup("initial_packet_size", "initialPacketSize")); n > 0 {
		inbound["initial_packet_size"] = n
	}
	if b, ok := common.ParseBoolValue(lookup("disable_path_mtu_discovery", "disablePathMtuDiscovery")); ok && b {
		inbound["disable_path_mtu_discovery"] = true
	}
}

func applyCommonOptions(inbound map[string]interface{}, sb *ast.ServerInboundSpec) {
	if sb == nil || inbound == nil {
		return
	}
	if mux := buildMultiplexConfig(sb); mux != nil {
		inType, _ := inbound["type"].(string)
		if inType == "vless" || inType == "vmess" || inType == "trojan" || inType == "shadowsocks" {
			inbound["multiplex"] = mux
		}
	}

	rs := sb.RawSettings
	if rs == nil {
		return
	}
	for _, pair := range [][2]string{
		{"tcp_fast_open", "tcpFastOpen"},
		{"tcp_multi_path", "tcpMultiPath"},
		{"udp_fragment", "udpFragment"},
		{"reuse_addr", "reuseAddr"},
		{"disable_tcp_keep_alive", "disableTcpKeepAlive"},
	} {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(rs, pair[0], pair[1])); ok && b {
			inbound[pair[0]] = true
		}
	}
	for _, pair := range [][2]string{
		{"tcp_keep_alive", "tcpKeepAlive"},
		{"tcp_keep_alive_interval", "tcpKeepAliveInterval"},
		{"udp_timeout", "udpTimeout"},
	} {
		if d := common.ParseDurationField(common.FirstMapVal(rs, pair[0], pair[1])); d != "" {
			inbound[pair[0]] = d
		}
	}
	for _, pair := range [][2]string{
		{"detour", "detour"},
		{"bind_interface", "bindInterface"},
		{"netns", "netns"},
	} {
		if s := common.FirstMapStr(rs, pair[0], pair[1]); s != "" {
			inbound[pair[0]] = s
		}
	}
	if rm := common.FirstMapVal(rs, "routing_mark", "routingMark"); rm != nil {
		switch v := rm.(type) {
		case int:
			if v > 0 {
				inbound["routing_mark"] = v
			}
		case float64:
			if int(v) > 0 {
				inbound["routing_mark"] = int(v)
			}
		case string:
			if s := strings.TrimSpace(v); s != "" && s != "0" {
				inbound["routing_mark"] = s
			}
		}
	}
}

func parseRawFallbackTarget(raw interface{}) map[string]interface{} {
	m := common.ParseMapOrJSON(raw)
	if len(m) > 0 {
		host := common.FirstMapStr(m, "server", "dest", "address", "host")
		port := common.ParseIntValue(common.FirstMapVal(m, "server_port", "port"))
		if host != "" && port <= 0 {
			h, p := common.ParseHostPortValue(host, 0)
			host = h
			port = p
		}
		if host != "" || port > 0 {
			out := map[string]interface{}{}
			if host != "" {
				out["server"] = host
			}
			if port > 0 {
				out["server_port"] = port
			}
			return out
		}
	}
	if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
		host, port := common.ParseHostPortValue(s, 0)
		if host != "" || port > 0 {
			out := map[string]interface{}{}
			if host != "" {
				out["server"] = host
			}
			if port > 0 {
				out["server_port"] = port
			}
			return out
		}
	}
	return nil
}

func parseTrojanALPNFallbacks(raw interface{}) map[string]interface{} {
	if raw == nil {
		return nil
	}
	m := common.ParseMapOrJSON(raw)
	if len(m) == 0 {
		return nil
	}
	res := make(map[string]interface{}, len(m))
	for alpn, targetRaw := range m {
		key := strings.TrimSpace(alpn)
		if key == "" {
			continue
		}
		if target := parseRawFallbackTarget(targetRaw); target != nil {
			res[key] = target
		}
	}
	if len(res) == 0 {
		return nil
	}
	return res
}
