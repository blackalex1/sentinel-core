package outbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func normalizeOutboundNetwork(netMode string) string {
	n := strings.ToLower(strings.TrimSpace(netMode))
	switch n {
	case "tcp":
		return "tcp"
	case "udp":
		return "udp"
	default:
		return ""
	}
}

func applyExtraBoolAndString(target map[string]interface{}, extra map[string]interface{}, boolKeys [][2]string, strKeys [][2]string) {
	if extra == nil {
		return
	}
	for _, pair := range boolKeys {
		if _, exists := target[pair[0]]; exists {
			continue
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(extra, pair[0], pair[1])); ok && b {
			target[pair[0]] = true
		}
	}
	for _, pair := range strKeys {
		if _, exists := target[pair[0]]; exists {
			continue
		}
		if s := common.FirstMapStr(extra, pair[0], pair[1]); s != "" {
			target[pair[0]] = s
		}
	}
}

// applyDialerOptions injects Sing-box DialerOptions onto an outbound/endpoint object.
func applyDialerOptions(out map[string]interface{}, node *ast.ServerProfile) {
	if out == nil || node == nil {
		return
	}
	detour := strings.TrimSpace(node.Detour)
	if detour == "" {
		detour = strings.TrimSpace(node.DialerProxy)
	}
	if detour == "" && node.Extra != nil {
		detour = common.FirstMapStr(node.Extra, "detour", "dialerProxy")
	}
	if detour != "" {
		out["detour"] = detour
	}

	if node.InterfaceName != "" {
		out["bind_interface"] = node.InterfaceName
	}
	if node.ConnectTimeout != "" {
		out["connect_timeout"] = node.ConnectTimeout
	}
	if node.DomainResolver != "" {
		out["domain_resolver"] = node.DomainResolver
	}
	if node.SockoptMark > 0 {
		out["routing_mark"] = node.SockoptMark
	}
	if b, ok := common.ParseBoolValue(node.TCPFastOpen); ok && b {
		out["tcp_fast_open"] = true
	}
	if node.TCPMptcp {
		out["tcp_multi_path"] = true
	}
	if node.UDPFragment != nil && *node.UDPFragment {
		out["udp_fragment"] = true
	}

	applyExtraBoolAndString(
		out,
		node.Extra,
		[][2]string{
			{"tcp_fast_open", "tcpFastOpen"},
			{"tcp_multi_path", "tcpMultiPath"},
			{"udp_fragment", "udpFragment"},
			{"reuse_addr", "reuseAddr"},
			{"disable_tcp_keep_alive", "disableTcpKeepAlive"},
			{"bind_address_no_port", "bindAddressNoPort"},
		},
		[][2]string{
			{"bind_interface", "bindInterface"},
			{"inet4_bind_address", "inet4BindAddress"},
			{"inet6_bind_address", "inet6BindAddress"},
			{"connect_timeout", "connectTimeout"},
			{"domain_resolver", "domainResolver"},
			{"tcp_keep_alive", "tcpKeepAlive"},
			{"tcp_keep_alive_interval", "tcpKeepAliveInterval"},
			{"network_strategy", "networkStrategy"},
			{"fallback_delay", "fallbackDelay"},
		},
	)
}

// buildMultiplex builds Sing-box OutboundMultiplexOptions when enabled.
func buildMultiplex(node *ast.ServerProfile) map[string]interface{} {
	if node == nil {
		return nil
	}
	enabled := node.Mux
	proto := strings.TrimSpace(node.MultiplexProtocol)
	maxConn := node.MuxMaxConnections
	minStreams := node.MuxMinStreams
	maxStreams := node.MuxMaxStreams
	padding := node.MuxPadding
	brutal := node.MuxBrutal
	brutalUp := node.MuxBrutalUp
	brutalDown := node.MuxBrutalDown

	if node.Extra != nil {
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "mux", "multiplexEnabled")); ok && b {
			enabled = true
		}
		if mMap := common.ParseMapOrJSON(node.Extra["multiplex"]); len(mMap) > 0 {
			if b, ok := common.ParseBoolValue(mMap["enabled"]); ok && b {
				enabled = true
			}
			if proto == "" {
				proto = common.FirstMapStr(mMap, "protocol")
			}
			if maxConn <= 0 {
				maxConn = common.ParseIntValue(common.FirstMapVal(mMap, "max_connections", "maxConnections"))
			}
			if minStreams <= 0 {
				minStreams = common.ParseIntValue(common.FirstMapVal(mMap, "min_streams", "minStreams"))
			}
			if maxStreams <= 0 {
				maxStreams = common.ParseIntValue(common.FirstMapVal(mMap, "max_streams", "maxStreams"))
			}
			if b, ok := common.ParseBoolValue(mMap["padding"]); ok && b {
				padding = true
			}
			if bMap := common.ParseMapOrJSON(mMap["brutal"]); len(bMap) > 0 {
				if b, ok := common.ParseBoolValue(bMap["enabled"]); ok && b {
					brutal = true
				}
				if brutalUp <= 0 {
					brutalUp = common.ParseIntValue(common.FirstMapVal(bMap, "up_mbps", "upMbps"))
				}
				if brutalDown <= 0 {
					brutalDown = common.ParseIntValue(common.FirstMapVal(bMap, "down_mbps", "downMbps"))
				}
			}
		}
		if proto == "" {
			proto = common.FirstMapStr(node.Extra, "multiplexProtocol", "multiplex_protocol")
		}
		if maxConn <= 0 {
			maxConn = common.ParseIntValue(common.FirstMapVal(node.Extra, "muxMaxConnections", "mux_max_connections"))
		}
		if minStreams <= 0 {
			minStreams = common.ParseIntValue(common.FirstMapVal(node.Extra, "muxMinStreams", "mux_min_streams"))
		}
		if maxStreams <= 0 {
			maxStreams = common.ParseIntValue(common.FirstMapVal(node.Extra, "muxMaxStreams", "mux_max_streams"))
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "muxPadding", "mux_padding")); ok && b {
			padding = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(node.Extra, "muxBrutal", "mux_brutal")); ok && b {
			brutal = true
		}
		if brutalUp <= 0 {
			brutalUp = common.ParseIntValue(common.FirstMapVal(node.Extra, "muxBrutalUp", "mux_brutal_up"))
		}
		if brutalDown <= 0 {
			brutalDown = common.ParseIntValue(common.FirstMapVal(node.Extra, "muxBrutalDown", "mux_brutal_down"))
		}
	}

	if !enabled {
		return nil
	}

	muxMap := map[string]interface{}{
		"enabled": true,
	}
	if proto != "" {
		muxMap["protocol"] = proto
	} else {
		muxMap["protocol"] = "h2mux"
	}
	if maxConn > 0 {
		muxMap["max_connections"] = maxConn
	}
	if minStreams > 0 {
		muxMap["min_streams"] = minStreams
	}
	if maxStreams > 0 {
		muxMap["max_streams"] = maxStreams
	} else if node.MuxConcurrency > 0 && maxConn == 0 && minStreams == 0 {
		muxMap["max_connections"] = node.MuxConcurrency
	}
	if padding {
		muxMap["padding"] = true
	}
	if brutal || brutalUp > 0 || brutalDown > 0 {
		bMap := map[string]interface{}{"enabled": true}
		if brutalUp > 0 {
			bMap["up_mbps"] = brutalUp
		}
		if brutalDown > 0 {
			bMap["down_mbps"] = brutalDown
		}
		muxMap["brutal"] = bMap
	}
	return muxMap
}

func applyRawMultiplex(out, sMap, tsMap map[string]interface{}) {
	node := &ast.ServerProfile{}
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	if mux := buildMultiplex(node); mux != nil {
		out["multiplex"] = mux
	}
}

func applyRawDialer(out, sMap, tsMap map[string]interface{}) {
	node := &ast.ServerProfile{}
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	applyDialerOptions(out, node)
}

func applyRawDialerFieldsToNode(node *ast.ServerProfile, sMap, tsMap map[string]interface{}) {
	if node == nil {
		return
	}
	if node.Extra == nil {
		node.Extra = make(map[string]interface{})
	}
	readMap := func(m map[string]interface{}) {
		if len(m) == 0 {
			return
		}
		if d := common.FirstMapStr(m, "detour", "dialerProxy"); d != "" {
			node.Detour = d
		}
		if iface := common.FirstMapStr(m, "bind_interface", "bindInterface", "interface"); iface != "" {
			node.InterfaceName = iface
		}
		if ct := common.ParseDurationField(common.FirstMapVal(m, "connect_timeout", "connectTimeout")); ct != "" {
			node.ConnectTimeout = ct
		}
		if dr := common.FirstMapStr(m, "domain_resolver", "domainResolver"); dr != "" {
			node.DomainResolver = dr
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(m, "tcp_fast_open", "tcpFastOpen")); ok && b {
			node.TCPFastOpen = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(m, "tcp_multi_path", "tcpMultiPath", "tcpMptcp")); ok && b {
			node.TCPMptcp = true
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(m, "udp_fragment", "udpFragment")); ok {
			val := b
			node.UDPFragment = &val
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(m, "udp_over_tcp", "udpOverTcp")); ok && b {
			node.UDPOverTCP = true
		}
		if pe := common.FirstMapStr(m, "packet_encoding", "packetEncoding"); pe != "" {
			node.PacketEncoding = pe
		}
		if mark := common.ParseIntValue(common.FirstMapVal(m, "mark", "routing_mark", "routingMark")); mark > 0 {
			node.SockoptMark = mark
		}
		if b, ok := common.ParseBoolValue(common.FirstMapVal(m, "multiplexEnabled", "mux")); ok && b {
			node.Mux = true
		}
		if mMap := common.ParseMapOrJSON(m["multiplex"]); len(mMap) > 0 {
			node.Extra["multiplex"] = mMap
		}
		for _, k := range []string{"multiplexProtocol", "muxMaxConnections", "muxMinStreams", "muxMaxStreams", "muxPadding", "muxBrutal", "muxBrutalUp", "muxBrutalDown"} {
			if v, exists := m[k]; exists {
				node.Extra[k] = v
			}
		}
	}
	readMap(sMap)
	if tsMap != nil {
		readMap(tsMap)
		if sockopt := common.ParseMapOrJSON(tsMap["sockopt"]); len(sockopt) > 0 {
			readMap(sockopt)
		}
	}
}
