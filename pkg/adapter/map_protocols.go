package adapter

import (
	"fmt"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func mapProtocolSpecificParams(p *ast.ServerProfile, m map[string]interface{}) {
	// Shadowsocks / ShadowTLS
	if v := paramString(m, "cipher", "method"); v != "" {
		p.Cipher = v
	}
	p.ShadowTLSVersion = paramInt(m, "shadow_tls_version", "shadowTlsVersion")
	if v := paramString(m, "shadow_tls_password", "shadowTlsPassword"); v != "" {
		p.ShadowTLSPassword = v
	}
	if v := paramString(m, "shadow_tls_sni", "shadowTlsSni"); v != "" {
		p.ShadowTLSSNI = v
	}

	// Hysteria 2
	if v := paramString(m, "bandwidth_up", "bandwidthUp", "up_mbps"); v != "" {
		p.BandwidthUp = v
	}
	if v := paramString(m, "bandwidth_down", "bandwidthDown", "down_mbps"); v != "" {
		p.BandwidthDown = v
	}
	if v := paramString(m, "obfs_type", "obfsType"); v != "" {
		p.ObfsType = v
	}
	if v := paramString(m, "obfs_password", "obfsPassword", "obfs"); v != "" {
		p.ObfsPassword = v
	}
	if v := paramString(m, "port_hopping", "portHopping", "mport", "ports"); v != "" {
		p.PortHopping = v
	}
	if v := paramString(m, "hop_interval", "hopInterval", "hop-interval"); v != "" {
		p.HopInterval = v
	}
	p.FastOpen = paramBool(m, "fast_open", "fastOpen")
	p.Lazy = paramBool(m, "lazy")
	if v := paramString(m, "ech_config_list", "echConfigList", "ech"); v != "" && p.ECHConfigList == "" {
		p.ECHConfigList = v
	}
	if v := paramString(m, "pinned_peer_cert_sha256", "pinnedPeerCertSha256", "pinSHA256", "pin_sha256"); v != "" && p.PinnedPeerCertSha256 == "" {
		p.PinnedPeerCertSha256 = v
	}

	// TUIC
	if v := paramString(m, "congestion_control", "congestionControl"); v != "" {
		p.CongestionControl = v
	}
	if v := paramString(m, "udp_relay_mode", "udpRelayMode"); v != "" {
		p.UDPRelayMode = v
	}
	p.ZeroRTTHandshake = paramBool(m, "zero_rtt_handshake", "zeroRttHandshake")

	// WireGuard
	if v := paramString(m, "private_key", "privateKey"); v != "" {
		p.PrivateKey = v
	}
	if v := paramString(m, "peer_public_key", "peerPublicKey"); v != "" {
		p.PeerPublicKey = v
	}
	if v := paramString(m, "preshared_key", "preSharedKey"); v != "" {
		p.PreSharedKey = v
	}
	p.MTU = paramInt(m, "mtu", "MTU")
	if localAddr := paramStringSlice(m, "local_address", "localAddress", "ip"); len(localAddr) > 0 {
		p.LocalAddress = localAddr
	}
	if resBytes := paramIntSlice(m, "reserved", "reserved_bytes", "reservedBytes"); len(resBytes) > 0 {
		p.ReservedBytes = resBytes
	}
}

func mapExtendedXrayParams(p *ast.ServerProfile, m map[string]interface{}) {
	if v := paramString(m, "secretKey", "secret_key"); v != "" {
		p.SecretKey = v
	}
	if v := paramString(m, "endpoint"); v != "" {
		p.Endpoint = v
	}
	if v := paramString(m, "inboundTag", "inbound_tag"); v != "" {
		p.InboundTag = v
	}
	if v := paramString(m, "redirect"); v != "" {
		p.Redirect = v
	}
	p.UserLevel = paramInt(m, "userLevel", "user_level")
	if v := paramString(m, "mldsa65Verify", "mldsa65_verify", "pqv"); v != "" {
		p.Mldsa65Verify = v
	}
	if v := paramString(m, "echConfigList", "ech_config_list", "ech"); v != "" {
		p.ECHConfigList = v
	}
	if v := paramString(m, "echServerKeys", "ech_server_keys"); v != "" {
		p.ECHServerKeys = v
	}
	if curves := paramStringSlice(m, "curves"); len(curves) > 0 {
		p.Curves = curves
	}
	p.DisableSystemRoot = paramBool(m, "disableSystemRoot", "disable_system_root")
	if v := paramString(m, "minVersion", "min_version"); v != "" {
		p.MinVersion = v
	}
	if v := paramString(m, "maxVersion", "max_version"); v != "" {
		p.MaxVersion = v
	}
	if v := paramString(m, "cipherSuites", "cipher_suites"); v != "" {
		p.CipherSuites = v
	}
	if v := paramString(m, "authority"); v != "" {
		p.Authority = v
	}
	p.AcceptProxyProtocol = paramBool(m, "acceptProxyProtocol", "accept_proxy_protocol")
	p.GRPCIdleTimeout = paramInt(m, "grpcIdleTimeout", "idle_timeout")
	p.GRPCHealthCheckTimeout = paramInt(m, "grpcHealthCheckTimeout", "health_check_timeout")
	p.GRPCPermitWithoutStream = paramBool(m, "grpcPermitWithoutStream", "permit_without_stream")
	p.GRPCInitialWindowsSize = paramInt(m, "grpcInitialWindowsSize", "initial_windows_size")
	p.MKCPMTU = paramInt(m, "mkcpMtu")
	p.MKCPTTI = paramInt(m, "mkcpTti")
	p.MKCPUplinkCapacity = paramInt(m, "mkcpUplinkCapacity")
	p.MKCPDownlinkCapacity = paramInt(m, "mkcpDownlinkCapacity")
	p.MKCPReadBufferSize = paramInt(m, "mkcpReadBufferSize")
	p.MKCPWriteBufferSize = paramInt(m, "mkcpWriteBufferSize")
	p.MKCPCongestion = paramBool(m, "mkcpCongestion")
	if fm, ok := m["finalmask"].(map[string]interface{}); ok {
		p.FinalMask = fm
	}
	if v := paramString(m, "brutalUp", "brutal_up"); v != "" {
		p.QuicBrutalUp = v
	}
	if v := paramString(m, "brutalDown", "brutal_down"); v != "" {
		p.QuicBrutalDown = v
	}
	p.MuxConcurrency = paramInt(m, "muxConcurrency", "concurrency")
	p.XUDPConcurrency = paramInt(m, "xudpConcurrency", "xudp_concurrency")
	if v := paramString(m, "xudpProxyUDP443", "xudp_proxy_udp443"); v != "" {
		p.XUDPProxyUDP443 = v
	}
	p.SockoptMark = paramInt(m, "mark")
	if tfo, ok := m["tcpFastOpen"]; ok && tfo != nil {
		p.TCPFastOpen = tfo
	}
	if v := paramString(m, "dialerProxy", "dialer_proxy"); v != "" {
		p.DialerProxy = v
	}
	if v := paramString(m, "interface"); v != "" {
		p.InterfaceName = v
	}
	if v := paramString(m, "domainStrategy", "domain_strategy"); v != "" {
		p.DomainStrategy = v
	}
	p.TCPMptcp = paramBool(m, "tcpMptcp", "tcp_mptcp")
}

func mapSingboxParams(p *ast.ServerProfile, m map[string]interface{}) {
	if v := paramString(m, "detour"); v != "" {
		p.Detour = v
	}
	if v := paramString(m, "connectTimeout", "connect_timeout"); v != "" {
		p.ConnectTimeout = v
	}
	if v := paramString(m, "domainResolver", "domain_resolver"); v != "" {
		p.DomainResolver = v
	}
	for _, k := range []string{"udpFragment", "udp_fragment"} {
		if rawVal, ok := m[k]; ok && rawVal != nil {
			b := paramBool(m, k)
			p.UDPFragment = &b
			break
		}
	}
	if paramBool(m, "udpOverTcp", "udp_over_tcp") {
		p.UDPOverTCP = true
	}
	if v := paramString(m, "packetEncoding", "packet_encoding"); v != "" {
		p.PacketEncoding = v
	}
	if v := paramString(m, "multiplexProtocol", "multiplex_protocol"); v != "" {
		p.MultiplexProtocol = v
	}
	if v := paramInt(m, "muxMaxConnections", "mux_max_connections"); v > 0 {
		p.MuxMaxConnections = v
	}
	if v := paramInt(m, "muxMinStreams", "mux_min_streams"); v > 0 {
		p.MuxMinStreams = v
	}
	if v := paramInt(m, "muxMaxStreams", "mux_max_streams"); v > 0 {
		p.MuxMaxStreams = v
	}
	if paramBool(m, "muxPadding", "mux_padding") {
		p.MuxPadding = true
	}
	if paramBool(m, "muxBrutal", "mux_brutal") {
		p.MuxBrutal = true
	}
	if v := paramInt(m, "muxBrutalUp", "mux_brutal_up"); v > 0 {
		p.MuxBrutalUp = v
	}
	if v := paramInt(m, "muxBrutalDown", "mux_brutal_down"); v > 0 {
		p.MuxBrutalDown = v
	}
	if paramBool(m, "disableSni", "disable_sni") {
		p.DisableSNI = true
	}
	if paramBool(m, "tlsFragment", "tls_fragment", "fragment") {
		p.TLSFragment = true
	}
	if v := paramString(m, "tlsFragmentFallbackDelay", "fragmentFallbackDelay", "fragment_fallback_delay"); v != "" {
		p.TLSFragmentFallbackDelay = v
	}
	if paramBool(m, "tlsRecordFragment", "recordFragment", "record_fragment") {
		p.TLSRecordFragment = true
	}
	if paramBool(m, "globalPadding", "global_padding") {
		p.GlobalPadding = true
	}
	if paramBool(m, "authenticatedLength", "authenticated_length") {
		p.AuthenticatedLength = true
	}
	if v := paramString(m, "clientCertificatePath", "client_certificate_path"); v != "" {
		p.ClientCertificatePath = v
	}
	if v := paramString(m, "clientKeyPath", "client_key_path"); v != "" {
		p.ClientKeyPath = v
	}
	if v := paramString(m, "hopIntervalMax", "hop_interval_max"); v != "" {
		p.HopIntervalMax = v
	}
	if v := paramString(m, "bbrProfile", "bbr_profile"); v != "" {
		p.BBRProfile = v
	}
	if paramBool(m, "brutalDebug", "brutal_debug") {
		p.BrutalDebug = true
	}
	if paramBool(m, "disableChromeParrot", "disable_chrome_parrot") {
		p.DisableChromeParrot = true
	}
	if v := paramString(m, "realm"); v != "" {
		p.Realm = v
	}
	if v := paramString(m, "authTimeout", "auth_timeout"); v != "" {
		p.AuthTimeout = v
	}
	if v := paramString(m, "heartbeat"); v != "" {
		p.Heartbeat = v
	}
	if paramBool(m, "udpOverStream", "udp_over_stream") {
		p.UDPOverStream = true
	}
	if v := paramString(m, "idleSessionCheckInterval", "idle_session_check_interval"); v != "" {
		p.IdleSessionCheckInterval = v
	}
	if v := paramString(m, "idleSessionTimeout", "idle_session_timeout"); v != "" {
		p.IdleSessionTimeout = v
	}
	if v := paramInt(m, "minIdleSession", "min_idle_session"); v > 0 {
		p.MinIdleSession = v
	}
	if paramBool(m, "quic") {
		p.QUIC = true
	}
	if v := paramString(m, "quicCongestionControl", "quic_congestion_control"); v != "" {
		p.QUICCongestionControl = v
	}
	if v := paramInt(m, "insecureConcurrency", "insecure_concurrency"); v > 0 {
		p.InsecureConcurrency = v
	}
	if v := paramInt(m, "workers"); v > 0 {
		p.Workers = v
	}
	if paramBool(m, "system", "systemInterface", "system_interface") {
		p.SystemInterface = true
	}
	if p.PinnedPeerCertSha256 == "" {
		if v := paramString(m, "certificatePublicKeySha256", "certificate_public_key_sha256"); v != "" {
			p.PinnedPeerCertSha256 = v
		}
	}
	if p.BandwidthUp == "" {
		if u := paramInt(m, "upMbps"); u > 0 {
			p.BandwidthUp = fmt.Sprintf("%d mbps", u)
		}
	}
	if p.BandwidthDown == "" {
		if d := paramInt(m, "downMbps"); d > 0 {
			p.BandwidthDown = fmt.Sprintf("%d mbps", d)
		}
	}
	if p.QUICMaxIdleTimeout == "" {
		if v := paramString(m, "quicMaxIdleTimeout", "idleTimeout", "idle_timeout"); v != "" {
			p.QUICMaxIdleTimeout = v
		}
	}
	if p.QUICKeepAlivePeriod == "" {
		if v := paramString(m, "quicKeepAlivePeriod", "keepAlivePeriod", "keep_alive_period"); v != "" {
			p.QUICKeepAlivePeriod = v
		}
	}
	if p.QUICInitStreamReceiveWindow == 0 {
		if v := paramInt(m, "quicInitStreamReceiveWindow", "streamReceiveWindow", "stream_receive_window"); v > 0 {
			p.QUICInitStreamReceiveWindow = uint64(v)
		}
	}
	if p.QUICInitConnReceiveWindow == 0 {
		if v := paramInt(m, "quicInitConnReceiveWindow", "connectionReceiveWindow", "connection_receive_window"); v > 0 {
			p.QUICInitConnReceiveWindow = uint64(v)
		}
	}
	if paramBool(m, "disablePathMtuDiscovery", "disable_path_mtu_discovery") {
		p.DisablePathMTUDiscovery = true
	}
}
