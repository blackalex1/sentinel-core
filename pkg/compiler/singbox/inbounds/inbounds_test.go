package inbounds

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestBuild_EmptySpecFallback(t *testing.T) {
	inbs, endpoints, providers, err := BuildFull(&ast.ConfigSpec{})
	if err != nil {
		t.Fatalf("unexpected error for empty spec: %v", err)
	}
	if len(endpoints) != 0 || len(providers) != 0 {
		t.Errorf("expected no endpoints/providers on empty spec, got endpoints=%d providers=%d", len(endpoints), len(providers))
	}
	if len(inbs) != 1 || inbs[0]["tag"] != "socks-in" || inbs[0]["listen_port"] != 10808 {
		t.Fatalf("unexpected fallback inbound: %+v", inbs)
	}
}

func TestBuild_ClientAndLanInbounds(t *testing.T) {
	spec := &ast.ConfigSpec{
		ClientInbound: &ast.ClientInboundSpec{
			Mode:              ast.InboundModeDesktopTun,
			SocksPort:         10808,
			HTTPPort:          10809,
			AuthEnabled:       true,
			AuthUsername:      "alice",
			AuthPassword:      "secret",
			LanSharingEnabled: true,
			LanHTTPPort:       20809,
			LanSocksPort:      20808,
			LanAuthEnabled:    true,
			LanUsername:       "lan",
			LanPassword:       "pw",
		},
	}

	inbs := Build(spec)
	tags := make(map[string]map[string]interface{}, len(inbs))
	for _, in := range inbs {
		if tag, ok := in["tag"].(string); ok {
			tags[tag] = in
		}
	}

	for _, reqTag := range []string{"socks-in", "http-in", "tun-in", "lan-http-in", "lan-socks-in"} {
		if _, ok := tags[reqTag]; !ok {
			t.Errorf("expected client/lan inbound %q in %+v", reqTag, inbs)
		}
	}
	if _, hasUsers := tags["socks-in"]["users"]; !hasUsers {
		t.Errorf("expected users block on authenticated socks-in")
	}
}

func TestBuildFull_ServerProtocolsACMEEndpointsAndStrict(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:       "vless-vision",
				Protocol:  ast.ProtoVLESS,
				Port:      443,
				Transport: "tcp",
				Security:  ast.SecurityReality,
				SNI:       "www.microsoft.com",
				Clients: []ast.ServerInboundClient{
					{Email: "u1", UUID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision"},
				},
				StreamSettings: map[string]interface{}{
					"realitySettings": map[string]interface{}{
						"privateKey": "privk",
						"shortIds":   []string{"ab"},
					},
				},
			},
			{
				Tag:       "vless-ws",
				Protocol:  ast.ProtoVLESS,
				Port:      8443,
				Transport: "ws",
				Security:  ast.SecurityTLS,
				SNI:       "ws.example.com",
				Clients: []ast.ServerInboundClient{
					{Email: "u2", UUID: "22222222-2222-2222-2222-222222222222", Flow: "xtls-rprx-vision"},
				},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"acme": map[string]interface{}{
							"tag":    "shared-acme",
							"domain": "ws.example.com",
							"email":  "ops@example.com",
						},
					},
				},
			},
			{
				Tag:      "trojan-in",
				Protocol: ast.ProtoTrojan,
				Port:     9443,
				Security: ast.SecurityTLS,
				SNI:      "tr.example.com",
				Clients:  []ast.ServerInboundClient{{Email: "t1", Password: "pw"}},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"acme": map[string]interface{}{
							"tag":    "shared-acme",
							"domain": "tr.example.com",
						},
					},
				},
			},
			{
				Tag:      "ss-in",
				Protocol: ast.ProtoShadowsocks,
				Port:     8388,
				RawSettings: map[string]interface{}{
					"method":   "2022-blake3-aes-128-gcm",
					"password": "secret-password",
				},
			},
			{
				Tag:      "hy2-in",
				Protocol: ast.ProtoHysteria2,
				Port:     8444,
				CertPath: "/etc/ssl/cert.pem",
				KeyPath:  "/etc/ssl/key.pem",
				Clients:  []ast.ServerInboundClient{{Email: "h1", Password: "pw"}},
			},
			{
				Tag:      "wg-ep",
				Protocol: ast.ProtoWireGuard,
				Port:     51820,
				RawSettings: map[string]interface{}{
					"privateKey": "priv-key",
					"address":    []string{"10.66.66.1/24"},
				},
			},
		},
	}

	inbs, endpoints, providers, err := BuildFull(spec)
	if err != nil {
		t.Fatalf("BuildFull unexpected error: %v", err)
	}
	if len(inbs) != 5 {
		t.Errorf("expected 5 non-endpoint inbounds, got %d", len(inbs))
	}
	if len(endpoints) != 1 || endpoints[0]["type"] != "wireguard" {
		t.Errorf("expected 1 wireguard endpoint, got %+v", endpoints)
	}
	// Duplicate provider tag "shared-acme" must be deduplicated cleanly.
	if len(providers) != 1 || providers[0]["tag"] != "shared-acme" {
		t.Errorf("expected 1 deduplicated ACME provider, got %+v", providers)
	}

	// Verify vision flow kept for TCP+REALITY and stripped for WS+TLS.
	if u1 := inbs[0]["users"].([]map[string]interface{})[0]; u1["flow"] != "xtls-rprx-vision" {
		t.Errorf("expected TCP+REALITY to keep xtls-rprx-vision flow, got %+v", u1)
	}
	if u2 := inbs[1]["users"].([]map[string]interface{})[0]; u2["flow"] != nil {
		t.Errorf("expected WS+TLS to strip xtls-rprx-vision flow, got %+v", u2)
	}

	// Strict mode must reject unknown protocol.
	_, _, _, strictErr := BuildFull(&ast.ConfigSpec{
		StrictMode: true,
		ServerInbounds: []ast.ServerInboundSpec{
			{Tag: "bad", Protocol: "nonexistent-proto", Port: 9999},
		},
	})
	if strictErr == nil {
		t.Errorf("expected error in StrictMode for unknown protocol")
	}
}

func TestBuildFull_ExtendedProtocolsTransportsMuxAndStrictErrors(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:       "vmess-grpc",
				Protocol:  ast.ProtoVMess,
				Port:      10001,
				Transport: "grpc",
				Security:  ast.SecurityTLS,
				CertPath:  "/etc/ssl/c.pem",
				KeyPath:   "/etc/ssl/k.pem",
				Multiplex: true,
				Clients:   []ast.ServerInboundClient{{Email: "vm1", UUID: "11111111-1111-1111-1111-111111111111", AlterID: 4}},
				StreamSettings: map[string]interface{}{
					"grpcSettings": map[string]interface{}{
						"serviceName":         "gun",
						"idle_timeout":        "15s",
						"ping_timeout":        "5s",
						"permitWithoutStream": true,
					},
				},
				RawSettings: map[string]interface{}{
					"muxPadding":           true,
					"muxBrutal":            true,
					"muxBrutalUp":          100,
					"muxBrutalDown":        200,
					"tcpFastOpen":          true,
					"tcpMultiPath":         true,
					"udpFragment":          true,
					"reuseAddr":            true,
					"disableTcpKeepAlive":  true,
					"tcpKeepAlive":         "30s",
					"tcpKeepAliveInterval": "5s",
					"udpTimeout":           "5m",
					"detour":               "dt-out",
					"bindInterface":        "eth0",
					"netns":                "ns0",
					"routingMark":          255,
				},
			},
			{
				Tag:       "anytls-in",
				Protocol:  ast.ProtoAnyTLS,
				Port:      10002,
				CertPath:  "/etc/ssl/c.pem",
				KeyPath:   "/etc/ssl/k.pem",
				Clients:   []ast.ServerInboundClient{{Email: "a1", Password: "pw1"}},
				RawSettings: map[string]interface{}{
					"padding_scheme": []string{"stop=8", "0=30-30"},
				},
			},
			{
				Tag:      "naive-in",
				Protocol: ast.ProtoNaive,
				Port:     10003,
				CertPath: "/etc/ssl/c.pem",
				KeyPath:  "/etc/ssl/k.pem",
				Clients:  []ast.ServerInboundClient{{Email: "n1", Password: "pw1"}},
				RawSettings: map[string]interface{}{
					"network":                 "udp",
					"quic_congestion_control": "bbr",
				},
			},
			{
				Tag:      "stls-v3",
				Protocol: ast.ProtoShadowTLS,
				Port:     10004,
				SNI:      "www.microsoft.com",
				Clients:  []ast.ServerInboundClient{{Email: "s1", Password: "spw"}},
				RawSettings: map[string]interface{}{
					"version":                 3,
					"handshake":               "www.microsoft.com:443",
					"strict_mode":             true,
					"wildcard_sni":            "authed",
					"handshake_for_server_name": map[string]interface{}{"example.com": "127.0.0.1:443"},
				},
			},
			{
				Tag:      "tuic-in",
				Protocol: ast.ProtoTUIC,
				Port:     10005,
				CertPath: "/etc/ssl/c.pem",
				KeyPath:  "/etc/ssl/k.pem",
				Clients:  []ast.ServerInboundClient{{Email: "tu1", UUID: "33333333-3333-3333-3333-333333333333", Password: "tpw"}},
				QUIC: &ast.HysteriaQUICSpec{
					MaxIdleTimeout:          "20s",
					InitStreamReceiveWindow: 1048576,
					InitConnReceiveWindow:   2097152,
					MaxIncomingStreams:      128,
					DisablePathMTUDiscovery: true,
				},
				RawSettings: map[string]interface{}{
					"congestion_control": "bbr",
					"zeroRttHandshake":   true,
					"authTimeout":        "3s",
					"heartbeat":          "10s",
				},
			},
			{
				Tag:           "hy1-in",
				Protocol:      ast.ProtoHysteria1,
				Port:          10006,
				CertPath:      "/etc/ssl/c.pem",
				KeyPath:       "/etc/ssl/k.pem",
				BandwidthUp:   "50 mbps",
				BandwidthDown: "100 mbps",
				ObfsPassword:  "obfspw",
				Clients:       []ast.ServerInboundClient{{Email: "hy1", Password: "hpw"}},
			},
			{
				Tag:      "mixed-in",
				Protocol: ast.ProtoMixed,
				Port:     10007,
				Clients:  []ast.ServerInboundClient{{Email: "m1", Password: "mpw"}},
				RawSettings: map[string]interface{}{
					"set_system_proxy": true,
					"domain_resolver":  "dns_local",
				},
			},
			{
				Tag:      "http-srv",
				Protocol: ast.ProtoHTTP,
				Port:     10008,
				RawSettings: map[string]interface{}{
					"users":           []interface{}{map[string]interface{}{"username": "hu", "password": "hp"}},
					"domain_resolver": "dns_local",
				},
			},
			{
				Tag:      "socks-srv",
				Protocol: ast.ProtoSocks,
				Port:     10009,
				RawSettings: map[string]interface{}{
					"users":           []interface{}{map[string]interface{}{"user": "su", "pass": "sp"}},
					"domain_resolver": "dns_local",
				},
			},
			{
				Tag:      "direct-in",
				Protocol: ast.ProtoDirect,
				Port:     10010,
				RawSettings: map[string]interface{}{
					"network":          "tcp",
					"override_address": "127.0.0.1",
					"override_port":    8080,
				},
			},
			{
				Tag:      "redirect-in",
				Protocol: ast.ProtoRedirect,
				Port:     10011,
			},
			{
				Tag:      "tproxy-in",
				Protocol: ast.ProtoTProxy,
				Port:     10012,
				RawSettings: map[string]interface{}{
					"network":       "udp",
					"udp_mapping":   "udp_only",
					"udp_filtering": "fullcone",
					"udp_nat_max":   512,
				},
			},
			{
				Tag:      "tun-srv",
				Protocol: ast.ProtoTun,
				RawSettings: map[string]interface{}{
					"interface_name":        "tun-srv0",
					"address":               []string{"10.10.0.1/24"},
					"mtu":                   1400,
					"stack":                 "mixed",
					"dns_mode":              "fakeip",
					"dns_address":           []string{"10.10.0.2"},
					"auto_route":            true,
					"auto_redirect":         true,
					"strict_route":          true,
					"route_address":         []string{"0.0.0.0/0"},
					"route_exclude_address": []string{"192.168.0.0/16"},
					"udp_timeout":           "3m",
				},
			},
			{
				Tag:       "custom-h2",
				Protocol:  "custom-proto",
				Port:      10013,
				Transport: "h2",
				Security:  ast.SecurityTLS,
				CertPath:  "/etc/ssl/c.pem",
				KeyPath:   "/etc/ssl/k.pem",
				StreamSettings: map[string]interface{}{
					"httpSettings": map[string]interface{}{
						"path":         "/h2",
						"host":         []string{"h2.example.com"},
						"method":       "PUT",
						"headers":      map[string]interface{}{"X-Env": "prod"},
						"idle_timeout": "20s",
						"ping_timeout": "10s",
					},
				},
			},
		},
	}

	// Build with non-strict custom fallback + rich transport options.
	inbs, _, _, err := BuildFull(spec)
	if err != nil {
		t.Fatalf("BuildFull extended failed: %v", err)
	}
	byTag := make(map[string]map[string]interface{}, len(inbs))
	for _, in := range inbs {
		byTag[in["tag"].(string)] = in
	}

	if vmMux, ok := byTag["vmess-grpc"]["multiplex"].(map[string]interface{}); !ok || vmMux["brutal"].(map[string]interface{})["up_mbps"] != 100 {
		t.Errorf("expected vmess multiplex brutal config, got %+v", byTag["vmess-grpc"]["multiplex"])
	}
	if byTag["vmess-grpc"]["routing_mark"] != 255 || byTag["vmess-grpc"]["tcp_fast_open"] != true {
		t.Errorf("expected sockopt common options on vmess-grpc, got %+v", byTag["vmess-grpc"])
	}
	if tr := byTag["vmess-grpc"]["transport"].(map[string]interface{}); tr["type"] != "grpc" || tr["service_name"] != "gun" || tr["permit_without_stream"] != true {
		t.Errorf("unexpected grpc transport: %+v", tr)
	}
	if hy1 := byTag["hy1-in"]; hy1["up_mbps"] != 50 || hy1["down_mbps"] != 100 || hy1["obfs"] != "obfspw" {
		t.Errorf("unexpected hysteria1 inbound fields: %+v", hy1)
	}
	if st := byTag["stls-v3"]; st["version"] != 3 || st["handshake"] == nil {
		t.Errorf("unexpected shadowtls v3 inbound: %+v", st)
	}
	if tuic := byTag["tuic-in"]; tuic["congestion_control"] != "bbr" || tuic["zero_rtt_handshake"] != true {
		t.Errorf("unexpected tuic inbound: %+v", tuic)
	}
	if byTag["tun-srv"]["mtu"] != 1400 || byTag["direct-in"]["override_port"] != 8080 {
		t.Errorf("unexpected tun/direct inbound fields")
	}

	// Verify WS & HTTPUpgrade transports plus Trojan ALPN fallback helper directly.
	trWS := buildTransport(&ast.ServerInboundSpec{
		Transport: "ws",
		StreamSettings: map[string]interface{}{
			"wsSettings": map[string]interface{}{
				"path":                   "/ws",
				"host":                   "cdn.example.com",
				"max_early_data":         2048,
				"early_data_header_name": "Sec-WebSocket-Protocol",
			},
		},
	})
	if trWS["type"] != "ws" || trWS["max_early_data"] != 2048 {
		t.Errorf("unexpected WS transport: %+v", trWS)
	}
	trHU := buildTransport(&ast.ServerInboundSpec{
		Transport: "httpupgrade",
		StreamSettings: map[string]interface{}{
			"httpupgradeSettings": map[string]interface{}{
				"path":    "/hu",
				"host":    "hu.example.com",
				"headers": map[string]interface{}{"X-Test": "1"},
			},
		},
	})
	if trHU["type"] != "httpupgrade" || trHU["host"] != "hu.example.com" {
		t.Errorf("unexpected HTTPUpgrade transport: %+v", trHU)
	}
	trH2 := buildTransport(&ast.ServerInboundSpec{
		Transport: "h2",
		StreamSettings: map[string]interface{}{
			"h2Settings": map[string]interface{}{"path": "/h2", "host": "h2.example.com", "method": "POST"},
		},
	})
	if trH2["type"] != "http" || trH2["method"] != "POST" {
		t.Errorf("unexpected H2 transport: %+v", trH2)
	}

	if parseInboundNetwork("tcp,udp") != "" || parseInboundNetwork("TCP") != "tcp" || parseInboundNetwork("udp") != "udp" {
		t.Errorf("parseInboundNetwork mismatch")
	}
	alpnFB := parseTrojanALPNFallbacks(map[string]interface{}{
		"http/1.1": "127.0.0.1:8080",
		"h2":       map[string]interface{}{"server": "127.0.0.1", "server_port": 8443},
	})
	if alpnFB["http/1.1"].(map[string]interface{})["server_port"] != 8080 || alpnFB["h2"].(map[string]interface{})["server_port"] != 8443 {
		t.Errorf("unexpected ALPN fallback map: %+v", alpnFB)
	}
	if sanitizeACMETag("...") != "default" {
		t.Errorf("expected sanitizeACMETag('...') = 'default'")
	}

	// Strict error checks across protocols lacking required users/handshake.
	strictInvalidCases := []ast.ServerInboundSpec{
		{Tag: "a-empty", Protocol: ast.ProtoAnyTLS, Port: 1},
		{Tag: "n-empty", Protocol: ast.ProtoNaive, Port: 2},
		{Tag: "t-empty", Protocol: ast.ProtoTUIC, Port: 3},
		{Tag: "s-empty", Protocol: ast.ProtoShadowTLS, Port: 4},
	}
	for _, bad := range strictInvalidCases {
		if _, _, _, err := BuildFull(&ast.ConfigSpec{StrictMode: true, ServerInbounds: []ast.ServerInboundSpec{bad}}); err == nil {
			t.Errorf("expected strict mode validation error for %s", bad.Tag)
		}
	}
}

func TestBuildFull_TLSECHHysteriaHydrationAndFallbacks(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "tls-rich",
				Protocol: ast.ProtoTrojan,
				Port:     11001,
				Security: ast.SecurityTLS,
				RawSettings: map[string]interface{}{
					"fallback": "127.0.0.1:80",
					"fallbacks": []interface{}{
						map[string]interface{}{"alpn": "h2", "dest": "127.0.0.1:8443"},
						map[string]interface{}{"dest": "127.0.0.1:8080"},
					},
					"clients": []interface{}{
						map[string]interface{}{"email": "rc1", "password": "pw1"},
					},
				},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"serverName":                      "rich.example.com",
						"alpn":                            []string{"h2", "http/1.1"},
						"minVersion":                      "1.2",
						"maxVersion":                      "1.3",
						"cipherSuites":                    "TLS_AES_128_GCM_SHA256",
						"curvePreferences":                "X25519MLKEM768",
						"clientAuthentication":            "require-and-verify",
						"clientCertificatePath":           "/etc/ca.crt",
						"clientCertificatePublicKeySha256": "abc123",
						"handshakeTimeout":                10,
						"kernelTx":                        true,
						"kernelRx":                        true,
						"certificates": []interface{}{
							map[string]interface{}{"certificateFile": "/etc/cert.pem", "keyFile": "/etc/key.pem"},
						},
						"ech": map[string]interface{}{"enabled": true, "keyPath": "/etc/ech.key"},
					},
				},
			},
			{
				Tag:      "hy2-hydrated",
				Protocol: ast.ProtoHysteria2,
				Port:     11002,
				StreamSettings: map[string]interface{}{
					"hysteria": map[string]interface{}{
						"sni":                   "hy.example.com",
						"certMode":              "acme",
						"acmeDomains":           "hy.example.com",
						"acmeEmail":             "ops@example.com",
						"acmeCa":                "letsencrypt",
						"acmeDir":               "/var/lib/acme",
						"acmeAltPort":           8080,
						"echKeyPath":            "/etc/hy_ech.key",
						"ignoreClientBandwidth": true,
						"obfsType":              "salamander",
						"obfsPassword":          "salamander-pw",
						"upMbps":                150,
						"downMbps":              "300",
						"masqType":              "proxy",
						"masqValue":             "https://example.org",
						"masqStatusCode":        "302",
					},
				},
			},
			{
				Tag:      "ss-2022-raw",
				Protocol: ast.ProtoShadowsocks,
				Port:     11003,
				RawSettings: map[string]interface{}{
					"method":   "2022-blake3-aes-256-gcm",
					"network":  "tcp",
					"password": "srv-password",
					"clients": []interface{}{
						map[string]interface{}{"email": "ss1", "password": "u1pw"},
					},
				},
			},
			{
				Tag:      "ss-legacy",
				Protocol: ast.ProtoShadowsocks,
				Port:     11004,
				RawSettings: map[string]interface{}{
					"cipher":   "aes-256-gcm",
					"password": "legacy-password",
				},
			},
			{
				Tag:      "stls-v2",
				Protocol: ast.ProtoShadowTLS,
				Port:     11005,
				RawSettings: map[string]interface{}{
					"version":  2,
					"password": "v2pw",
					"handshake": map[string]interface{}{
						"server":      "dl.google.com",
						"server_port": 443,
						"detour":      "direct",
					},
				},
			},
		},
	}

	inbs, _, providers, err := BuildFull(spec)
	if err != nil {
		t.Fatalf("BuildFull extended TLS/Hysteria failed: %v", err)
	}
	if len(inbs) != 5 {
		t.Fatalf("expected 5 inbounds, got %d", len(inbs))
	}
	if len(providers) != 1 || providers[0]["email"] != "ops@example.com" {
		t.Errorf("expected ACME provider hydrated from hysteria spec, got %+v", providers)
	}

	tlsObj := inbs[0]["tls"].(map[string]interface{})
	if tlsObj["client_authentication"] != "require-and-verify" || tlsObj["kernel_tx"] != true || tlsObj["ech"] == nil {
		t.Errorf("expected mTLS/kTLS/ECH options in tlsObj, got %+v", tlsObj)
	}
	if inbs[1]["ignore_client_bandwidth"] != true || inbs[1]["up_mbps"] != 150 || inbs[1]["obfs"] == nil {
		t.Errorf("expected hydrated Hysteria2 fields, got %+v", inbs[1])
	}
	if inbs[3]["password"] != "legacy-password" || inbs[2]["users"] == nil {
		t.Errorf("unexpected shadowsocks modes: ss2022=%+v legacy=%+v", inbs[2], inbs[3])
	}
	if inbs[4]["version"] != 2 || inbs[4]["password"] != "v2pw" {
		t.Errorf("unexpected shadowtls v2 inbound: %+v", inbs[4])
	}
	if buildTLS(&ast.ServerInboundSpec{Security: ast.SecurityTLS, CertPath: "/c", KeyPath: "/k"}) == nil {
		t.Errorf("expected buildTLS wrapper to return TLS config")
	}
}

func TestBuildFull_RawClientsQUICWindowsAndWireGuardPeers(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "vless-raw",
				Protocol: ast.ProtoVLESS,
				Port:     12001,
				Security: ast.SecurityReality,
				SNI:      "www.microsoft.com",
				RawSettings: map[string]interface{}{
					"clients": []interface{}{
						map[string]interface{}{"id": "raw-uid-1", "email": "raw@test", "flow": "xtls-rprx-vision"},
					},
				},
			},
			{
				Tag:      "vmess-raw",
				Protocol: ast.ProtoVMess,
				Port:     12002,
				RawSettings: map[string]interface{}{
					"clients": []interface{}{
						map[string]interface{}{"uuid": "raw-vm-1", "email": "vmr@test", "alterId": float64(2)},
					},
				},
			},
			{
				Tag:      "hy2-rawquic",
				Protocol: ast.ProtoHysteria2,
				Port:     12003,
				CertPath: "/etc/c.pem",
				KeyPath:  "/etc/k.pem",
				RawSettings: map[string]interface{}{
					"idle_timeout":              "25s",
					"keep_alive_period":         "8s",
					"stream_receive_window":     1048576,
					"connection_receive_window": 2097152,
					"max_concurrent_streams":    64,
					"initial_packet_size":       1350,
					"disable_path_mtu_discovery": true,
				},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"certificates": []interface{}{
							map[string]interface{}{"certificate": "PEM_CERT", "key": "PEM_KEY"},
						},
						"echServerKeys": "/etc/ech.pem",
					},
				},
			},
			{
				Tag:      "wg-clients",
				Protocol: ast.ProtoWireGuard,
				Port:     12004,
				PrivateKey: "wg-priv",
				Clients: []ast.ServerInboundClient{
					{ID: "p1", Password: "pub1", AllowedIPs: []string{"10.66.66.2/32"}, PreSharedKey: "psk1", KeepAlive: 25},
				},
			},
		},
	}

	inbs, endpoints, _, err := BuildFull(spec)
	if err != nil {
		t.Fatalf("BuildFull raw clients/WireGuard failed: %v", err)
	}
	if len(inbs) != 3 || len(endpoints) != 1 {
		t.Fatalf("expected 3 inbounds and 1 wireguard endpoint, got %d / %d", len(inbs), len(endpoints))
	}
	if u := inbs[0]["users"].([]map[string]interface{})[0]; u["flow"] != "xtls-rprx-vision" {
		t.Errorf("expected vision flow on raw client, got %+v", u)
	}
	if inbs[2]["initial_packet_size"] != 1350 || inbs[2]["tls"].(map[string]interface{})["certificate"] != "PEM_CERT" {
		t.Errorf("unexpected hy2-rawquic options: %+v", inbs[2])
	}
	if peers, ok := endpoints[0]["peers"].([]map[string]interface{}); !ok || len(peers) != 1 || peers[0]["public_key"] != "pub1" {
		t.Errorf("unexpected WireGuard endpoint peers: %+v", endpoints[0])
	}
}
