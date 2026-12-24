package outbounds

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestBuildWithTag_AllCoreProtocols(t *testing.T) {
	if _, err := Build(nil); err == nil {
		t.Fatalf("expected error for nil node profile")
	}
	if _, err := BuildWithTag("bad", &ast.ServerProfile{Protocol: "unknown-proto"}); err == nil {
		t.Fatalf("expected error for unsupported protocol")
	}

	direct, err := BuildWithTag("", &ast.ServerProfile{Name: "my-direct", Protocol: ast.ProtoDirect})
	if err != nil || direct["type"] != "direct" || direct["tag"] != "my-direct" {
		t.Fatalf("unexpected direct outbound: %+v err=%v", direct, err)
	}

	block, err := BuildWithTag("blk", &ast.ServerProfile{Protocol: ast.ProtoBlock})
	if err != nil || block["type"] != "block" || block["tag"] != "blk" {
		t.Fatalf("unexpected block outbound: %+v err=%v", block, err)
	}

	profiles := []struct {
		name string
		node *ast.ServerProfile
		want string
	}{
		{
			name: "vless-reality",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoVLESS, Address: "1.2.3.4", Port: 443, UUID: "11111111-1111-1111-1111-111111111111",
				Transport: "tcp", Security: "reality", SNI: "www.microsoft.com", PublicKey: "pubk", ShortID: "abcd",
			},
			want: "vless",
		},
		{
			name: "vmess-ws",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoVMess, Address: "example.com", Port: 443, UUID: "22222222-2222-2222-2222-222222222222",
				Transport: "ws", Path: "/ws", Host: "example.com", Security: "tls", SNI: "example.com",
			},
			want: "vmess",
		},
		{
			name: "trojan",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoTrojan, Address: "example.com", Port: 443, Password: "secret", Security: "tls", SNI: "example.com",
			},
			want: "trojan",
		},
		{
			name: "shadowsocks",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoShadowsocks, Address: "example.com", Port: 8388, Cipher: "aes-256-gcm", Password: "pw",
			},
			want: "shadowsocks",
		},
		{
			name: "hysteria2",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoHysteria2, Address: "example.com", Port: 443, Password: "pw", SNI: "example.com",
			},
			want: "hysteria2",
		},
		{
			name: "tuic",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoTUIC, Address: "example.com", Port: 443, UUID: "33333333-3333-3333-3333-333333333333", Password: "pw", SNI: "example.com",
			},
			want: "tuic",
		},
		{
			name: "anytls",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoAnyTLS, Address: "example.com", Port: 443, Password: "pw", SNI: "example.com",
			},
			want: "anytls",
		},
		{
			name: "socks5",
			node: &ast.ServerProfile{
				Protocol: "socks5", Address: "127.0.0.1", Port: 1080, Username: "u", Password: "p",
			},
			want: "socks",
		},
		{
			name: "http",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoHTTP, Address: "127.0.0.1", Port: 8080,
			},
			want: "http",
		},
	}

	for _, tc := range profiles {
		out, err := BuildWithTag(tc.name, tc.node)
		if err != nil {
			t.Errorf("%s: BuildWithTag error: %v", tc.name, err)
			continue
		}
		if out["type"] != tc.want || out["tag"] != tc.name {
			t.Errorf("%s: got type=%v tag=%v, want type=%q tag=%q", tc.name, out["type"], out["tag"], tc.want, tc.name)
		}
	}
}

func TestNormalizeWireGuardPeers_AndCompileRaw(t *testing.T) {
	if CompileRaw(nil) != nil {
		t.Errorf("expected nil for nil CompileRaw input")
	}

	peers := NormalizeWireGuardPeers(`[{"publicKey":"pk1","endpoint":"10.0.0.1:51820","allowedIPs":"10.0.0.0/8","keepAlive":25}]`)
	if len(peers) != 1 || peers[0]["address"] != "10.0.0.1" || peers[0]["port"] != 51820 || peers[0]["persistent_keepalive_interval"] != 25 {
		t.Fatalf("unexpected normalized WireGuard peers: %+v", peers)
	}

	rawVLESS := CompileRaw(map[string]interface{}{
		"protocol": "vless",
		"tag":      "raw-vless",
		"settings": `{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}`,
		"stream_settings": map[string]interface{}{
			"network":  "ws",
			"security": "tls",
			"tlsSettings": map[string]interface{}{
				"serverName": "cdn.example.com",
			},
			"wsSettings": map[string]interface{}{
				"path": "/ws",
			},
		},
	})
	if rawVLESS["type"] != "vless" || rawVLESS["tag"] != "raw-vless" || rawVLESS["server"] != "1.2.3.4" {
		t.Fatalf("unexpected CompileRaw VLESS output: %+v", rawVLESS)
	}

	fallback := CompileRaw(map[string]interface{}{"protocol": "weird-custom", "tag": "fb"})
	if fallback["type"] != "direct" || fallback["tag"] != "fb" {
		t.Errorf("expected unknown CompileRaw protocol to fall back to direct, got %+v", fallback)
	}
}

func TestCompileRaw_AllProtocolsTransportsTLSAndDialer(t *testing.T) {
	rawConfigs := []map[string]interface{}{
		{
			"protocol": "anytls",
			"tag":      "raw-anytls",
			"settings": map[string]interface{}{
				"server":                      "any.example.com",
				"port":                        443,
				"password":                    "pw",
				"idle_session_check_interval": "30s",
				"idle_session_timeout":        "1m",
				"min_idle_session":            2,
			},
			"streamSettings": map[string]interface{}{
				"security": "tls",
				"tlsSettings": map[string]interface{}{
					"serverName":               "any.example.com",
					"alpn":                     []string{"h2"},
					"fingerprint":              "chrome",
					"allowInsecure":            true,
					"disableSni":               false,
					"minVersion":               "1.2",
					"maxVersion":               "1.3",
					"cipherSuites":             []string{"TLS_AES_128_GCM_SHA256"},
					"curves":                   []string{"X25519"},
					"pinnedPeerCertSha256":     "pin123",
					"clientCertificatePath":    "/etc/c.crt",
					"clientKeyPath":            "/etc/k.key",
					"fragment":                 true,
					"fragmentFallbackDelay":    "300ms",
					"recordFragment":           true,
					"spoof":                    "noise",
					"spoofMethod":              "chunk",
					"echConfigList":            "base64ech",
					"echQueryServerName":       "ech.example.com",
				},
			},
		},
		{
			"protocol": "naive",
			"tag":      "raw-naive",
			"settings": map[string]interface{}{
				"server":                  "naive.example.com",
				"port":                    443,
				"username":                "u",
				"password":                "p",
				"insecure_concurrency":    4,
				"quic":                    true,
				"quic_congestion_control": "bbr",
				"udp_over_tcp":            true,
				"headers":                 map[string]interface{}{"X-Naive": "1"},
			},
			"streamSettings": map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "naive.example.com"}},
		},
		{
			"protocol": "shadowtls",
			"tag":      "raw-stls",
			"settings": map[string]interface{}{
				"address":           "stls.example.com",
				"port":              443,
				"shadowTlsVersion":  3,
				"shadowTlsPassword": "spw",
				"shadowTlsSni":      "www.microsoft.com",
				"fingerprint":       "firefox",
			},
		},
		{
			"protocol": "tuic",
			"tag":      "raw-tuic",
			"settings": map[string]interface{}{
				"server":             "tuic.example.com",
				"port":               443,
				"uuid":               "11111111-1111-1111-1111-111111111111",
				"password":           "tpw",
				"congestion_control": "bbr",
				"udp_relay_mode":     "quic",
				"zero_rtt_handshake": true,
				"heartbeat":          "10s",
			},
			"streamSettings": map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "tuic.example.com"}},
		},
		{
			"protocol": "hysteria2",
			"tag":      "raw-hy2",
			"settings": map[string]interface{}{
				"server":       "hy2.example.com",
				"port":         443,
				"password":     "hpw",
				"upMbps":       50,
				"downMbps":     100,
				"obfs":         "salamander",
				"obfsPassword": "obpw",
				"serverPorts":  "20000:30000",
				"hopInterval":  "30s",
			},
			"streamSettings": map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "hy2.example.com"}},
		},
		{
			"protocol": "hysteria1",
			"tag":      "raw-hy1",
			"settings": map[string]interface{}{"server": "hy1.example.com", "port": 443, "auth_str": "secret", "up_mbps": 20, "down_mbps": 50},
		},
		{
			"protocol": "vmess",
			"tag":      "raw-vmess-h2",
			"settings": map[string]interface{}{
				"vnext": []interface{}{
					map[string]interface{}{
						"address": "vm.example.com",
						"port":    443,
						"users":   []interface{}{map[string]interface{}{"id": "22222222-2222-2222-2222-222222222222", "security": "auto"}},
					},
				},
				"mux":           true,
				"muxProtocol":   "smux",
				"muxBrutal":     true,
				"muxBrutalUp":   80,
				"muxBrutalDown": 120,
			},
			"streamSettings": map[string]interface{}{
				"network":  "h2",
				"security": "tls",
				"h2Settings": map[string]interface{}{
					"host":         "vm.example.com",
					"path":         "/h2",
					"method":       "PUT",
					"idle_timeout": "15s",
					"ping_timeout": "5s",
				},
			},
		},
		{
			"protocol": "trojan",
			"tag":      "raw-trojan-grpc",
			"settings": map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "tr.example.com", "port": 443, "password": "tpw"}}},
			"streamSettings": map[string]interface{}{
				"network":  "grpc",
				"security": "reality",
				"realitySettings": map[string]interface{}{
					"serverName": "www.microsoft.com",
					"publicKey":  "pbk",
					"shortId":    "abcd",
				},
				"grpcSettings": map[string]interface{}{"serviceName": "gun", "permit_without_stream": true},
			},
		},
		{
			"protocol": "shadowsocks",
			"tag":      "raw-ss",
			"settings": map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "ss.example.com", "port": 8388, "method": "aes-256-gcm", "password": "pw"}}},
		},
		{
			"protocol": "wireguard",
			"tag":      "raw-wg",
			"settings": map[string]interface{}{
				"secretKey":    "privk",
				"address":      []string{"10.0.0.2/32"},
				"mtu":          1280,
				"peers":        `[{"publicKey":"pubk","endpoint":"1.2.3.4:51820"}]`,
			},
		},
		{
			"protocol": "socks5",
			"tag":      "raw-socks",
			"settings": map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "127.0.0.1", "port": 1080, "users": []interface{}{map[string]interface{}{"user": "u", "pass": "p"}}}}},
			"streamSettings": map[string]interface{}{
				"network":             "httpupgrade",
				"httpupgradeSettings": map[string]interface{}{"path": "/hu", "host": "hu.example.com"},
			},
		},
		{
			"protocol": "direct",
			"tag":      "raw-direct",
		},
		{
			"protocol": "block",
			"tag":      "raw-block",
		},
	}

	for _, raw := range rawConfigs {
		out := CompileRaw(raw)
		if out == nil || out["tag"] != raw["tag"] {
			t.Errorf("CompileRaw failed for %v: got %+v", raw["tag"], out)
			continue
		}
		if raw["tag"] == "raw-hy2" {
			ports, _ := out["server_ports"].([]string)
			obfsMap, _ := out["obfs"].(map[string]interface{})
			tlsMap, _ := out["tls"].(map[string]interface{})
			if len(ports) != 1 || ports[0] != "20000:30000" || out["server_port"] != nil {
				t.Errorf("raw-hy2 server_ports mismatch: %+v", out)
			}
			if out["hop_interval"] != "30s" || out["up_mbps"] != 50 || out["down_mbps"] != 100 {
				t.Errorf("raw-hy2 bandwidth/hopInterval mismatch: %+v", out)
			}
			if obfsMap == nil || obfsMap["type"] != "salamander" || obfsMap["password"] != "obpw" {
				t.Errorf("raw-hy2 obfs mismatch: %+v", out)
			}
			if tlsMap == nil || tlsMap["enabled"] != true || tlsMap["server_name"] != "hy2.example.com" || tlsMap["insecure"] != nil {
				t.Errorf("raw-hy2 tls mismatch: %+v", tlsMap)
			}
		}
	}

	// Verify WireGuard AST builder + ECH + Multiplex Brutal + Fallback group builders.
	wgOut, err := buildWireGuardOutbound("wg-ast", &ast.ServerProfile{
		Protocol:      ast.ProtoWireGuard,
		PrivateKey:    "privk",
		PeerPublicKey: "pubk",
		Address:       "1.2.3.4",
		Port:          51820,
		LocalAddress:  []string{"10.0.0.2/32"},
		MTU:           1280,
		ReservedBytes: []int{1, 2, 3},
		Extra:         map[string]interface{}{"allowed_ips": []string{"0.0.0.0/0"}},
	})
	if err != nil || wgOut["type"] != "wireguard" || wgOut["mtu"] != 1280 {
		t.Fatalf("unexpected WireGuard AST outbound: %+v err=%v", wgOut, err)
	}

	// Fallback group builders (Clash selector vs standalone urltest + multi-node).
	node := &ast.ServerProfile{
		Name:                "main-vless",
		Protocol:            ast.ProtoVLESS,
		Address:             "1.2.3.4",
		Port:                443,
		UUID:                "11111111-1111-1111-1111-111111111111",
		BackupOutbounds:     []string{"bk-ext"},
		FallbackStrategy:    "priority",
		HealthCheckInterval: 15,
		Mux:                 true,
		MultiplexProtocol:   "smux",
		MuxPadding:          true,
		MuxBrutal:           true,
		MuxBrutalUp:         100,
		MuxBrutalDown:       200,
	}
	grpSelector, priSelector, err := BuildNodeFallbackWithMode(node, true)
	if err != nil || grpSelector["type"] != "selector" || priSelector["multiplex"] == nil {
		t.Fatalf("unexpected Clash-managed selector fallback: grp=%+v pri=%+v err=%v", grpSelector, priSelector, err)
	}

	grpUrltest, compiledList, err := BuildMultiNodeFallbackWithMode(node, []*ast.ServerProfile{
		{Protocol: ast.ProtoTrojan, Address: "2.3.4.5", Port: 443, Password: "pw", Security: ast.SecurityTLS, SNI: "bk.example.com"},
	}, false)
	if err != nil || grpUrltest["type"] != "urltest" || len(compiledList) != 2 {
		t.Fatalf("unexpected multi-node urltest fallback: grp=%+v count=%d err=%v", grpUrltest, len(compiledList), err)
	}

	rawGroup, rawPri, strat, ok := BuildRawFallbackWithMode(map[string]interface{}{
		"tag":      "raw-fb",
		"protocol": "trojan",
		"settings": map[string]interface{}{
			"address":           "3.4.5.6",
			"port":              443,
			"password":          "pw",
			"backup_outbounds":  []string{"bk-raw"},
			"fallback_strategy": "round_robin",
		},
	}, false)
	if !ok || rawGroup["type"] != "urltest" || rawPri["tag"] != "raw-fb-primary" || strat != "round_robin" {
		t.Errorf("unexpected BuildRawFallbackWithMode: ok=%v grp=%+v pri=%+v strat=%q", ok, rawGroup, rawPri, strat)
	}
	if _, _, hasRawFB := BuildRawFallback(map[string]interface{}{"tag": "no-backups"}); hasRawFB {
		t.Errorf("expected false when no backups present")
	}
}

func TestBuildWithTag_Hysteria2ShadowTLSTransportsAndFallbackWrappers(t *testing.T) {
	// Direct AST builder for ShadowTLS
	stls, err := BuildWithTag("stls-ast", &ast.ServerProfile{
		Protocol:         ast.ProtoShadowTLS,
		Address:          "1.2.3.4",
		Port:             443,
		ShadowTLSVersion: 3,
		ShadowTLSPassword: "stpw",
		ShadowTLSSNI:     "www.microsoft.com",
		Fingerprint:      "chrome",
	})
	if err != nil || stls["type"] != "shadowtls" || stls["version"] != 3 {
		t.Fatalf("unexpected ShadowTLS AST outbound: %+v err=%v", stls, err)
	}

	// Rich Hysteria2 AST (port hopping range -> server_ports, brutal, obfs, QUIC options)
	hy2, err := BuildWithTag("hy2-rich", &ast.ServerProfile{
		Protocol:                    ast.ProtoHysteria2,
		Address:                     "hy2.example.com",
		Port:                        443,
		Username:                    "u",
		Password:                    "p",
		SNI:                         "hy2.example.com",
		PortHopping:                 "40000-50000,60000",
		HopInterval:                 "30s",
		HopIntervalMax:              "60s",
		BandwidthUp:                 "50 mbps",
		BandwidthDown:               "200 mbps",
		ObfsType:                    "salamander",
		ObfsPassword:                "obpw",
		BBRProfile:                  "aggressive",
		BrutalDebug:                 true,
		DisableChromeParrot:         true,
		QUICMaxIdleTimeout:          "30s",
		QUICKeepAlivePeriod:         "10s",
		QUICInitStreamReceiveWindow: 8388608,
		QUICInitConnReceiveWindow:   20971520,
	})
	if err != nil || hy2["up_mbps"] != 50 || hy2["down_mbps"] != 200 || hy2["hop_interval"] != "30s" || hy2["bbr_profile"] != "aggressive" {
		t.Fatalf("unexpected rich Hysteria2 AST outbound: %+v err=%v", hy2, err)
	}

	// All AST transport variants in buildTransport
	trWS := buildTransport(&ast.ServerProfile{
		Transport: "ws", Path: "/ws", Host: "ws.example.com", Headers: map[string]string{"X-A": "1"},
		Extra: map[string]interface{}{"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"},
	})
	trHU := buildTransport(&ast.ServerProfile{Transport: "httpupgrade", Path: "/hu", Host: "hu.example.com", Headers: map[string]string{"X-B": "2"}})
	trGRPC := buildTransport(&ast.ServerProfile{Transport: "grpc", ServiceName: "gun", GRPCIdleTimeout: 15, GRPCHealthCheckTimeout: 5, GRPCPermitWithoutStream: true})
	trH2 := buildTransport(&ast.ServerProfile{
		Transport: "h2", Host: "a.com,b.com", Path: "/h2", Headers: map[string]string{"X-C": "3"},
		Extra: map[string]interface{}{"method": "PUT", "idle_timeout": "20s", "ping_timeout": "10s"},
	})
	if trWS["max_early_data"] != 2048 || trHU["host"] != "hu.example.com" || trGRPC["service_name"] != "gun" || trH2["method"] != "PUT" {
		t.Errorf("unexpected AST buildTransport outputs: ws=%+v hu=%+v grpc=%+v h2=%+v", trWS, trHU, trGRPC, trH2)
	}

	// Standalone fallback wrappers + raw Hysteria2 vnext/servers extraction
	node := &ast.ServerProfile{
		Name: "fb-wrap", Protocol: ast.ProtoTrojan, Address: "1.2.3.4", Port: 443, Password: "pw", Security: "tls", SNI: "1.2.3.4",
		BackupOutbounds: []string{"bk-1"},
	}
	fg := BuildFallbackGroup("fb-wrap", map[string]interface{}{"tag": "fb-wrap-primary"}, []string{"bk-1"}, "", 10, "least_ping")
	nfGrp, nfPri, err := BuildNodeFallback(node)
	mnGrp, mnNodes, err2 := BuildMultiNodeFallback(node, []*ast.ServerProfile{{Protocol: ast.ProtoDirect}})
	if err != nil || err2 != nil || fg["type"] != "urltest" || nfGrp["type"] != "urltest" || nfPri["tag"] != "fb-wrap-primary" || len(mnNodes) != 2 || mnGrp["type"] != "urltest" {
		t.Errorf("unexpected fallback wrapper results: fg=%+v nf=%+v mn=%+v err=%v err2=%v", fg, nfGrp, mnGrp, err, err2)
	}

	rawHyVnext := CompileRaw(map[string]interface{}{
		"protocol": "hysteria2",
		"tag":      "raw-hy2-vnext",
		"settings": map[string]interface{}{
			"vnext": []interface{}{
				map[string]interface{}{"address": "hyv.example.com", "port": 8443, "users": []interface{}{map[string]interface{}{"password": "vpw"}}},
			},
			"obfs": map[string]interface{}{"type": "salamander", "password": "obpw"},
		},
	})
	if rawHyVnext["server"] != "hyv.example.com" || rawHyVnext["server_port"] != 8443 || rawHyVnext["obfs"] == nil {
		t.Errorf("unexpected CompileRaw hysteria2 vnext: %+v", rawHyVnext)
	}
	rawHyHop := CompileRaw(map[string]interface{}{
		"protocol": "hysteria2",
		"tag":      "raw-hy2-hop",
		"settings": map[string]interface{}{
			"server":       "hyh.example.com",
			"port_hopping": "30000-35000",
			"password":     "hpw",
			"hopInterval":  "45s",
		},
	})
	if rawHyHop["server_ports"] == nil || rawHyHop["hop_interval"] != "45s" {
		t.Errorf("unexpected CompileRaw hysteria2 port_hopping: %+v", rawHyHop)
	}

	// Ensure hex leaf-cert SHA-256 (Xray/Hysteria2 format) never leaks into Sing-box SPKI pin field,
	// while valid base64 SPKI SHA-256 pins are preserved.
	hexLeaf := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	spkiB64 := "P3aAdXL5az/NiWhllwtpxevlh8353JgK1PiVXnwWDMY="
	tlsHexOnly := buildTLS(&ast.ServerProfile{
		Protocol:             ast.ProtoHysteria2,
		Security:             ast.SecurityTLS,
		SNI:                  "hy2.test.invalid",
		PinnedPeerCertSha256: hexLeaf,
	})
	if tlsHexOnly["certificate_public_key_sha256"] != nil {
		t.Errorf("buildTLS must not emit 64-hex leaf cert hash into certificate_public_key_sha256: %+v", tlsHexOnly)
	}
	tlsMixed := buildTLS(&ast.ServerProfile{
		Protocol:             ast.ProtoHysteria2,
		Security:             ast.SecurityTLS,
		SNI:                  "hy2.test.invalid",
		PinnedPeerCertSha256: hexLeaf,
		Extra:                map[string]interface{}{"certificatePublicKeySha256": []string{spkiB64}},
	})
	if pins, _ := tlsMixed["certificate_public_key_sha256"].([]string); len(pins) != 1 || pins[0] != spkiB64 {
		t.Errorf("expected valid SPKI pin %q, got %+v", spkiB64, tlsMixed["certificate_public_key_sha256"])
	}
	rawPrioritizeSPKI := CompileRaw(map[string]interface{}{
		"protocol": "hysteria2",
		"tag":      "raw-hy2-spki",
		"settings": map[string]interface{}{"server": "203.0.113.10", "port": 443, "password": "pw"},
		"streamSettings": map[string]interface{}{
			"security": "tls",
			"tlsSettings": map[string]interface{}{
				"serverName":                 "hy2.test.invalid",
				"pinnedPeerCertSha256":       hexLeaf,
				"certificatePublicKeySha256": []string{spkiB64},
			},
		},
	})
	if rawTLS, _ := rawPrioritizeSPKI["tls"].(map[string]interface{}); rawTLS == nil {
		t.Fatalf("expected tls map in raw hysteria2 outbound")
	} else if pins, _ := rawTLS["certificate_public_key_sha256"].([]string); len(pins) != 1 || pins[0] != spkiB64 {
		t.Errorf("expected raw compiler to prioritize valid SPKI pin over hex leaf pin, got %+v", rawTLS["certificate_public_key_sha256"])
	}
}

func TestCompileRaw_Hysteria2ManualParamsBrutalAndNoRealityLeak(t *testing.T) {
	// 1. Manual panel DB payload: single port=443 alongside portHopping, camelCase bandwidth/obfs,
	// plus stale REALITY fields from UI protocol/engine switching.
	rawManual := CompileRaw(map[string]interface{}{
		"protocol": "hysteria2",
		"tag":      "hy2-manual",
		"settings": map[string]interface{}{
			"server":       "hy2.manual.example.com",
			"host":         "hy2.manual.example.com",
			"port":         443,
			"password":     "hy2-auth-secret",
			"portHopping":  "40000-50000",
			"hopInterval":  "45s",
			"upMbps":       75,
			"downMbps":     250,
			"obfs":         "salamander",
			"obfsPassword": "sal-password",
			"sni":          "cdn.hy2.example.com",
			"allowInsecure": false,
		},
		"streamSettings": map[string]interface{}{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]interface{}{
				"serverName": "wrong.reality.example.com",
				"publicKey":  "stale-pbk",
				"shortId":    "abcd",
				"spiderX":    "/",
			},
			"tlsSettings": map[string]interface{}{
				"serverName":    "cdn.hy2.example.com",
				"allowInsecure": false,
			},
		},
	})
	if rawManual["server_port"] != nil {
		t.Fatalf("expected server_port omitted when portHopping is configured, got %+v", rawManual)
	}
	if ports, _ := rawManual["server_ports"].([]string); len(ports) != 1 || ports[0] != "40000:50000" {
		t.Fatalf("expected server_ports=[40000:50000], got %+v", rawManual["server_ports"])
	}
	if rawManual["hop_interval"] != "45s" || rawManual["up_mbps"] != 75 || rawManual["down_mbps"] != 250 {
		t.Fatalf("unexpected bandwidth/hop_interval in compiled HY2: %+v", rawManual)
	}
	if obfs, _ := rawManual["obfs"].(map[string]interface{}); obfs["type"] != "salamander" || obfs["password"] != "sal-password" {
		t.Fatalf("expected salamander obfs preserved, got %+v", rawManual["obfs"])
	}
	tlsMap, _ := rawManual["tls"].(map[string]interface{})
	if tlsMap == nil || tlsMap["enabled"] != true || tlsMap["server_name"] != "cdn.hy2.example.com" || tlsMap["insecure"] != nil || tlsMap["reality"] != nil || tlsMap["utls"] != nil {
		t.Fatalf("expected clean TLS without insecure/reality/utls, got %+v", tlsMap)
	}

	// 2. brutalUp/brutalDown fallback when upMbps/downMbps are not provided, and upMbps precedence when both exist.
	rawBrutal := CompileRaw(map[string]interface{}{
		"protocol": "hysteria2",
		"tag":      "hy2-brutal",
		"settings": map[string]interface{}{
			"server":     "hy2.brutal.example.com",
			"port":       443,
			"password":   "pw",
			"brutalUp":   "60 mbps",
			"brutalDown": "180 mbps",
		},
	})
	if rawBrutal["up_mbps"] != 60 || rawBrutal["down_mbps"] != 180 {
		t.Fatalf("expected brutalUp/brutalDown fallback to up_mbps=60 down_mbps=180, got %+v", rawBrutal)
	}

	// 3. buildHysteria2Outbound ignores stale Security="reality" and uses QuicBrutalUp/Down fallback.
	hyAst, err := buildHysteria2Outbound("hy2-ast-noreality", &ast.ServerProfile{
		Protocol:       ast.ProtoHysteria2,
		Address:        "hy2.ast.example.com",
		Port:           443,
		Password:       "pw",
		Security:       ast.SecurityReality,
		PublicKey:      "stale-pbk",
		ShortID:        "1234",
		SNI:            "hy2.ast.example.com",
		QuicBrutalUp:   "90 mbps",
		QuicBrutalDown: "300 mbps",
	})
	if err != nil {
		t.Fatalf("buildHysteria2Outbound failed: %v", err)
	}
	if hyAst["up_mbps"] != 90 || hyAst["down_mbps"] != 300 {
		t.Fatalf("expected QuicBrutal fallback up_mbps=90 down_mbps=300, got %+v", hyAst)
	}
	if astTLS, _ := hyAst["tls"].(map[string]interface{}); astTLS == nil || astTLS["reality"] != nil || astTLS["utls"] != nil || astTLS["server_name"] != "hy2.ast.example.com" {
		t.Fatalf("expected clean TLS on AST HY2 outbound without reality/utls, got %+v", astTLS)
	}
}
