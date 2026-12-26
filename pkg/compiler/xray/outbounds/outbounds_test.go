package outbounds

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestBuildWithSpec_ProtocolsAndStrictSNI(t *testing.T) {
	if _, err := Build(nil); err == nil {
		t.Fatalf("expected error for nil node")
	}
	if _, err := BuildWithTag("bad", &ast.ServerProfile{Protocol: "unsupported-x"}); err == nil {
		t.Fatalf("expected error for unsupported protocol")
	}

	profiles := []struct {
		name string
		node *ast.ServerProfile
		want string
	}{
		{
			name: "vless-rel",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoVLESS, Address: "1.2.3.4", Port: 443, UUID: "11111111-1111-1111-1111-111111111111",
				Transport: "tcp", Security: "reality", SNI: "www.microsoft.com", PublicKey: "pbk", ShortID: "ab",
			},
			want: "vless",
		},
		{
			name: "vmess-ws",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoVMess, Address: "example.com", Port: 443, UUID: "22222222-2222-2222-2222-222222222222",
				Transport: "ws", Path: "/ws", Security: "tls", SNI: "example.com",
			},
			want: "vmess",
		},
		{
			name: "trojan",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoTrojan, Address: "example.com", Port: 443, Password: "pw", Security: "tls", SNI: "example.com",
			},
			want: "trojan",
		},
		{
			name: "ss",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoShadowsocks, Address: "example.com", Port: 8388, Cipher: "aes-256-gcm", Password: "pw",
			},
			want: "shadowsocks",
		},
		{
			name: "hysteria2",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoHysteria2, Address: "example.com", Port: 443, Password: "pw", SNI: "example.com",
				PortHopping: "20000-30000",
			},
			want: "hysteria",
		},
		{
			name: "wg",
			node: &ast.ServerProfile{
				Protocol: ast.ProtoWireGuard, Address: "example.com", Port: 51820, PrivateKey: "priv", PeerPublicKey: "pub",
			},
			want: "wireguard",
		},
		{
			name: "freedom",
			node: &ast.ServerProfile{Protocol: "freedom"},
			want: "freedom",
		},
		{
			name: "blackhole",
			node: &ast.ServerProfile{Protocol: "blackhole"},
			want: "blackhole",
		},
		{
			name: "dns",
			node: &ast.ServerProfile{Protocol: ast.ProtoDNS},
			want: "dns",
		},
	}

	for _, tc := range profiles {
		out, err := BuildWithCoreVersion(tc.name, tc.node, "v26.10.0")
		if err != nil {
			t.Errorf("%s: BuildWithCoreVersion error: %v", tc.name, err)
			continue
		}
		if out["protocol"] != tc.want || out["tag"] != tc.name {
			t.Errorf("%s: got protocol=%v tag=%v, want protocol=%q tag=%q", tc.name, out["protocol"], out["tag"], tc.want, tc.name)
		}
	}
}

func TestFallbackHelpers_BalancerAndObservatory(t *testing.T) {
	backups, pURL, pInt, strat := ExtractFallbackSettings(map[string]interface{}{
		"fallback_outbound":     "bk-1",
		"backup_outbounds":      []interface{}{"primary", "bk-1", "bk-2"},
		"health_check_url":      "https://cp.cloudflare.com",
		"health_check_interval": 20,
		"fallback_strategy":     "least_ping",
	}, "primary")
	if len(backups) != 2 || backups[0] != "bk-1" || backups[1] != "bk-2" {
		t.Errorf("unexpected extracted backups: %v", backups)
	}
	if pURL != "https://cp.cloudflare.com" || pInt != "20s" || strat != "least_ping" {
		t.Errorf("unexpected extracted fallback fields: url=%q int=%q strat=%q", pURL, pInt, strat)
	}

	bLeast := BuildBalancer("p", "bal-p", backups, "least_ping")
	if bLeast["strategy"].(map[string]interface{})["type"] != "leastPing" {
		t.Errorf("expected leastPing balancer strategy, got %+v", bLeast)
	}
	bPriority := BuildBalancer("p", "bal-p", backups, "priority")
	if bPriority["fallbackTag"] != "bk-1" {
		t.Errorf("expected fallbackTag=bk-1 for strict priority balancer, got %+v", bPriority)
	}
	bRR := BuildBalancer("p", "bal-p", backups, "round_robin")
	if bRR["strategy"].(map[string]interface{})["type"] != "random" {
		t.Errorf("expected random balancer strategy for round_robin, got %+v", bRR)
	}

	if BuildObservatory(nil, "http://test", "10s") != nil {
		t.Errorf("expected nil observatory for empty subjects")
	}
	obs := BuildObservatory([]string{"a", "b", "a", ""}, "http://test", "10s")
	subs := obs["subjectSelector"].([]string)
	if len(subs) != 2 || subs[0] != "a" || subs[1] != "b" {
		t.Errorf("unexpected deduplicated observatory subjects: %v", subs)
	}
}

func TestBuildWithSpec_TransportsTLSOptionsExtraProtocolsAndStrict(t *testing.T) {
	// Loopback, SOCKS5, HTTP+TLS, MASQUE, XHTTP+PQC+Mux+Sockopt, gRPC, HTTPUpgrade, mKCP, TCP-HTTP, Hysteria2 v26.10+ vs <26.10
	if _, err := BuildWithSpec("lb-bad", &ast.ServerProfile{Protocol: ast.ProtoLoopback}, "", false); err == nil {
		t.Errorf("expected error for loopback without inboundTag")
	}
	lb, err := BuildWithSpec("lb-ok", &ast.ServerProfile{Protocol: ast.ProtoLoopback, InboundTag: "socks-in"}, "", false)
	if err != nil || lb["settings"].(map[string]interface{})["inboundTag"] != "socks-in" {
		t.Fatalf("unexpected loopback outbound: %+v err=%v", lb, err)
	}

	masque, err := BuildWithSpec("mq", &ast.ServerProfile{
		Protocol: ast.ProtoMasque, Address: "mq.example.com", Port: 443, SNI: "mq.example.com",
		SecretKey: "sk", PublicKey: "pk", LocalAddress: []string{"10.0.0.2/32"}, MTU: 1380,
	}, "", true)
	if err != nil || masque["protocol"] != "masque" || masque["streamSettings"].(map[string]interface{})["network"] != "masque" {
		t.Fatalf("unexpected masque outbound: %+v err=%v", masque, err)
	}
	if _, err := BuildWithSpec("mq-nosni", &ast.ServerProfile{Protocol: ast.ProtoMasque, Address: "1.2.3.4", Port: 443}, "", true); err == nil {
		t.Errorf("expected strictSNI error for masque without SNI")
	}

	socksOut, err := BuildWithSpec("sk", &ast.ServerProfile{
		Protocol: ast.ProtoSocks, Address: "127.0.0.1", Port: 1080, Username: "u", Password: "p", UserLevel: 2,
		Transport: "ws", Path: "/ws", Security: "tls", SNI: "ws.example.com",
	}, "", true)
	if err != nil || socksOut["protocol"] != "socks" || socksOut["streamSettings"].(map[string]interface{})["network"] != "ws" {
		t.Fatalf("unexpected socks outbound: %+v err=%v", socksOut, err)
	}
	httpOut, err := BuildWithSpec("ht", &ast.ServerProfile{
		Protocol: ast.ProtoHTTP, Address: "proxy.example.com", Port: 8443, Username: "u", Password: "p", Security: "tls", SNI: "proxy.example.com",
	}, "", true)
	if err != nil || httpOut["protocol"] != "http" {
		t.Fatalf("unexpected http outbound: %+v err=%v", httpOut, err)
	}

	// Transport + Security + Mux + Sockopt permutations via BuildStreamSettingsWithErr & BuildWithSpec
	richVLESS, err := BuildWithSpec("vless-full", &ast.ServerProfile{
		Protocol: ast.ProtoVLESS, Address: "edge.example.com", Port: 443, UUID: "11111111-1111-1111-1111-111111111111",
		Transport: "h2", XHTTPMode: "stream-one", Path: "/xhttp", Host: "edge.example.com",
		Security: "tls", SNI: "edge.example.com", ALPN: []string{"h2"}, PinnedPeerCertSha256: "pinsha",
		DisableSystemRoot: true, ECHConfigList: "echb64", MinVersion: "1.2", MaxVersion: "1.3",
		CipherSuites: "TLS_AES_128_GCM_SHA256", PostQuantum: true,
		Extra: map[string]interface{}{"xhttpExtra": map[string]interface{}{"xPaddingBytes": "100-200"}},
		Mux: true, MuxConcurrency: 12, XUDPConcurrency: 16, XUDPProxyUDP443: "reject",
		SockoptMark: 255, TCPFastOpen: true, DialerProxy: "relay-1", InterfaceName: "eth0",
		DomainStrategy: "UseIPv4", TCPMptcp: true, FinalMask: map[string]interface{}{"tcp": []interface{}{}},
	}, "", true)
	if err != nil {
		t.Fatalf("vless-full failed: %v", err)
	}
	vsStream := richVLESS["streamSettings"].(map[string]interface{})
	if vsStream["network"] != "xhttp" || vsStream["sockopt"] == nil || richVLESS["mux"] == nil {
		t.Errorf("expected xhttp+sockopt+mux on vless-full: %+v", richVLESS)
	}

	grpcStream, err := BuildStreamSettingsWithErr(&ast.ServerProfile{
		Protocol: ast.ProtoVLESS, Transport: "grpc", ServiceName: "gun", MultiMode: true,
		Authority: "grpc.example.com", GRPCIdleTimeout: 60, GRPCHealthCheckTimeout: 20,
		GRPCPermitWithoutStream: true, GRPCInitialWindowsSize: 65536,
		Security: "reality", SNI: "www.microsoft.com", PublicKey: "pbk", Mldsa65Verify: "mldsa", PostQuantum: true,
	}, true)
	if err != nil || grpcStream["grpcSettings"].(map[string]interface{})["multiMode"] != true || grpcStream["realitySettings"].(map[string]interface{})["mldsa65Verify"] != "mldsa" {
		t.Errorf("unexpected grpc+reality streamSettings: %+v err=%v", grpcStream, err)
	}

	huStream, err := BuildStreamSettingsWithErr(&ast.ServerProfile{
		Protocol: ast.ProtoVLESS, Transport: "httpupgrade", Path: "/hu", Host: "hu.example.com",
		Headers: map[string]string{"X-Hdr": "val"}, AcceptProxyProtocol: true,
	}, false)
	if err != nil || huStream["httpupgradeSettings"].(map[string]interface{})["acceptProxyProtocol"] != true {
		t.Errorf("unexpected httpupgrade streamSettings: %+v err=%v", huStream, err)
	}

	kcpStream, err := BuildStreamSettingsWithErr(&ast.ServerProfile{
		Protocol: ast.ProtoVLESS, Transport: "kcp", HeaderType: "srtp", Seed: "seed1",
		MKCPMTU: 1350, MKCPTTI: 20, MKCPUplinkCapacity: 12, MKCPDownlinkCapacity: 50,
		MKCPReadBufferSize: 2, MKCPWriteBufferSize: 2, MKCPCongestion: true,
	}, false)
	if err != nil || kcpStream["network"] != "mkcp" || kcpStream["kcpSettings"].(map[string]interface{})["congestion"] != true {
		t.Errorf("unexpected mkcp streamSettings: %+v err=%v", kcpStream, err)
	}

	tcpHTTPStream, err := BuildStreamSettingsWithErr(&ast.ServerProfile{
		Protocol: ast.ProtoVLESS, Transport: "tcp", HeaderType: "http", Path: "/get", Host: "fake.example.com",
		Headers: map[string]string{"User-Agent": "curl"}, AcceptProxyProtocol: true,
	}, false)
	if err != nil || tcpHTTPStream["tcpSettings"].(map[string]interface{})["header"].(map[string]interface{})["type"] != "http" {
		t.Errorf("unexpected tcp-http streamSettings: %+v err=%v", tcpHTTPStream, err)
	}

	// Hysteria2: v26.10+ includes udphop finalmask for public server, <26.10 omits udphop; strictSNI fails without SNI & pin.
	hyNew, err := BuildWithSpec("hy-new", &ast.ServerProfile{
		Protocol: ast.ProtoHysteria2, Address: "hy.example.com", Port: 443, Username: "u", Password: "p",
		SNI: "hy.example.com", ObfsPassword: "obfs", PortHopping: "20000-30000",
		BandwidthUp: "50", BandwidthDown: "100 mbps",
	}, "v26.10.0", true)
	if err != nil {
		t.Fatalf("hy-new failed: %v", err)
	}
	fmNew := hyNew["streamSettings"].(map[string]interface{})["finalmask"].(map[string]interface{})
	if len(fmNew["udp"].([]map[string]interface{})) != 2 || fmNew["quicParams"] == nil {
		t.Errorf("expected salamander + udphop + quicParams on v26.10.0 Hysteria2, got %+v", fmNew)
	}
	hyOld, err := BuildWithSpec("hy-old", &ast.ServerProfile{
		Protocol: ast.ProtoHysteria2, Address: "hy.example.com", Port: 443, Password: "p",
		SNI: "hy.example.com", ObfsPassword: "obfs", PortHopping: "20000-30000",
	}, "v26.9.0", true)
	if err != nil {
		t.Fatalf("hy-old failed: %v", err)
	}
	fmOld := hyOld["streamSettings"].(map[string]interface{})["finalmask"].(map[string]interface{})
	if len(fmOld["udp"].([]map[string]interface{})) != 1 {
		t.Errorf("expected only salamander (no udphop) on v26.9.0, got %+v", fmOld)
	}
	if _, err := BuildWithSpec("hy-strict-fail", &ast.ServerProfile{Protocol: ast.ProtoHysteria2, Address: "1.2.3.4", Port: 443}, "v26.10.0", true); err == nil {
		t.Errorf("expected strictSNI error for Hysteria2 without SNI or pin")
	}
	if _, err := BuildWithSpec("tls-strict-fail", &ast.ServerProfile{Name: "tls-bad", Protocol: ast.ProtoTrojan, Security: "tls"}, "", true); err == nil {
		t.Errorf("expected strictSNI error for Trojan TLS without SNI")
	}
}

func TestBuildWithSpec_FlatOutboundsForXray2612AndLegacyForPre2612(t *testing.T) {
	nodes := []*ast.ServerProfile{
		{
			Name: "vl", Protocol: ast.ProtoVLESS, Address: "198.51.100.1", Port: 443,
			UUID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision", Security: "reality", SNI: "a.test", PublicKey: "pk",
		},
		{
			Name: "vm", Protocol: ast.ProtoVMess, Address: "198.51.100.2", Port: 443,
			UUID: "22222222-2222-2222-2222-222222222222", Cipher: "aes-128-gcm", Security: "tls", SNI: "b.test",
		},
		{
			Name: "tr", Protocol: ast.ProtoTrojan, Address: "198.51.100.3", Port: 443,
			Password: "tr-pw", Security: "tls", SNI: "c.test",
		},
		{
			Name: "ss", Protocol: ast.ProtoShadowsocks, Address: "198.51.100.4", Port: 8388,
			Cipher: "aes-256-gcm", Password: "ss-pw",
		},
		{
			Name: "sk", Protocol: ast.ProtoSocks, Address: "127.0.0.1", Port: 18080,
			Username: "su", Password: "sp",
		},
		{
			Name: "ht", Protocol: ast.ProtoHTTP, Address: "127.0.0.1", Port: 18081,
			Username: "hu", Password: "hp",
		},
	}

	for _, n := range nodes {
		flatOut, err := BuildWithCoreVersion(n.Name, n, "v26.12.22")
		if err != nil {
			t.Fatalf("%s v26.12.22 error: %v", n.Name, err)
		}
		flatSettings := flatOut["settings"].(map[string]interface{})
		if _, hasVnext := flatSettings["vnext"]; hasVnext {
			t.Fatalf("%s on v26.12.22 must not emit settings.vnext: %+v", n.Name, flatSettings)
		}
		if _, hasServers := flatSettings["servers"]; hasServers {
			t.Fatalf("%s on v26.12.22 must not emit settings.servers: %+v", n.Name, flatSettings)
		}
		if flatSettings["address"] != n.Address || flatSettings["port"] != n.Port {
			t.Fatalf("%s on v26.12.22 missing flat address/port: %+v", n.Name, flatSettings)
		}

		legacyOut, err := BuildWithCoreVersion(n.Name, n, "v26.11.9")
		if err != nil {
			t.Fatalf("%s v26.11.9 error: %v", n.Name, err)
		}
		legacySettings := legacyOut["settings"].(map[string]interface{})
		switch n.Protocol {
		case ast.ProtoVLESS, ast.ProtoVMess:
			if _, hasVnext := legacySettings["vnext"]; !hasVnext {
				t.Fatalf("%s on v26.11.9 should preserve settings.vnext: %+v", n.Name, legacySettings)
			}
		default:
			if _, hasServers := legacySettings["servers"]; !hasServers {
				t.Fatalf("%s on v26.11.9 should preserve settings.servers: %+v", n.Name, legacySettings)
			}
		}
	}
}
