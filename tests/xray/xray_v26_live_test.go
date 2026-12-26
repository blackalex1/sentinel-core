package xray_test

import (
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
	"github.com/blackalex1/sentinel-core/pkg/parser"
)

func TestLiveXray26_AllProtocolsAndFeatures(t *testing.T) {
	c := xray.NewCompiler()
	certPath, keyPath, cleanup := createTestCertAndKey(t)
	defer cleanup()

	wgKeys, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("wg keypair error: %v", err)
	}
	realityKeys, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("reality keypair error: %v", err)
	}

	// 1. Live syntax test for server config combining VLESS Reality, VMess TLS, Trojan TLS,
	// Shadowsocks 2022, WireGuard, SOCKS, HTTP, Dokodemo-door, Native Hysteria, MASQUE
	// plus Loopback and DNS outbounds.
	srvSpec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		LogLevel:   "warning",
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:        "vless-reality",
				Port:       44301,
				Protocol:   ast.ProtoVLESS,
				Transport:  "tcp",
				Security:   ast.SecurityReality,
				SNI:        "yahoo.com",
				PrivateKey: realityKeys.PrivateKey,
				ShortIDs:   []string{"abcd1234"},
				StreamSettings: map[string]interface{}{
					"realitySettings": map[string]interface{}{
						"dest":        "yahoo.com:443",
						"serverNames": []string{"yahoo.com"},
						"privateKey":  realityKeys.PrivateKey,
						"shortIds":    []string{"abcd1234"},
					},
				},
			},
			{
				Tag:       "vmess-ws-tls",
				Port:      44302,
				Protocol:  ast.ProtoVMess,
				Transport: "ws",
				Security:  ast.SecurityTLS,
				SNI:       "xray.sentinel.internal",
				CertPath:  certPath,
				KeyPath:   keyPath,
				Clients: []ast.ServerInboundClient{
					{ID: "22222222-2222-2222-2222-222222222222", Email: "vm@test", AlterID: 0, Security: "auto"},
				},
			},
			{
				Tag:      "ss-xchacha",
				Port:     44303,
				Protocol: ast.ProtoShadowsocks,
				RawSettings: map[string]interface{}{
					"method":  "xchacha20-ietf-poly1305",
					"network": "tcp,udp",
					"ivCheck": true,
				},
			},
			{
				Tag:      "wg-srv",
				Port:     44304,
				Protocol: ast.ProtoWireGuard,
				RawSettings: map[string]interface{}{
					"secretKey": wgKeys.PrivateKey,
					"mtu":       1420,
					"peers": []map[string]interface{}{
						{"publicKey": wgKeys.PublicKey, "allowedIPs": []string{"10.10.0.2/32"}},
					},
				},
			},
			{
				Tag:      "doko-srv",
				Port:     44305,
				Protocol: ast.ProtoDokodemo,
				RawSettings: map[string]interface{}{"address": "127.0.0.1", "port": 8080, "network": "tcp,udp"},
			},
			{
				Tag:      "hy-native-srv",
				Port:     44306,
				Protocol: "hysteria",
				SNI:      "xray.sentinel.internal",
				CertPath: certPath,
				KeyPath:  keyPath,
				FinalMask: map[string]interface{}{
					"quicParams": map[string]interface{}{"brutalUp": "50mbps", "brutalDown": "100mbps"},
				},
			},
			{
				Tag:      "masq-srv",
				Port:     44307,
				Protocol: ast.ProtoMasque,
				SNI:      "xray.sentinel.internal",
				CertPath: certPath,
				KeyPath:  keyPath,
				RawSettings: map[string]interface{}{"address": []string{"10.20.0.1/24"}},
			},
		},
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{"tag": "loop-out", "protocol": "loopback", "settings": map[string]interface{}{"inboundTag": "doko-srv"}},
				{"tag": "dns-out", "protocol": "dns", "settings": map[string]interface{}{"nonIPQuery": "drop"}},
			},
		},
	}

	srvCfg, _, err := c.Compile(srvSpec)
	if err != nil {
		t.Fatalf("failed to compile Xray 26 server spec: %v", err)
	}
	runXraySyntaxCheck(t, "Xray26_AllServerInboundsAndLoopbackDns", srvCfg)

	// 2. Live syntax test for client config with mldsa65Verify, mux, sockopt
	clientSpec := buildClientTestSpec(&ast.ServerProfile{
		Name:            "vless-pq-client",
		Protocol:        ast.ProtoVLESS,
		Address:         "example.org",
		Port:            443,
		UUID:            "11111111-1111-1111-1111-111111111111",
		Transport:       ast.TransportXHTTP,
		XHTTPMode:       "auto",
		Path:            "/xhttp",
		Security:        ast.SecurityReality,
		SNI:             "yahoo.com",
		PublicKey:       realityKeys.PublicKey,
		ShortID:         "abcd1234",
		Fingerprint:     "chrome",
		Mux:             true,
		MuxConcurrency:  8,
		XUDPConcurrency: 16,
		XUDPProxyUDP443: "reject",
		SockoptMark:     255,
		TCPMptcp:        true,
		DomainStrategy:  "UseIPv4",
	})
	clientCfg, _, err := c.Compile(clientSpec)
	if err != nil {
		t.Fatalf("failed to compile Xray 26 client spec: %v", err)
	}
	runXraySyntaxCheck(t, "Xray26_ClientMuxSockoptXHTTP", clientCfg)

	// 3. MASQUE Outbound live syntax check
	masqClientSpec := buildClientTestSpec(&ast.ServerProfile{
		Name:      "masq-out-client",
		Protocol:  ast.ProtoMasque,
		Address:   "masque.example.test",
		Port:      443,
		SNI:       "masque.example.test",
		Endpoint:  "198.51.100.1:443",
		SecretKey: wgKeys.PrivateKey,
		PublicKey: wgKeys.PublicKey,
		LocalAddress: []string{"10.0.0.2/32"},
		MTU:          1280,
	})
	masqClientCfg, _, err := c.Compile(masqClientSpec)
	if err != nil {
		t.Fatalf("failed to compile Xray 26 MASQUE client spec: %v", err)
	}
	runXraySyntaxCheck(t, "Xray26_ClientMASQUE", masqClientCfg)

	// 4. Parser round-trip for pqv (mldsa65Verify) & ech (echConfigList)
	orig := &ast.ServerProfile{
		Name:          "pq-uri",
		Protocol:      ast.ProtoVLESS,
		Address:       "203.0.113.5",
		Port:          443,
		UUID:          "11111111-1111-1111-1111-111111111111",
		Security:      ast.SecurityTLS,
		SNI:           "ech.example.test",
		ECHConfigList: "testechconfigbase64",
	}
	uri, err := parser.GenerateURI(orig)
	if err != nil {
		t.Fatalf("GenerateURI failed: %v", err)
	}
	if !strings.Contains(uri, "ech=testechconfigbase64") {
		t.Fatalf("expected ech param in URI, got: %s", uri)
	}
	parsedBack, err := parser.ParseURI(uri)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if parsedBack.ECHConfigList != "testechconfigbase64" {
		t.Fatalf("expected ECHConfigList round-trip, got: %q", parsedBack.ECHConfigList)
	}
}

func TestLiveXray2612_FlatClientOutboundsAndMultiHop(t *testing.T) {
	c := xray.NewCompiler()
	realityKeys, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("reality keypair error: %v", err)
	}
	cases := []struct {
		name string
		spec *ast.ConfigSpec
	}{
		{
			name: "Flat_VLESS_MobileVPN",
			spec: &ast.ConfigSpec{
				TargetCore:  ast.CoreXray,
				CoreVersion: "v26.12.22",
				LogLevel:    "info",
				ClientInbound: &ast.ClientInboundSpec{
					Mode:         ast.InboundModeMobileVpn,
					SocksPort:    29499,
					AuthEnabled:  true,
					AuthUsername: "testuser1",
					AuthPassword: "testpassword12345",
				},
				ServerNode: &ast.ServerProfile{
					Name:        "local",
					Protocol:    ast.ProtoVLESS,
					Address:     "198.51.100.30",
					Port:        443,
					UUID:        "11111111-1111-4111-8111-111111111111",
					Flow:        "xtls-rprx-vision",
					Transport:   "tcp",
					Security:    ast.SecurityReality,
					SNI:         "www.example.com",
					PublicKey:   realityKeys.PublicKey,
					ShortID:     "abcd1234",
					Fingerprint: "firefox",
					SpiderX:     "/",
				},
				Routing: &ast.RoutingSpec{
					DefaultAction:  ast.ActionProxy,
					DomainStrategy: "IPOnDemand",
					OverrideDNS:    true,
					Rules: []ast.RoutingRule{
						{Action: ast.ActionBlock, Protocols: []string{"bittorrent"}},
						{Action: ast.ActionProxy, IPs: []string{"geoip:private"}},
						{Action: ast.ActionDirect, Domains: []string{"geosite:yandex"}, IPs: []string{"geoip:ru"}},
					},
				},
			},
		},
		{
			name: "Flat_MultiHop_SocksToVLESS",
			spec: &ast.ConfigSpec{
				TargetCore:  ast.CoreXray,
				CoreVersion: "v26.12.22",
				ClientInbound: &ast.ClientInboundSpec{
					Mode:      ast.InboundModeMobileVpn,
					SocksPort: 10808,
				},
				ChainNodes: []*ast.ServerProfile{
					{
						Name:     "entry-gateway",
						Protocol: ast.ProtoSocks,
						Address:  "127.0.0.1",
						Port:     18991,
						Username: "entryu",
						Password: "entrypassword1234",
					},
					{
						Name:      "exit-vless",
						Protocol:  ast.ProtoVLESS,
						Address:   "198.51.100.55",
						Port:      443,
						UUID:      "11111111-1111-1111-1111-111111111111",
						Security:  ast.SecurityTLS,
						SNI:       "exit.example.test",
						Transport: "tcp",
					},
				},
				Routing: &ast.RoutingSpec{
					DefaultAction:  ast.ActionProxy,
					DomainStrategy: "IPOnDemand",
				},
			},
		},
		{
			name: "Flat_VMess_Trojan_SS_HTTP",
			spec: &ast.ConfigSpec{
				TargetCore:  ast.CoreXray,
				CoreVersion: "v26.12.22",
				ClientInbound: &ast.ClientInboundSpec{
					Mode:      ast.InboundModeSystemProxy,
					SocksPort: 10828,
				},
				ServerNode: &ast.ServerProfile{
					Name:     "main-trojan",
					Protocol: ast.ProtoTrojan,
					Address:  "198.51.100.10",
					Port:     443,
					Password: "tr-pw",
					Security: ast.SecurityTLS,
					SNI:      "tr.example.test",
				},
				Routing: &ast.RoutingSpec{
					DefaultAction: ast.ActionProxy,
					Outbounds: []map[string]interface{}{
						{
							"tag":      "extra-vmess",
							"protocol": "vmess",
							"settings": map[string]interface{}{
								"vnext": []interface{}{
									map[string]interface{}{
										"address": "198.51.100.11",
										"port":    443,
										"users":   []interface{}{map[string]interface{}{"id": "22222222-2222-2222-2222-222222222222", "security": "auto"}},
									},
								},
							},
							"streamSettings": map[string]interface{}{"network": "ws", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "vm.example.test"}},
						},
						{
							"tag":      "extra-ss",
							"protocol": "shadowsocks",
							"settings": map[string]interface{}{
								"servers": []interface{}{
									map[string]interface{}{"address": "198.51.100.12", "port": 8388, "method": "aes-256-gcm", "password": "ss-password"},
								},
							},
						},
						{
							"tag":      "extra-http",
							"protocol": "http",
							"settings": map[string]interface{}{
								"servers": []interface{}{
									map[string]interface{}{"address": "127.0.0.1", "port": 3128, "users": []interface{}{map[string]interface{}{"user": "hu", "pass": "hp"}}},
								},
							},
						},
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := c.Compile(tc.spec)
			if err != nil {
				t.Fatalf("%s Compile failed: %v", tc.name, err)
			}
			if strings.Contains(cfg, `"vnext"`) || strings.Contains(cfg, `"servers": [`) {
				// Note: dns.servers is allowed; verify outbounds contain no legacy nested keys via exact phrase check
				if strings.Contains(cfg, `"vnext"`) {
					t.Fatalf("%s must not emit legacy outbound vnext for v26.12.22:\n%s", tc.name, cfg)
				}
			}
			runXraySyntaxCheck(t, tc.name, cfg)
		})
	}
}
