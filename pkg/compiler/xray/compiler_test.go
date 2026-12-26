package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	xroutbounds "github.com/blackalex1/sentinel-core/pkg/compiler/xray/outbounds"
)

func TestXrayCompiler_NilSpec(t *testing.T) {
	c := NewCompiler()
	_, _, err := c.Compile(nil)
	if err == nil {
		t.Fatal("expected error when spec is nil, got nil")
	}
}

func TestXrayCompiler_ServerNodeNegotiationFailure(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Protocol: "unsupported_protocol_xyz",
			Address:  "198.51.100.1",
			Port:     443,
		},
	}
	_, _, err := c.Compile(spec)
	if err == nil {
		t.Fatal("expected error on unsupported protocol in strict mode, got nil")
	}
}

func TestXrayCompiler_BuildXrayOutbound_Protocols(t *testing.T) {
	// Nil node
	_, err := xroutbounds.Build(nil)
	if err == nil {
		t.Fatal("expected error for nil node in BuildXrayOutbound")
	}

	// Unsupported protocol
	_, err = xroutbounds.Build(&ast.ServerProfile{Protocol: "unknown_proto"})
	if err == nil {
		t.Fatal("expected error for unknown protocol in BuildXrayOutbound")
	}

	// 1. VLESS Outbound with TCP & TLS
	vlessNode := &ast.ServerProfile{
		Name:        "my-vless-node",
		Protocol:    ast.ProtoVLESS,
		Address:     "vless.example.com",
		Port:        443,
		UUID:        "e99dc462-8409-4e45-bf28-665544332211",
		Flow:        "xtls-rprx-vision",
		Transport:   ast.TransportTCP,
		Security:    ast.SecurityTLS,
		SNI:         "vless.example.com",
		ALPN:        []string{"h2", "http/1.1"},
		PostQuantum: true,
	}
	obVless, err := xroutbounds.Build(vlessNode)
	if err != nil {
		t.Fatalf("failed to build VLESS outbound: %v", err)
	}
	if obVless["tag"] != "my-vless-node" || obVless["protocol"] != "vless" {
		t.Errorf("unexpected vless outbound: %+v", obVless)
	}

	// 2. VLESS Outbound with Reality & gRPC & PostQuantum
	vlessRealityGrpc := &ast.ServerProfile{
		Protocol:    ast.ProtoVLESS,
		Address:     "reality.example.com",
		Port:        443,
		UUID:        "e99dc462-8409-4e45-bf28-665544332211",
		Transport:   ast.TransportGRPC,
		ServiceName: "grpc-service-test",
		Security:    ast.SecurityReality,
		SNI:         "gateway.icloud.com",
		PublicKey:   "abcdef1234567890=",
		ShortID:     "12345678",
		SpiderX:     "/path",
		Fingerprint: "chrome",
		PostQuantum: true,
	}
	obReality, err := xroutbounds.Build(vlessRealityGrpc)
	if err != nil {
		t.Fatalf("failed to build Reality gRPC outbound: %v", err)
	}
	ss := obReality["streamSettings"].(map[string]interface{})
	if ss["security"] != "reality" || ss["network"] != "grpc" {
		t.Errorf("expected reality security and grpc network: %+v", ss)
	}
	grpcSettings := ss["grpcSettings"].(map[string]interface{})
	if grpcSettings["serviceName"] != "grpc-service-test" {
		t.Errorf("expected grpc serviceName: %+v", grpcSettings)
	}

	// 3. VLESS Outbound with WS transport and Host header
	vlessWs := &ast.ServerProfile{
		Protocol:  ast.ProtoVLESS,
		Address:   "ws.example.com",
		Port:      443,
		UUID:      "e99dc462-8409-4e45-bf28-665544332211",
		Transport: ast.TransportWS,
		Path:      "/ws-path",
		Host:      "ws.example.com",
		Security:  ast.SecurityTLS,
		SNI:       "ws.example.com",
	}
	obWs, err := xroutbounds.Build(vlessWs)
	if err != nil {
		t.Fatalf("failed to build WS outbound: %v", err)
	}
	wsSettings := obWs["streamSettings"].(map[string]interface{})["wsSettings"].(map[string]interface{})
	if wsSettings["path"] != "/ws-path" {
		t.Errorf("expected ws path /ws-path: %+v", wsSettings)
	}

	// 4. VLESS Outbound with xHTTP / splitHTTP transport
	vlessXhttp := &ast.ServerProfile{
		Protocol:  ast.ProtoVLESS,
		Address:   "xhttp.example.com",
		Port:      443,
		UUID:      "e99dc462-8409-4e45-bf28-665544332211",
		Transport: ast.TransportXHTTP,
		Path:      "/xhttp-path",
		Host:      "xhttp.example.com",
	}
	obXhttp, err := xroutbounds.Build(vlessXhttp)
	if err != nil {
		t.Fatalf("failed to build xHTTP outbound: %v", err)
	}
	xhttpSettings := obXhttp["streamSettings"].(map[string]interface{})["xhttpSettings"].(map[string]interface{})
	if xhttpSettings["mode"] != "auto" || xhttpSettings["path"] != "/xhttp-path" {
		t.Errorf("expected xhttp mode auto: %+v", xhttpSettings)
	}

	// 5. VMess Outbound
	vmessNode := &ast.ServerProfile{
		Protocol: ast.ProtoVMess,
		Address:  "vmess.example.com",
		Port:     443,
		UUID:     "e99dc462-8409-4e45-bf28-665544332211",
	}
	obVmess, err := xroutbounds.Build(vmessNode)
	if err != nil {
		t.Fatalf("failed to build VMess outbound: %v", err)
	}
	if obVmess["protocol"] != "vmess" {
		t.Errorf("expected vmess protocol: %+v", obVmess)
	}

	// 6. Trojan Outbound
	trojanNode := &ast.ServerProfile{
		Protocol: ast.ProtoTrojan,
		Address:  "trojan.example.com",
		Port:     443,
		Password: "trojan-password",
	}
	obTrojan, err := xroutbounds.Build(trojanNode)
	if err != nil {
		t.Fatalf("failed to build Trojan outbound: %v", err)
	}
	if obTrojan["protocol"] != "trojan" {
		t.Errorf("expected trojan protocol: %+v", obTrojan)
	}

	// 7. Shadowsocks Outbound (custom cipher and default)
	ssNodeCustom := &ast.ServerProfile{
		Protocol: ast.ProtoShadowsocks,
		Address:  "ss.example.com",
		Port:     8388,
		Password: "ss-password",
		Cipher:   "aes-256-gcm",
	}
	obSSCustom, err := xroutbounds.Build(ssNodeCustom)
	if err != nil {
		t.Fatalf("failed to build SS outbound: %v", err)
	}
	serversSS := obSSCustom["settings"].(map[string]interface{})["servers"].([]map[string]interface{})
	if serversSS[0]["method"] != "aes-256-gcm" {
		t.Errorf("expected aes-256-gcm method: %+v", serversSS)
	}

	ssNodeDefault := &ast.ServerProfile{
		Protocol: ast.ProtoShadowsocks,
		Address:  "ss.example.com",
		Port:     8388,
		Password: "ss-password",
	}
	obSSDef, _ := xroutbounds.Build(ssNodeDefault)
	serversSSDef := obSSDef["settings"].(map[string]interface{})["servers"].([]map[string]interface{})
	if serversSSDef[0]["method"] != "2022-blake3-aes-128-gcm" {
		t.Errorf("expected default ss method: %+v", serversSSDef)
	}

	// 8. WireGuard Outbound
	wgNode := &ast.ServerProfile{
		Protocol:      ast.ProtoWireGuard,
		Address:       "wg.example.com",
		Port:          51820,
		PrivateKey:    "privkey123",
		PeerPublicKey: "pubkey123",
		PreSharedKey:  "psk123",
		LocalAddress:  []string{"10.0.0.2/32"},
		MTU:           1420,
	}
	obWg, err := xroutbounds.Build(wgNode)
	if err != nil {
		t.Fatalf("failed to build WireGuard outbound: %v", err)
	}
	if obWg["protocol"] != "wireguard" {
		t.Errorf("expected wireguard protocol: %+v", obWg)
	}

	// 9. Hysteria 2 Outbound
	hy2NodeRemote := &ast.ServerProfile{
		Protocol:             ast.ProtoHysteria2,
		Address:              "hy2.example.com",
		Port:                 8443,
		Password:             "dummy_secret_password_123",
		SNI:                  "sni.example.com",
		PinnedPeerCertSha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ObfsPassword:         "obfsSecret123",
		PortHopping:          "2443-8443",
		BandwidthUp:          "100",
		BandwidthDown:        "200",
	}
	obHy2Remote, err := xroutbounds.Build(hy2NodeRemote)
	if err != nil {
		t.Fatalf("failed to build Hysteria2 remote outbound: %v", err)
	}
	if obHy2Remote["protocol"] != "hysteria" {
		t.Errorf("expected hysteria protocol for hy2 remote outbound: %+v", obHy2Remote)
	}
	streamSettings, ok := obHy2Remote["streamSettings"].(map[string]interface{})
	if !ok || streamSettings["network"] != "hysteria" {
		t.Errorf("expected hysteria stream network: %+v", streamSettings)
	}
	finalmask, ok := streamSettings["finalmask"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected finalmask in streamSettings: %+v", streamSettings)
	}
	udpMasks, ok := finalmask["udp"].([]map[string]interface{})
	if !ok || len(udpMasks) != 1 {
		t.Fatalf("expected 1 default udp mask (salamander only without coreVersion 26.10+): %+v", finalmask)
	}
	if udpMasks[0]["type"] != "salamander" {
		t.Errorf("expected salamander mask, got %+v", udpMasks[0])
	}
	if salSettings, ok := udpMasks[0]["settings"].(map[string]interface{}); !ok || salSettings["password"] != "obfsSecret123" {
		t.Errorf("expected salamander password in finalmask.udp: %+v", udpMasks[0])
	}

	obHy2V2610, err := xroutbounds.BuildWithCoreVersion("hy2", hy2NodeRemote, "v26.10.17")
	if err != nil {
		t.Fatalf("failed to build Hysteria2 26.10 outbound: %v", err)
	}
	fm2610 := obHy2V2610["streamSettings"].(map[string]interface{})["finalmask"].(map[string]interface{})
	udp2610 := fm2610["udp"].([]map[string]interface{})
	if len(udp2610) != 2 || udp2610[1]["type"] != "udphop" {
		t.Fatalf("expected salamander + udphop for coreVersion 26.10.17, got %+v", udp2610)
	}
	if hopSettings, ok := udp2610[1]["settings"].(map[string]interface{}); !ok || hopSettings["ports"] != "2443-8443" || hopSettings["mode"] != "intervalremote" {
		t.Errorf("expected udphop settings in finalmask.udp: %+v", udp2610[1])
	}

	// 10. Direct and Block
	obDirect, err := xroutbounds.Build(&ast.ServerProfile{Protocol: ast.ProtoDirect})
	if err != nil || obDirect["protocol"] != "freedom" {
		t.Errorf("expected freedom outbound: %+v", obDirect)
	}
	obBlock, err := xroutbounds.Build(&ast.ServerProfile{Protocol: ast.ProtoBlock})
	if err != nil || obBlock["protocol"] != "blackhole" {
		t.Errorf("expected blackhole outbound: %+v", obBlock)
	}
}

func TestXrayCompiler_ClientInbounds(t *testing.T) {
	c := NewCompiler()

	// 1. SOCKS with auth and HTTP inbound
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ClientInbound: &ast.ClientInboundSpec{
			ListenAddress: "127.0.0.1",
			SocksPort:     10808,
			HTTPPort:      10809,
			AuthEnabled:   true,
			AuthUsername:  "sentinel",
			AuthPassword:  "secret",
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile client inbounds: %v", err)
	}

	if !strings.Contains(cfg, `"tag": "socks-in"`) || !strings.Contains(cfg, `"tag": "http-in"`) {
		t.Errorf("expected socks-in and http-in tags, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"user": "sentinel"`) || !strings.Contains(cfg, `"pass": "secret"`) {
		t.Errorf("expected auth credentials in socks-in, got:\n%s", cfg)
	}

	// 2. Default fallback inbound when ClientInbound is nil
	specEmpty := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
	}
	cfgEmpty, _, err := c.Compile(specEmpty)
	if err != nil {
		t.Fatalf("failed to compile empty spec: %v", err)
	}
	if !strings.Contains(cfgEmpty, `"tag": "socks-in"`) || !strings.Contains(cfgEmpty, `10808`) {
		t.Errorf("expected default socks-in 10808 inbound, got:\n%s", cfgEmpty)
	}
}

func TestXrayCompiler_ServerInbounds_AllProtocols(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerInbounds: []ast.ServerInboundSpec{
			// VLESS with TLS and fallbacks
			{
				Tag:           "vless-tls-in",
				Protocol:      "vless",
				Port:          443,
				ListenAddress: "0.0.0.0",
				Security:      "tls",
				SNI:           "tls.example.com",
				CertPath:      "/etc/ssl/cert.pem",
				KeyPath:       "/etc/ssl/key.pem",
				Clients: []ast.ServerInboundClient{
					{UUID: "uuid-1", Email: "vless-user@test.com", Flow: "xtls-rprx-vision"},
				},
				Fallbacks: []map[string]interface{}{
					{"dest": 8080, "xver": 1},
				},
			},
			// VLESS with Reality
			{
				Tag:        "vless-reality-in",
				Protocol:   "vless",
				Port:       8443,
				Security:   "reality",
				SNI:        "gateway.icloud.com",
				PrivateKey: "private-key-base64",
				ShortIDs:   []string{"12345678", "abcdef12"},
				Clients: []ast.ServerInboundClient{
					{UUID: "uuid-2", Email: "reality-user@test.com"},
				},
			},
			// Trojan
			{
				Tag:      "trojan-in",
				Protocol: "trojan",
				Port:     9443,
				Clients: []ast.ServerInboundClient{
					{Password: "trojan-pass-1", Email: "trojan-user@test.com"},
				},
			},
			// VMess
			{
				Tag:      "vmess-in",
				Protocol: "vmess",
				Port:     10443,
				Clients: []ast.ServerInboundClient{
					{UUID: "uuid-3", Email: "vmess-user@test.com"},
				},
			},
			// Shadowsocks
			{
				Tag:      "ss-in",
				Protocol: "shadowsocks",
				Port:     11443,
				Clients: []ast.ServerInboundClient{
					{Password: "ss-password-123"},
				},
				RawSettings: map[string]interface{}{
					"method": "aes-128-gcm",
				},
			},
			// SOCKS
			{
				Tag:      "socks-server-in",
				Protocol: "socks",
				Port:     12443,
				Sniffing: map[string]interface{}{
					"enabled":      false,
					"destOverride": []string{"http"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile server inbounds: %v", err)
	}

	expectedSnippets := []string{
		"vless-tls-in",
		"vless-reality-in",
		"trojan-in",
		"vmess-in",
		"ss-in",
		"socks-server-in",
		`"tag": "api"`,
		`"port": 10085`,
		`"statsUserUplink": true`,
		`"HandlerService"`,
		`"LoggerService"`,
		`"StatsService"`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in compiled server config, got:\n%s", snippet, cfg)
		}
	}
}

func TestXrayCompiler_RoutingAndBalancers(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Outbounds: []map[string]interface{}{
				{
					"tag":      "proxy-primary",
					"protocol": "socks",
					"settings": map[string]interface{}{
						"servers": []map[string]interface{}{
							{
								"address": "127.0.0.1",
								"port":    20808,
							},
						},
						"backup_outbounds": []string{
							"proxy-backup-1",
						},
						"health_check_url":      "https://www.google.com/generate_204",
						"health_check_interval": float64(15),
					},
				},
				{
					"tag":      "proxy-backup-1",
					"protocol": "socks",
					"settings": map[string]interface{}{
						"address": "127.0.0.1",
						"port":    10808,
					},
				},
				{
					"tag":      "proxy-vless-node",
					"protocol": "vless",
					"settings": `{"vnext": [{"address": "1.1.1.1", "port": 443}]}`,
					"stream_settings": `{"network": "tcp", "security": "tls"}`,
				},
			},
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionDirect,
					Domains:     []string{"geosite:ru", "geosite:google", "example.com"},
					IPs:         []string{"geoip:private", "geoip:ru", "192.168.1.0/24"},
					Ports:       []string{"80", "443", "1000-2000"},
					Protocols:   []string{"tcp", "udp", "bittorrent", "quic"},
					Users:       []string{"user@test.com"},
					InboundTags: []string{"socks-in"},
				},
				{
					Action:      ast.ActionProxy,
					OutboundTag: "proxy-primary",
					Domains:     []string{"openai.com"},
				},
				{
					Action:      ast.ActionBlock,
					Domains:     []string{"ads.example.com"},
					PackageUIDs: []string{"10001"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile routing and balancers config: %v", err)
	}

	expectedSnippets := []string{
		"geosite:category-ru",
		"geosite:google",
		"geoip:private",
		"geoip:ru",
		`"port": "80,443,1000-2000"`,
		`"network": "tcp,udp"`,
		`"protocol": [`,
		`"bittorrent"`,
		`"quic"`,
		`"balancerTag": "balancer-proxy-primary"`,
		`"observatory"`,
		`"probeUrl": "https://www.google.com/generate_204"`,
		`"probeInterval": "15s"`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in config, got:\n%s", snippet, cfg)
		}
	}
}

func TestXrayCompiler_LogLevelAndLogPath(t *testing.T) {
	c := NewCompiler()

	// Test "warn" -> "warning"
	specWarn := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		LogLevel:   "warn",
		LogPath:    "/var/log/xray.log",
	}
	cfgWarn, _, _ := c.Compile(specWarn)
	if !strings.Contains(cfgWarn, `"loglevel": "warning"`) || !strings.Contains(cfgWarn, `"/var/log/xray.log"`) {
		t.Errorf("expected loglevel warning and log path: %s", cfgWarn)
	}

	// Test valid "debug"
	specDebug := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		LogLevel:   "debug",
	}
	cfgDebug, _, _ := c.Compile(specDebug)
	if !strings.Contains(cfgDebug, `"loglevel": "debug"`) {
		t.Errorf("expected loglevel debug: %s", cfgDebug)
	}

	// Test AccessLog and ErrorLog
	specCustomLogs := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		LogLevel:   "error",
		AccessLog:  "none",
		ErrorLog:   "/var/log/xray/error.log",
	}
	cfgCustomLogs, _, _ := c.Compile(specCustomLogs)
	if !strings.Contains(cfgCustomLogs, `"access": "none"`) || !strings.Contains(cfgCustomLogs, `"/var/log/xray/error.log"`) {
		t.Errorf("expected access none and custom error log: %s", cfgCustomLogs)
	}
}

func TestXrayCompiler_AdditionalBranches(t *testing.T) {
	c := NewCompiler()

	// 1. Existing outbounds with direct, block, blocked, api tags
	// 2. Outbounds with backup_outbounds as []interface{}, int interval, int port
	// 3. VLESS/VMess with existing users in vnext
	// 4. Inbound defaults: empty protocol, empty listen address, vless empty clients, fallback from RawSettings, etc.
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		LogLevel:   "error",
		ServerNode: &ast.ServerProfile{
			Protocol:    ast.ProtoVLESS,
			Address:     "node.example.com",
			Port:        443,
			UUID:        "uuid-test",
			Transport:   ast.TransportGRPC,
			Path:        "grpc-path-service",
			Fingerprint: "firefox",
		},
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:  "vless-default-in",
				Port: 443,
				RawSettings: map[string]interface{}{
					"fallbacks": []map[string]interface{}{
						{"dest": 80},
					},
				},
				StreamSettings: map[string]interface{}{
					"security": "tls",
					"tlsSettings": map[string]interface{}{
						"serverName": "custom-tls.com",
					},
				},
			},
			{
				Tag:      "ss-no-clients",
				Protocol: "shadowsocks",
				Port:     8388,
			},
		},
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{"tag": "direct", "protocol": "freedom"},
				{"tag": "block", "protocol": "blackhole"},
				{"tag": "blocked", "protocol": "blackhole"},
				{"tag": "api", "protocol": "blackhole"},
				{
					"tag":      "hy2-int-port",
					"protocol": "hysteria",
					"settings": map[string]interface{}{
						"port": 20809,
					},
				},
				{
					"tag":      "socks-int-port",
					"protocol": "socks",
					"settings": map[string]interface{}{
						"port": 10809,
						"backup_outbounds": []interface{}{
							"backup-1",
						},
						"health_check_interval": 30,
					},
				},
				{
					"tag":      "vless-existing-users",
					"protocol": "vmess",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "198.51.100.2",
								"port":    443,
								"users": []interface{}{
									map[string]interface{}{"id": "my-user-id"},
								},
							},
						},
					},
				},
			},
			Rules: []ast.RoutingRule{
				{
					Action: ast.ActionProxy,
				},
				{
					Action: ast.ActionDirect,
				},
				{
					Action: ast.ActionBlock,
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile additional branches spec: %v", err)
	}

	if !strings.Contains(cfg, `"loglevel": "error"`) {
		t.Errorf("expected loglevel error: %s", cfg)
	}
	if !strings.Contains(cfg, `"serviceName": "grpc-path-service"`) {
		t.Errorf("expected serviceName from Path: %s", cfg)
	}
	if !strings.Contains(cfg, `"my-user-id"`) {
		t.Errorf("expected my-user-id: %s", cfg)
	}
	if !strings.Contains(cfg, `"version": 2`) {
		t.Errorf("expected hysteria outbound version 2 fallback: %s", cfg)
	}
}

func TestXrayCompiler_FallbackBalancer(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "primary-out",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"fallback_outbound":     "backup-out",
						"health_check_url":      "https://www.gstatic.com/generate_204",
						"health_check_interval": 15,
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "198.51.100.1",
								"port":    443,
								"users": []interface{}{
									map[string]interface{}{"id": "e99dc462-8409-4e45-bf28-665544332211"},
								},
							},
						},
					},
				},
				{
					"tag":      "backup-out",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "198.51.100.2",
								"port":    443,
								"users": []interface{}{
									map[string]interface{}{"id": "e99dc462-8409-4e45-bf28-665544332222"},
								},
							},
						},
					},
				},
			},
			Rules: []ast.RoutingRule{
				{
					Action:      "primary-out",
					Domains:     []string{"domain:google.com"},
					InboundTags: []string{"inbound-1"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile Xray fallback spec: %v", err)
	}

	if !strings.Contains(cfg, `"observatory"`) {
		t.Errorf("expected observatory in Xray config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"balancer-primary-out"`) {
		t.Errorf("expected balancer-primary-out in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"fallbackTag": "backup-out"`) {
		t.Errorf("expected fallbackTag backup-out in balancer, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"balancerTag": "balancer-primary-out"`) {
		t.Errorf("expected rule outboundTag replaced by balancerTag, got:\n%s", cfg)
	}
}

func TestXrayCompiler_AllInboundProtocols(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerInbounds: []ast.ServerInboundSpec{
			// 1. Shadowsocks Classic (chacha20-ietf-poly1305) with clients array
			{
				Tag:      "ss-classic-in",
				Port:     20136,
				Protocol: "shadowsocks",
				RawSettings: map[string]interface{}{
					"method": "chacha20-ietf-poly1305",
					"clients": []interface{}{
						map[string]interface{}{
							"id":    "mock-ss-pass-16c",
							"email": "test_client_b",
						},
					},
					"network": "tcp,udp",
				},
				Clients: []ast.ServerInboundClient{
					{
						ID:    "mock-ss-pass-16c",
						Email: "test_client_b",
					},
				},
			},
			// 2. Shadowsocks 2022 Multi-user
			{
				Tag:      "ss-2022-in",
				Port:     20137,
				Protocol: "shadowsocks",
				RawSettings: map[string]interface{}{
					"method":   "2022-blake3-aes-128-gcm",
					"password": "server-secret-key-16b",
				},
				Clients: []ast.ServerInboundClient{
					{
						ID:       "user-key-1",
						Password: "user-key-1",
						Email:    "user1@test.com",
					},
					{
						ID:    "user-key-2",
						Email: "user2@test.com",
					},
				},
			},
			// 3. VLESS Reality with xtls-rprx-vision
			{
				Tag:        "vless-reality-in",
				Port:       48423,
				Protocol:   "vless",
				Transport:  "tcp",
				Security:   "reality",
				SNI:        "cdn.example.com",
				PrivateKey: "kPrivMockKeyForUnitTestsOnly000000000000001",
				ShortIDs:   []string{"a1b2c3d4"},
				Clients: []ast.ServerInboundClient{
					{
						UUID:  "10000000-0000-4000-8000-000000000103",
						Email: "test_client",
						Flow:  "xtls-rprx-vision",
					},
				},
			},
			// 4. VLESS Plain (No TLS) - Vision flow must be stripped
			{
				Tag:       "vless-plain-in",
				Port:      48424,
				Protocol:  "vless",
				Transport: "tcp",
				Security:  "none",
				Clients: []ast.ServerInboundClient{
					{
						UUID:  "10000000-0000-4000-8000-000000000104",
						Email: "plain-user",
						Flow:  "xtls-rprx-vision",
					},
				},
			},
			// 5. VMess with alterId
			{
				Tag:      "vmess-in",
				Port:     30001,
				Protocol: "vmess",
				RawSettings: map[string]interface{}{
					"alterId": 16,
				},
				Clients: []ast.ServerInboundClient{
					{
						ID:    "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
						Email: "vmess-user",
					},
				},
			},
			// 6. Trojan
			{
				Tag:      "trojan-in",
				Port:     30002,
				Protocol: "trojan",
				Security: "tls",
				SNI:      "example.com",
				Clients: []ast.ServerInboundClient{
					{
						ID:    "trojan-pwd-from-id",
						Email: "trojan-user",
					},
				},
			},
			// 7. SOCKS with Auth
			{
				Tag:      "socks-auth-in",
				Port:     30003,
				Protocol: "socks",
				Clients: []ast.ServerInboundClient{
					{
						Email: "socks-user",
						ID:    "socks-pass",
					},
				},
			},
			// 8. HTTP with Auth
			{
				Tag:      "http-auth-in",
				Port:     30004,
				Protocol: "http",
				Clients: []ast.ServerInboundClient{
					{
						Email: "http-user",
						ID:    "http-pass",
					},
				},
			},
			// 9. Hysteria 2 inbound (loopback bridge for Xray)
			{
				Tag:      "hy2-in",
				Port:     30005,
				Protocol: "hysteria2",
			},
		},
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{"tag": "direct", "protocol": "freedom"},
				// Outbound VLESS without TLS but with Vision flow (must be sanitized)
				{
					"tag":      "vless-fallback",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "198.51.100.1",
								"port":    443,
								"users": []interface{}{
									map[string]interface{}{
										"id":         "10000000-0000-4000-8000-000000000105",
										"encryption": "none",
										"flow":       "xtls-rprx-vision",
									},
								},
							},
						},
					},
					"streamSettings": map[string]interface{}{
						"network":  "tcp",
						"security": "none",
					},
				},
				// Outbound Hysteria2 (native hysteria outbound preserved)
				{
					"tag":      "hy2-out",
					"protocol": "hysteria2",
					"settings": map[string]interface{}{
						"port": 8443,
					},
					"streamSettings": map[string]interface{}{
						"network":  "hysteria",
						"security": "tls",
					},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile all inbound protocols: %v", err)
	}

	// 1. Check Shadowsocks classic: password present in root, no clients array
	if !strings.Contains(cfg, `"password": "mock-ss-pass-16c"`) {
		t.Errorf("expected shadowsocks classic password in root: %s", cfg)
	}
	if !strings.Contains(cfg, `"method": "chacha20-ietf-poly1305"`) {
		t.Errorf("expected chacha20-ietf-poly1305 method: %s", cfg)
	}

	// 2. Check Shadowsocks 2022: clients array with password field
	if !strings.Contains(cfg, `"password": "user-key-1"`) || !strings.Contains(cfg, `"password": "user-key-2"`) {
		t.Errorf("expected ss-2022 user passwords in clients array: %s", cfg)
	}

	// 3. Check VLESS Reality: vision flow present
	if !strings.Contains(cfg, `"flow": "xtls-rprx-vision"`) {
		t.Errorf("expected flow xtls-rprx-vision in reality inbound: %s", cfg)
	}

	// 4. Check Trojan: password extracted from ID
	if !strings.Contains(cfg, `"password": "trojan-pwd-from-id"`) {
		t.Errorf("expected trojan password from ID: %s", cfg)
	}

	// 5. Check VMess: id and alterId
	if !strings.Contains(cfg, `"id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890"`) {
		t.Errorf("expected vmess user id: %s", cfg)
	}

	// 6. Check SOCKS and HTTP auth accounts
	if !strings.Contains(cfg, `"user": "socks-user"`) || !strings.Contains(cfg, `"pass": "socks-pass"`) {
		t.Errorf("expected socks auth accounts: %s", cfg)
	}
	if !strings.Contains(cfg, `"user": "http-user"`) || !strings.Contains(cfg, `"pass": "http-pass"`) {
		t.Errorf("expected http auth accounts: %s", cfg)
	}

	// 7. Check Hysteria2 inbound loopback bridge
	if !strings.Contains(cfg, `"tag": "hy2-in"`) {
		t.Errorf("expected hy2-in tag in config: %s", cfg)
	}

	// 8. Check Outbound VLESS without TLS: flow must NOT be in vless-fallback
	var parsedCfg map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsedCfg); err != nil {
		t.Fatalf("failed to unmarshal compiled config: %v", err)
	}
	if outbounds, ok := parsedCfg["outbounds"].([]interface{}); ok {
		for _, obRaw := range outbounds {
			ob, ok := obRaw.(map[string]interface{})
			if !ok {
				continue
			}
			if ob["tag"] == "vless-fallback" {
				if settings, ok := ob["settings"].(map[string]interface{}); ok {
					if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
						if first, ok := vnext[0].(map[string]interface{}); ok {
							if users, ok := first["users"].([]interface{}); ok && len(users) > 0 {
								if u, ok := users[0].(map[string]interface{}); ok {
									if _, hasFlow := u["flow"]; hasFlow {
										t.Errorf("expected no flow in vless-fallback without TLS, got %v", u["flow"])
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// 9. Check Outbound Hysteria2: protocol is native hysteria, network is hysteria
	if !strings.Contains(cfg, `"tag": "hy2-out"`) || !strings.Contains(cfg, `"protocol": "hysteria"`) {
		t.Errorf("expected native hysteria outbound for hy2-out: %s", cfg)
	}
}

func TestCompile_HysteriaBridgeSocksSetsUserLevel99(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:           "inbound-7-socks",
				ListenAddress: "127.0.0.1",
				Port:          14007,
				Protocol:      ast.ProtoSocks,
				Clients: []ast.ServerInboundClient{
					{Email: "hy_bridge_user", Password: "secret"},
				},
			},
		},
	}
	cfgJSON, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	inbounds, _ := parsed["inbounds"].([]interface{})
	found := false
	for _, raw := range inbounds {
		ib, _ := raw.(map[string]interface{})
		if ib["tag"] == "inbound-7-socks" {
			found = true
			settings, _ := ib["settings"].(map[string]interface{})
			if settings["userLevel"] != float64(99) {
				t.Fatalf("expected userLevel=99 on inbound-7-socks, got %v", settings["userLevel"])
			}
			if settings["auth"] != "password" {
				t.Fatalf("expected auth=password, got %v", settings["auth"])
			}
		}
	}
	if !found {
		t.Fatalf("inbound-7-socks missing in compiled config")
	}
}

func TestCompile_HysteriaOutboundDefaultStreamNetwork(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "hy-minimal",
					"protocol": "hysteria",
					"settings": map[string]interface{}{"address": "3.4.5.6", "port": 443},
				},
			},
		},
	}
	cfgJSON, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	for _, raw := range parsed["outbounds"].([]interface{}) {
		ob, _ := raw.(map[string]interface{})
		if ob["tag"] == "hy-minimal" {
			ss, _ := ob["streamSettings"].(map[string]interface{})
			if ss["network"] != "hysteria" {
				t.Fatalf("expected default streamSettings.network=hysteria, got %v", ss)
			}
			return
		}
	}
	t.Fatalf("hy-minimal outbound missing in compiled config")
}


func TestCompile_XrayBlockIPv6(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionBlock,
					OutboundTag: "blocked",
					IPVersion:   6,
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile: %v", err)
	}

	if !strings.Contains(cfg, `"::/0"`) {
		t.Errorf("expected ::/0 in compiled Xray config, got: %s", cfg)
	}
	if !strings.Contains(cfg, `"outboundTag": "blocked"`) {
		t.Errorf("expected outboundTag: blocked in compiled Xray config, got: %s", cfg)
	}
}

func TestCompile_XrayMultiHopChain(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ChainNodes: []*ast.ServerProfile{
			{
				Name:      "EntryNode",
				Protocol:  ast.ProtoVLESS,
				Address:   "1.1.1.1",
				Port:      443,
				UUID:      "a0000000-0000-0000-0000-000000000001",
				Flow:      "xtls-rprx-vision",
				Security:  ast.SecurityReality,
				PublicKey: "abc123realitypubkey",
				ShortID:   "abcd",
			},
			{
				Name:     "RelayNode",
				Protocol: ast.ProtoVMess,
				Address:  "2.2.2.2",
				Port:     443,
				UUID:     "b0000000-0000-0000-0000-000000000002",
			},
			{
				Name:     "ExitNode",
				Protocol: ast.ProtoShadowsocks,
				Address:  "3.3.3.3",
				Port:     8388,
				Password: "sspassword123",
				Cipher:   "aes-128-gcm",
			},
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{
					Action:  ast.ActionProxy,
					Domains: []string{"domain:instagram.com"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile multi-hop xray config: %v", err)
	}

	// 1. Verify proxySettings chaining
	if !strings.Contains(cfg, `"tag": "chain-1-EntryNode"`) {
		t.Errorf("expected chain-1-EntryNode tag in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"tag": "chain-2-RelayNode"`) {
		t.Errorf("expected chain-2-RelayNode tag in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"tag": "chain-3-ExitNode"`) {
		t.Errorf("expected chain-3-ExitNode tag in config, got:\n%s", cfg)
	}

	// RelayNode and ExitNode must proxy through streamSettings.sockopt.dialerProxy
	if !strings.Contains(cfg, `"dialerProxy": "chain-1-EntryNode"`) {
		t.Errorf("expected dialerProxy chain-1-EntryNode in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"dialerProxy": "chain-2-RelayNode"`) {
		t.Errorf("expected dialerProxy chain-2-RelayNode in config, got:\n%s", cfg)
	}

	// 2. Direct rule must be created ONLY for EntryNode IP (1.1.1.1) to avoid routing loop
	if !strings.Contains(cfg, `"ip": [\n        "1.1.1.1"\n      ]`) && !strings.Contains(cfg, `"1.1.1.1"`) {
		t.Errorf("expected direct rule for entry node IP 1.1.1.1, got:\n%s", cfg)
	}
	// Exit node IP (3.3.3.3) must NOT be in direct rule
	if strings.Contains(cfg, `"ip": [\n        "3.3.3.3"\n      ]`) {
		t.Errorf("exit node IP 3.3.3.3 should NOT have direct rule, got:\n%s", cfg)
	}

	// 3. Routing rule for instagram.com must target the exit node
	if !strings.Contains(cfg, `"outboundTag": "chain-3-ExitNode"`) {
		t.Errorf("expected routing rule to target chain-3-ExitNode, got:\n%s", cfg)
	}
}

func TestCompile_XrayMultiHopChain_PreservesExitNodeVisionFlow(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ChainNodes: []*ast.ServerProfile{
			{
				Name:     "Gateway",
				Protocol: ast.ProtoSocks,
				Address:  "127.0.0.1",
				Port:     10808,
			},
			{
				Name:      "ExitNode",
				Protocol:  ast.ProtoVLESS,
				Address:   "relay.example.com",
				Port:      443,
				UUID:      "10000000-0000-4000-8000-000000000107",
				Flow:      "xtls-rprx-vision",
				Security:  ast.SecurityReality,
				PublicKey: "kPubMockKeyForUnitTestsOnly0000000000000002",
				ShortID:   "e5f6a7b8",
				SNI:       "github.com",
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile multi-hop xray config: %v", err)
	}

	if !strings.Contains(cfg, `"flow": "xtls-rprx-vision"`) {
		t.Errorf("expected exit node to preserve xtls-rprx-vision flow, but got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"dialerProxy": "chain-1-Gateway"`) {
		t.Errorf("expected exit node to have dialerProxy chain-1-Gateway, got:\n%s", cfg)
	}
}

func TestCompile_XrayMultiHopChain_Hysteria2_UsesUdpBridge(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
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
				Username: "entryuser",
				Password: "entrypass",
			},
			{
				Name:                 "Hy2Exit",
				Protocol:             ast.ProtoHysteria2,
				Address:              "exit.example.com",
				Port:                 8443,
				Username:             "testuser",
				Password:             "testpass",
				SNI:                  "cdn.example.com",
				PinnedPeerCertSha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				ObfsType:             "salamander",
				ObfsPassword:         "obfs-secret-test",
				PortHopping:          "8443-20443",
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile Hysteria2 cascade xray config: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid compiled JSON: %v\n%s", err, cfg)
	}

	// 1. Verify dokodemo-door UDP bridge inbound targets original exit server
	inbounds := parsed["inbounds"].([]interface{})
	var bridgePort int
	for _, inb := range inbounds {
		m := inb.(map[string]interface{})
		if m["tag"] == "hy2-udp-bridge-2" {
			if m["protocol"] != "dokodemo-door" || m["listen"] != "127.0.0.1" {
				t.Fatalf("unexpected bridge inbound: %+v", m)
			}
			bridgePort = int(m["port"].(float64))
			settings := m["settings"].(map[string]interface{})
			if settings["address"] != "exit.example.com" || int(settings["port"].(float64)) != 8443 || settings["network"] != "udp" {
				t.Fatalf("unexpected bridge settings: %+v", settings)
			}
		}
	}
	if bridgePort == 0 {
		t.Fatalf("expected hy2-udp-bridge-2 inbound in config:\n%s", cfg)
	}

	// 2. Verify Hysteria2 outbound connects to 127.0.0.1:bridgePort, has no dialerProxy, keeps SNI/auth/salamander, omits udphop
	outbounds := parsed["outbounds"].([]interface{})
	hy2Ob := outbounds[0].(map[string]interface{})
	if hy2Ob["tag"] != "chain-2-Hy2Exit" || hy2Ob["protocol"] != "hysteria" {
		t.Fatalf("expected chain-2-Hy2Exit as primary outbound, got %+v", hy2Ob)
	}
	hy2Settings := hy2Ob["settings"].(map[string]interface{})
	if hy2Settings["address"] != "127.0.0.1" || int(hy2Settings["port"].(float64)) != bridgePort {
		t.Errorf("expected hysteria outbound to point to 127.0.0.1:%d, got %+v", bridgePort, hy2Settings)
	}
	ss := hy2Ob["streamSettings"].(map[string]interface{})
	if _, hasSockopt := ss["sockopt"]; hasSockopt {
		t.Errorf("hysteria outbound must not set sockopt.dialerProxy when bridged: %+v", ss["sockopt"])
	}
	hy2Stream := ss["hysteriaSettings"].(map[string]interface{})
	if hy2Stream["auth"] != "testuser:testpass" {
		t.Errorf("expected auth testuser:testpass, got %v", hy2Stream["auth"])
	}
	tlsSettings := ss["tlsSettings"].(map[string]interface{})
	if tlsSettings["serverName"] != "cdn.example.com" {
		t.Errorf("expected preserved SNI cdn.example.com, got %v", tlsSettings["serverName"])
	}
	fm := ss["finalmask"].(map[string]interface{})
	udpList := fm["udp"].([]interface{})
	if len(udpList) != 1 || udpList[0].(map[string]interface{})["type"] != "salamander" {
		t.Errorf("expected only salamander (no udphop) on bridged loopback outbound, got %+v", udpList)
	}

	// 3. Verify bridge routing rule is first and routes to chain-1-entry-gateway
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	firstRule := rules[0].(map[string]interface{})
	if firstRule["outboundTag"] != "chain-1-entry-gateway" {
		t.Errorf("expected first routing rule to forward bridge to chain-1-entry-gateway, got %+v", firstRule)
	}
}


func TestXrayCompiler_RawConfig_PreserveInboundsAndPureRouting(t *testing.T) {
	c := NewCompiler()
	rawJSON := `{
  "inbounds": [
    {
      "tag": "balancer-loop-1-in",
      "protocol": "dokodemo-door",
      "port": 12345
    }
  ],
  "outbounds": [
    {
      "tag": "proxy-1",
      "protocol": "vless",
      "settings": {
        "vnext": [{"address": "1.2.3.4", "port": 443}]
      }
    }
  ],
  "routing": {
    "rules": [
      {
        "type": "field",
        "inboundTag": ["balancer-loop-1-in"],
        "outboundTag": "proxy-1"
      }
    ]
  }
}`

	spec := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		RawJSONConfig: rawJSON,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:          ast.InboundModeSystemProxy,
			SocksPort:     10818,
			ListenAddress: "127.0.0.1",
			AuthEnabled:   true,
			AuthUsername:  "crypto_user",
			AuthPassword:  "crypto_pass",
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile rawJSON config: %v", err)
	}

	// 1. Verify that balancer-loop-1-in was preserved
	if !strings.Contains(cfg, `"balancer-loop-1-in"`) {
		t.Errorf("expected existing inbound balancer-loop-1-in to be preserved, got:\n%s", cfg)
	}

	// 2. Verify that socks-in with password auth was added
	if !strings.Contains(cfg, `"socks-in"`) || !strings.Contains(cfg, `"crypto_user"`) || !strings.Contains(cfg, `"crypto_pass"`) {
		t.Errorf("expected socks-in with auth to be injected, got:\n%s", cfg)
	}

	// 3. Verify that raw routing rules were untouched and not polluted
	if !strings.Contains(cfg, `"balancer-loop-1-in"`) {
		t.Errorf("expected untouched routing rule for balancer-loop-1-in, got:\n%s", cfg)
	}
}

func TestXrayCompiler_RawConfig_BalancerFallbackInjection(t *testing.T) {
	c := NewCompiler()
	rawJSON := `{
  "outbounds": [
    {"tag": "node-alpha", "protocol": "vless"},
    {"tag": "node-beta", "protocol": "vless"}
  ],
  "routing": {
    "balancers": [
      {
        "tag": "my-balancer",
        "selector": ["node-alpha", "node-beta"],
        "strategy": {"type": "leastLoad"}
      }
    ],
    "rules": [
      {
        "type": "field",
        "network": "tcp,udp",
        "balancerTag": "my-balancer"
      }
    ]
  }
}`

	spec := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		RawJSONConfig: rawJSON,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:          ast.InboundModeSystemProxy,
			SocksPort:     10818,
			ListenAddress: "127.0.0.1",
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile rawJSON config: %v", err)
	}

	if !strings.Contains(cfg, `"fallbackTag": "node-alpha"`) {
		t.Errorf("expected fallbackTag: node-alpha to be injected into balancer, got:\n%s", cfg)
	}
}

func TestXrayCompiler_BitTorrentSplitAndCombinedProtocol(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{
					Action:    ast.ActionBlock,
					Protocols: []string{"bittorrent"},
					Domains:   []string{"domain:torrent", "keyword:peerexchange"},
				},
				{
					Action:    ast.ActionBlock,
					Protocols: []string{"quic"},
					Domains:   []string{"youtube.com"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})

	var foundBTProtoOnly, foundBTDomainOnly, foundQUICCombined bool
	for _, r := range rules {
		rm := r.(map[string]interface{})
		protos, hasProto := rm["protocol"].([]interface{})
		_, hasDomain := rm["domain"]

		if hasProto && len(protos) == 1 && protos[0] == "bittorrent" && !hasDomain {
			foundBTProtoOnly = true
		}
		if !hasProto && hasDomain {
			foundBTDomainOnly = true
		}
		if hasProto && len(protos) == 1 && protos[0] == "quic" && hasDomain {
			foundQUICCombined = true
		}
	}

	if !foundBTProtoOnly || !foundBTDomainOnly {
		t.Errorf("expected bittorrent rule to split protocol vs domain rules; foundBTProtoOnly=%v foundBTDomainOnly=%v rules=%v", foundBTProtoOnly, foundBTDomainOnly, rules)
	}
	if !foundQUICCombined {
		t.Errorf("expected non-bittorrent rule (quic+domain) to remain single combined rule, rules=%v", rules)
	}
}

func TestXrayCompiler_DisabledRulesSkipped(t *testing.T) {
	c := NewCompiler()
	disabledFalse := false
	disabledZero := false
	enabledTrue := true

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionBlock,
					Protocols:   []string{"udp"},
					OutboundTag: "blocked",
					Enable:      &disabledFalse,
				},
				{
					Action:      ast.ActionBlock,
					Domains:     []string{"disabled-site.com"},
					OutboundTag: "blocked",
					Enabled:     &disabledZero,
				},
				{
					Action:      ast.ActionDirect,
					Domains:     []string{"enabled-site.com"},
					OutboundTag: "direct",
					Enable:      &enabledTrue,
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})

	for _, r := range rules {
		rm := r.(map[string]interface{})
		if net, ok := rm["network"].(string); ok && net == "udp" {
			t.Errorf("disabled UDP block rule was compiled into Xray config: %v", rm)
		}
		if doms, ok := rm["domain"].([]interface{}); ok {
			for _, d := range doms {
				if d == "disabled-site.com" {
					t.Errorf("disabled domain rule was compiled into Xray config: %v", rm)
				}
			}
		}
	}
}

func TestXrayCompiler_RegressionFixes(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerNode: &ast.ServerProfile{
			Name:          "main-wg",
			Protocol:      ast.ProtoWireGuard,
			Address:       "198.51.100.2",
			Port:          51820,
			PrivateKey:    "cPrivKey0000000000000000000000000000000000=",
			PeerPublicKey: "pPubKey00000000000000000000000000000000000=",
			ReservedBytes: []int{1, 2, 3},
			MTU:           0,
		},
		ClientInbound: &ast.ClientInboundSpec{
			Mode:         ast.InboundModeSystemProxy,
			HTTPPort:     10809,
			AuthEnabled:  true,
			AuthUsername: "alice",
			AuthPassword: "secret",
		},
		DNS: &ast.DNSSpec{Servers: []string{"1.1.1.1"}},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionDirect,
			Rules: []ast.RoutingRule{
				{
					Action:           ast.ActionProxy,
					OutboundTag:      "proxy",
					Domains:          []string{"example.org"},
					PackageUIDs:      []string{"10042"},
					ProcessNames:     []string{"curl"},
					NetworkProtocols: []string{"tcp"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	// HTTP auth check
	var foundHTTPAuth bool
	for _, ibRaw := range parsed["inbounds"].([]interface{}) {
		ib := ibRaw.(map[string]interface{})
		if ib["tag"] == "http-in" {
			settings := ib["settings"].(map[string]interface{})
			if accts, ok := settings["accounts"].([]interface{}); ok && len(accts) == 1 {
				foundHTTPAuth = true
			}
		}
	}
	if !foundHTTPAuth {
		t.Errorf("expected HTTP inbound accounts auth, got: %v", parsed["inbounds"])
	}

	// WireGuard mtu omitted when 0, reserved present
	for _, obRaw := range parsed["outbounds"].([]interface{}) {
		ob := obRaw.(map[string]interface{})
		if ob["tag"] == "main-wg" {
			settings := ob["settings"].(map[string]interface{})
			if _, hasMTU := settings["mtu"]; hasMTU {
				t.Errorf("expected mtu omitted when <= 0, got %v", settings["mtu"])
			}
			if _, hasRes := settings["reserved"]; !hasRes {
				t.Errorf("expected reserved bytes on WireGuard outbound")
			}
		}
	}

	// Routing rules: resolved "main-wg", no "user" from UIDs/processes, catch-all direct rule
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	var foundResolvedProxy, foundCatchAllDirect bool
	for _, rRaw := range rules {
		rm := rRaw.(map[string]interface{})
		if _, hasUser := rm["user"]; hasUser {
			t.Errorf("PackageUIDs/ProcessNames should not populate Xray routing user field: %v", rm)
		}
		if rm["outboundTag"] == "proxy" {
			t.Errorf("abstract 'proxy' outboundTag should have been resolved")
		}
		if rm["outboundTag"] == "main-wg" && rm["network"] == "tcp" {
			foundResolvedProxy = true
		}
		if rm["outboundTag"] == "direct" && rm["network"] == "tcp,udp" {
			foundCatchAllDirect = true
		}
	}
	if !foundResolvedProxy || !foundCatchAllDirect {
		t.Errorf("expected resolved proxy rule and direct catch-all; proxy=%v catchAll=%v rules=%v",
			foundResolvedProxy, foundCatchAllDirect, rules)
	}

	// Global proxy should not leak .ru DNS direct
	globalSpec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerNode: &ast.ServerProfile{
			ID:       "vless-out",
			Protocol: ast.ProtoVLESS,
			Address:  "vpn.example.com",
			Port:     443,
			UUID:     "11111111-1111-1111-1111-111111111111",
		},
		DNS:     &ast.DNSSpec{Servers: []string{"1.1.1.1"}},
		Routing: &ast.RoutingSpec{DefaultAction: ast.ActionProxy},
	}
	globalCfg, _, err := c.Compile(globalSpec)
	if err != nil {
		t.Fatalf("global compile failed: %v", err)
	}
	if strings.Contains(globalCfg, "regexp:\\\\.ru$") {
		t.Errorf("global proxy Xray config should not route .ru DNS direct:\n%s", globalCfg)
	}
}

func TestXrayCompiler_RawConfig_PreservesDNSAndPolicyAndAvoidsAPIPortCollision(t *testing.T) {
	c := NewCompiler()
	rawJSON := `{
  "inbounds": [
    {"tag": "custom-10085", "port": 10085, "protocol": "dokodemo-door", "settings": {}}
  ],
  "outbounds": [
    {"tag": "node-1", "protocol": "vless"}
  ]
}`
	spec := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		RawJSONConfig: rawJSON,
		DNS:           &ast.DNSSpec{Servers: []string{"8.8.8.8"}},
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionBlock, Domains: []string{"ads.example.com"}},
			},
		},
	}
	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("raw compile failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if _, hasDNS := parsed["dns"]; !hasDNS {
		t.Errorf("expected spec.DNS preserved in raw config compile")
	}
	if !strings.Contains(cfg, "ads.example.com") {
		t.Errorf("expected spec.Routing.Rules preserved in raw config compile:\n%s", cfg)
	}

	// Standard server compile: API inbound must avoid colliding with port 10085
	srvCfg, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerInbounds: []ast.ServerInboundSpec{
			{Tag: "custom-10085", Port: 10085, Protocol: ast.ProtoVLESS},
		},
	})
	if err != nil {
		t.Fatalf("server compile failed: %v", err)
	}
	var srvParsed map[string]interface{}
	if err := json.Unmarshal([]byte(srvCfg), &srvParsed); err != nil {
		t.Fatalf("invalid server json: %v", err)
	}
	var foundAPI bool
	for _, ibRaw := range srvParsed["inbounds"].([]interface{}) {
		ib := ibRaw.(map[string]interface{})
		if ib["tag"] == "api" {
			foundAPI = true
			if ib["port"] == float64(10085) {
				t.Errorf("expected api inbound to avoid colliding on occupied port 10085")
			}
		}
	}
	if !foundAPI {
		t.Errorf("expected api inbound in server config")
	}
}

func TestXrayCompiler_AllowInsecureVersionAndCertPinning(t *testing.T) {
	c := NewCompiler()

	// 1. Default / Xray 26+ omits allowInsecure and emits pinnedPeerCertSha256 when provided
	for _, proto := range []string{ast.ProtoVLESS, ast.ProtoHysteria2} {
		node := &ast.ServerProfile{
			Protocol:  proto,
			Address:   "203.0.113.15",
			Port:      443,
			UUID:      "11111111-1111-1111-1111-111111111111",
			Password:  "secret",
			Security:  ast.SecurityTLS,
			SNI:       "tls.example.com",
			Insecure:  true,
		}
		cfgModern, _, err := c.Compile(&ast.ConfigSpec{
			TargetCore:  ast.CoreXray,
			CoreVersion: "26.3.27",
			ServerNode:  node,
		})
		if err != nil {
			t.Fatalf("modern Xray compile(%s) failed: %v", proto, err)
		}
		if strings.Contains(cfgModern, `"allowInsecure"`) {
			t.Errorf("Xray 26+ config for %s must not emit removed allowInsecure:\n%s", proto, cfgModern)
		}

		// With PinnedPeerCertSha256 set
		pinnedNode := *node
		pinnedNode.PinnedPeerCertSha256 = "deadbeef01234567"
		cfgPinned, _, err := c.Compile(&ast.ConfigSpec{
			TargetCore:  ast.CoreXray,
			CoreVersion: "26.3.27",
			ServerNode:  &pinnedNode,
		})
		if err != nil {
			t.Fatalf("pinned Xray compile(%s) failed: %v", proto, err)
		}
		if !strings.Contains(cfgPinned, `"pinnedPeerCertSha256": "deadbeef01234567"`) {
			t.Errorf("expected pinnedPeerCertSha256 for %s, got:\n%s", proto, cfgPinned)
		}

		// Older CoreVersion strings also never emit allowInsecure (modern Xray 26+ pinnedPeerCertSha256 only)
		cfgLegacy, _, err := c.Compile(&ast.ConfigSpec{
			TargetCore:  ast.CoreXray,
			CoreVersion: "25.10.15",
			ServerNode:  node,
		})
		if err != nil {
			t.Fatalf("legacy-version Xray compile(%s) failed: %v", proto, err)
		}
		if strings.Contains(cfgLegacy, `"allowInsecure"`) {
			t.Errorf("Xray config for %s must never emit removed allowInsecure regardless of CoreVersion:\n%s", proto, cfgLegacy)
		}
	}
}

func TestCompile_XrayMultiHopRegressionFixes(t *testing.T) {
	c := NewCompiler()
	vEntry := &ast.ServerProfile{
		Name:      "VisionEntry",
		Protocol:  ast.ProtoVLESS,
		Address:   "198.51.100.1",
		Port:      443,
		UUID:      "11111111-1111-4111-8111-111111111111",
		Flow:      "xtls-rprx-vision",
		Security:  ast.SecurityReality,
		PublicKey: "kPubMockKeyForUnitTestsOnly0000000000000002",
		ShortID:   "abcd",
		SNI:       "www.microsoft.com",
		Detour:    "stale-detour",
		DialerProxy: "stale-dialer",
	}
	vExit := &ast.ServerProfile{
		Name:      "VisionExit",
		Protocol:  ast.ProtoVLESS,
		Address:   "203.0.113.2",
		Port:      443,
		UUID:      "22222222-2222-4222-8222-222222222222",
		Flow:      "xtls-rprx-vision",
		Security:  ast.SecurityReality,
		PublicKey: "kPubMockKeyForUnitTestsOnly0000000000000003",
		ShortID:   "ef01",
		SNI:       "www.apple.com",
		RawJSONConfig: `{"outbounds":[{"tag":"stale-raw","protocol":"freedom"}]}`,
	}

	// 1. Vision->Vision retains xtls-rprx-vision on exit hop, clears inherited ChainNodes[0] dialerProxy, ignores ServerNode.RawJSONConfig
	cfg, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore:  ast.CoreXray,
		CoreVersion: "26.11.9",
		ServerNode:  vExit,
		ChainNodes:  []*ast.ServerProfile{vEntry, vExit},
	})
	if err != nil {
		t.Fatalf("Compile Vision->Vision failed: %v", err)
	}
	if strings.Contains(cfg, "stale-raw") || strings.Contains(cfg, "stale-dialer") {
		t.Fatalf("unexpected RawJSONConfig or stale dialerProxy in ChainNodes output:\n%s", cfg)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	obs := parsed["outbounds"].([]interface{})
	exitOb := obs[0].(map[string]interface{})
	exitFlow := exitOb["settings"].(map[string]interface{})["vnext"].([]interface{})[0].(map[string]interface{})["users"].([]interface{})[0].(map[string]interface{})["flow"]
	if exitFlow != "xtls-rprx-vision" {
		t.Fatalf("expected Vision exit hop to keep flow xtls-rprx-vision, got %v", exitFlow)
	}

	// 2. StrictMode rejects combining top-level spec.RawJSONConfig with ChainNodes
	if _, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		StrictMode:    true,
		RawJSONConfig: `{"outbounds":[]}`,
		ChainNodes:    []*ast.ServerProfile{vEntry, vExit},
	}); err == nil {
		t.Fatalf("expected StrictMode error when combining spec.RawJSONConfig with ChainNodes")
	}

	// 3. Hysteria2 bridge honors StrictMode and preserves empty SNI when PinnedPeerCertSha256 is present
	hyNoSNINoPin := &ast.ServerProfile{
		Name: "HyNoSNI", Protocol: ast.ProtoHysteria2, Address: "198.51.100.3", Port: 8443, Password: "pw",
	}
	if _, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray, CoreVersion: "26.11.9", StrictMode: true,
		ChainNodes: []*ast.ServerProfile{vEntry, hyNoSNINoPin},
	}); err == nil {
		t.Fatalf("expected StrictMode error for bridged Hysteria2 missing both SNI and PinnedPeerCertSha256")
	}
	hyPinnedNoSNI := &ast.ServerProfile{
		Name: "HyPin", Protocol: ast.ProtoHysteria2, Address: "198.51.100.3", Port: 8443, Password: "pw",
		PinnedPeerCertSha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		DialerProxy:          "stale-hy-dialer",
	}
	cfgHyPin, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray, CoreVersion: "26.11.9", StrictMode: true,
		ChainNodes: []*ast.ServerProfile{vEntry, hyPinnedNoSNI},
	})
	if err != nil {
		t.Fatalf("expected pinned SNI-less Hysteria2 bridge to succeed in StrictMode: %v", err)
	}
	if strings.Contains(cfgHyPin, `"serverName": "198.51.100.3"`) || strings.Contains(cfgHyPin, "stale-hy-dialer") {
		t.Fatalf("unexpected injected SNI or stale dialerProxy in bridged Hy2 config:\n%s", cfgHyPin)
	}
}

func TestXrayCompiler_TunDirectAndProxyOptions(t *testing.T) {
	c := NewCompiler()
	for _, proto := range []string{"socks5", "https"} {
		spec := &ast.ConfigSpec{
			TargetCore: ast.CoreXray,
			LogLevel:   "warn",
			AccessLog:  "console",
			ErrorLog:   "console",
			DNSLog:     true,
			ServerNode: &ast.ServerProfile{
				Name:          "ProxyNode",
				Protocol:      proto,
				Address:       "198.51.100.50",
				Port:          1080,
				Username:      "u1",
				Password:      "p1",
				SendThrough:   "192.168.1.42",
				InterfaceName: "Ethernet",
			},
			ClientInbound: &ast.ClientInboundSpec{
				Mode:              ast.InboundModeDesktopTun,
				SocksPort:         10808,
				HTTPPort:          10809,
				DirectSendThrough: "192.168.1.42",
				DirectInterface:   "Ethernet",
			},
		}
		outJSON, _, err := c.Compile(spec)
		if err != nil {
			t.Fatalf("compile failed for %s: %v", proto, err)
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		logObj := parsed["log"].(map[string]interface{})
		if logObj["dnsLog"] != true || logObj["access"] != "" || logObj["error"] != "" {
			t.Fatalf("unexpected log config for %s: %+v", proto, logObj)
		}
		var foundProxy, foundDirect bool
		for _, rawOb := range parsed["outbounds"].([]interface{}) {
			ob := rawOb.(map[string]interface{})
			switch ob["tag"] {
			case "ProxyNode":
				foundProxy = true
				if ob["sendThrough"] != "192.168.1.42" {
					t.Fatalf("expected ProxyNode sendThrough, got %v", ob["sendThrough"])
				}
				so := ob["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
				if so["interface"] != "Ethernet" {
					t.Fatalf("expected ProxyNode interface Ethernet, got %v", so["interface"])
				}
			case "direct":
				foundDirect = true
				if ob["sendThrough"] != "192.168.1.42" {
					t.Fatalf("expected direct sendThrough, got %v", ob["sendThrough"])
				}
				so := ob["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
				if so["interface"] != "Ethernet" {
					t.Fatalf("expected direct interface Ethernet, got %v", so["interface"])
				}
			}
		}
		if !foundProxy || !foundDirect {
			t.Fatalf("missing expected outbounds (proxy=%v direct=%v)", foundProxy, foundDirect)
		}
	}
}

func TestXrayCompiler_RawJsonConfig_InjectsCustomRulesAndRemapsProxyTargets(t *testing.T) {
	c := NewCompiler()
	rawDirectPrimary := `{
		"log": {"loglevel": "warning"},
		"outbounds": [
			{"tag": "vless-custom", "protocol": "vless", "settings": {"vnext": []}},
			{"tag": "direct", "protocol": "freedom"}
		]
	}`
	spec := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		RawJSONConfig: rawDirectPrimary,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:      ast.InboundModeMobileVpn,
			SocksPort: 10808,
		},
		Routing: &ast.RoutingSpec{
			DefaultAction:  ast.ActionProxy,
			DomainStrategy: "IPOnDemand",
			Rules: []ast.RoutingRule{
				{Action: ast.ActionDirect, IPs: []string{"1.1.1.1"}},
				{Action: ast.ActionProxy, Domains: []string{"example.com"}},
				{Action: ast.ActionBlock, Domains: []string{"ads.example.com"}},
			},
		},
	}

	outJSON, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("Compile(rawDirectPrimary) failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	outbounds := parsed["outbounds"].([]interface{})
	tags := map[string]bool{}
	for _, rawOb := range outbounds {
		if ob, ok := rawOb.(map[string]interface{}); ok {
			if tag, ok := ob["tag"].(string); ok {
				tags[tag] = true
			}
		}
	}
	for _, reqTag := range []string{"vless-custom", "direct", "block", "dns-out"} {
		if !tags[reqTag] {
			t.Fatalf("expected outbound tag %q ensured in raw config, got %+v", reqTag, tags)
		}
	}
	routingObj := parsed["routing"].(map[string]interface{})
	if routingObj["domainStrategy"] != "IPOnDemand" {
		t.Fatalf("expected domainStrategy=IPOnDemand, got %v", routingObj["domainStrategy"])
	}
	rules := routingObj["rules"].([]interface{})
	var foundRemappedProxy, foundBlock bool
	for _, rawRule := range rules {
		r := rawRule.(map[string]interface{})
		if doms, ok := r["domain"].([]interface{}); ok && len(doms) > 0 {
			if doms[0] == "example.com" && r["outboundTag"] == "vless-custom" {
				foundRemappedProxy = true
			}
			if doms[0] == "ads.example.com" && r["outboundTag"] == "block" {
				foundBlock = true
			}
		}
	}
	if !foundRemappedProxy {
		t.Fatalf("expected custom proxy rule remapped to 'vless-custom', got rules=%+v", rules)
	}
	if !foundBlock {
		t.Fatalf("expected custom block rule in compiled raw config, got rules=%+v", rules)
	}

	rawBalancerPrimary := `{
		"outbounds": [
			{"tag": "hop-a", "protocol": "vless", "settings": {}},
			{"tag": "hop-b", "protocol": "vless", "settings": {}}
		],
		"routing": {
			"balancers": [{"tag": "auto-bal", "selector": ["hop-"]}],
			"rules": []
		}
	}`
	specBal := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		RawJSONConfig: rawBalancerPrimary,
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{Action: ast.ActionProxy, Domains: []string{"bal.example.org"}},
			},
		},
	}
	outBalJSON, _, err := c.Compile(specBal)
	if err != nil {
		t.Fatalf("Compile(rawBalancerPrimary) failed: %v", err)
	}
	var parsedBal map[string]interface{}
	if err := json.Unmarshal([]byte(outBalJSON), &parsedBal); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	balRules := parsedBal["routing"].(map[string]interface{})["rules"].([]interface{})
	var foundBalDomainRule bool
	for _, rawRule := range balRules {
		r := rawRule.(map[string]interface{})
		if doms, ok := r["domain"].([]interface{}); ok && len(doms) > 0 && doms[0] == "bal.example.org" {
			foundBalDomainRule = true
			if r["balancerTag"] != "auto-bal" {
				t.Fatalf("expected injected proxy rule to target balancerTag='auto-bal', got %+v", r)
			}
		}
	}
	if !foundBalDomainRule {
		t.Fatalf("expected injected 'bal.example.org' rule in compiled raw balancer config, got %+v", balRules)
	}
}

func TestXrayCompiler_RawJsonConfig_FlattensLegacyVnextForXray2612(t *testing.T) {
	c := NewCompiler()
	rawLegacy := `{
		"outbounds": [
			{
				"tag": "vless-raw",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "198.51.100.99",
						"port": 443,
						"users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none", "flow": "xtls-rprx-vision"}]
					}]
				}
			}
		]
	}`
	spec := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		CoreVersion:   "v26.12.22",
		RawJSONConfig: rawLegacy,
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules:         []ast.RoutingRule{{Action: ast.ActionDirect, IPs: []string{"1.1.1.1"}}},
		},
	}

	outJSON, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	ob0 := parsed["outbounds"].([]interface{})[0].(map[string]interface{})
	st := ob0["settings"].(map[string]interface{})
	if _, hasVnext := st["vnext"]; hasVnext {
		t.Fatalf("expected legacy settings.vnext removed for v26.12.22, got %+v", st)
	}
	if st["address"] != "198.51.100.99" || st["id"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("unexpected flattened raw vless settings: %+v", st)
	}
}
