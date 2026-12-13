package singbox

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	sboutbounds "github.com/blackalex1/sentinel-core/pkg/compiler/singbox/outbounds"
)

func TestSingboxCompiler_NilSpec(t *testing.T) {
	c := NewCompiler()
	_, _, err := c.Compile(nil)
	if err == nil {
		t.Fatal("expected error when spec is nil, got nil")
	}
}

func TestSingboxCompiler_NegotiationError(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Protocol:    ast.ProtoVLESS,
			Address:     "vless.example.com",
			Port:        443,
			PostQuantum: true, // Sing-box does not support Post-Quantum TLS in strict mode
		},
	}
	_, _, err := c.Compile(spec)
	if err == nil {
		t.Fatal("expected error on strict mode PQ for singbox, got nil")
	}
}

func TestSingboxCompiler_BuildSingBoxOutbound_Protocols(t *testing.T) {
	// Nil node
	_, err := sboutbounds.Build(nil)
	if err == nil {
		t.Fatal("expected error for nil node in BuildSingBoxOutbound")
	}

	// Unsupported protocol
	_, err = sboutbounds.Build(&ast.ServerProfile{Protocol: "unsupported_proto"})
	if err == nil {
		t.Fatal("expected error for unsupported protocol in BuildSingBoxOutbound")
	}

	// 1. VLESS Outbound with gRPC and Reality
	vlessNode := &ast.ServerProfile{
		Name:        "vless-node-1",
		Protocol:    ast.ProtoVLESS,
		Address:     "vless.example.com",
		Port:        443,
		UUID:        "e99dc462-8409-4e45-bf28-665544332211",
		Flow:        "xtls-rprx-vision",
		Transport:   ast.TransportGRPC,
		ServiceName: "my-grpc-service",
		Security:    ast.SecurityReality,
		PublicKey:   "pubkey123",
		ShortID:     "abcd1234",
		SNI:         "gateway.icloud.com",
		Fingerprint: "chrome",
	}
	obVless, err := sboutbounds.Build(vlessNode)
	if err != nil {
		t.Fatalf("failed to build VLESS outbound: %v", err)
	}
	if obVless["type"] != "vless" || obVless["tag"] != "vless-node-1" {
		t.Errorf("unexpected vless outbound: %+v", obVless)
	}
	tlsMap := obVless["tls"].(map[string]interface{})
	realityMap := tlsMap["reality"].(map[string]interface{})
	if realityMap["public_key"] != "pubkey123" || realityMap["short_id"] != "abcd1234" {
		t.Errorf("unexpected reality map: %+v", realityMap)
	}
	transportMap := obVless["transport"].(map[string]interface{})
	if transportMap["service_name"] != "my-grpc-service" {
		t.Errorf("unexpected transport map: %+v", transportMap)
	}

	// 2. Hysteria 2 Outbound with PortHopping, Obfs, Bandwidth, Extra hop_interval
	hy2Node := &ast.ServerProfile{
		Protocol:      ast.ProtoHysteria2,
		Address:       "hy2.example.com",
		Port:          443,
		PortHopping:   "40000-50000, 60000-65000",
		Password:      "hy2password",
		BandwidthUp:   "100mbps",
		BandwidthDown: "200mb",
		ObfsType:      "salamander",
		ObfsPassword:  "obfspassword",
		SNI:           "hy2.example.com",
		Insecure:      true,
		ALPN:          []string{"h3"},
		Extra: map[string]interface{}{
			"hop_interval": "45s",
		},
	}
	obHy2, err := sboutbounds.Build(hy2Node)
	if err != nil {
		t.Fatalf("failed to build Hysteria2 outbound: %v", err)
	}
	if obHy2["type"] != "hysteria2" {
		t.Errorf("expected hysteria2 type: %+v", obHy2)
	}
	serverPorts := obHy2["server_ports"].([]string)
	if len(serverPorts) != 2 || serverPorts[0] != "40000:50000" {
		t.Errorf("expected normalized server_ports 40000:50000, got: %+v", serverPorts)
	}
	if obHy2["hop_interval"] != "45s" || obHy2["up_mbps"] != 100 || obHy2["down_mbps"] != 200 {
		t.Errorf("unexpected hysteria2 parameters: %+v", obHy2)
	}

	// 3. Trojan Outbound with WS transport and Host header
	trojanNode := &ast.ServerProfile{
		Protocol:  ast.ProtoTrojan,
		Address:   "trojan.example.com",
		Port:      443,
		Password:  "trojanpass",
		Transport: ast.TransportWS,
		Path:      "/trojan-ws",
		Host:      "trojan.example.com",
		SNI:       "trojan.example.com",
	}
	obTrojan, err := sboutbounds.Build(trojanNode)
	if err != nil {
		t.Fatalf("failed to build Trojan outbound: %v", err)
	}
	if obTrojan["type"] != "trojan" {
		t.Errorf("expected trojan type: %+v", obTrojan)
	}

	// 4. Shadowsocks Outbound (custom and default cipher)
	ssNode := &ast.ServerProfile{
		Protocol: ast.ProtoShadowsocks,
		Address:  "ss.example.com",
		Port:     8388,
		Password: "sspassword",
		Cipher:   "aes-128-gcm",
	}
	obSS, err := sboutbounds.Build(ssNode)
	if err != nil || obSS["method"] != "aes-128-gcm" {
		t.Errorf("unexpected ss outbound: %+v", obSS)
	}

	// 5. ShadowTLS Outbound
	shadowTlsNode := &ast.ServerProfile{
		Protocol:          ast.ProtoShadowTLS,
		Address:           "stls.example.com",
		Port:              443,
		ShadowTLSVersion:  3,
		ShadowTLSPassword: "stls-password",
		ShadowTLSSNI:     "gateway.icloud.com",
	}
	obStls, err := sboutbounds.Build(shadowTlsNode)
	if err != nil || obStls["type"] != "shadowtls" || obStls["version"] != 3 {
		t.Errorf("unexpected shadowtls outbound: %+v", obStls)
	}

	// 6. TUIC Outbound
	tuicNode := &ast.ServerProfile{
		Protocol:          ast.ProtoTUIC,
		Address:           "tuic.example.com",
		Port:              8443,
		UUID:              "uuid-tuic",
		Password:          "tuic-password",
		CongestionControl: "bbr",
		UDPRelayMode:      "native",
		ZeroRTTHandshake:  true,
		SNI:               "tuic.example.com",
	}
	obTuic, err := sboutbounds.Build(tuicNode)
	if err != nil || obTuic["type"] != "tuic" || obTuic["congestion_control"] != "bbr" || obTuic["zero_rtt_handshake"] != true {
		t.Errorf("unexpected tuic outbound: %+v", obTuic)
	}

	// 7. VMess Outbound with HTTPUpgrade transport
	vmessNode := &ast.ServerProfile{
		Protocol:  ast.ProtoVMess,
		Address:   "vmess.example.com",
		Port:      443,
		UUID:      "uuid-vmess",
		Transport: ast.TransportHTTPUpgrade,
		Path:      "/httpupgrade-path",
		Host:      "vmess.example.com",
	}
	obVmess, err := sboutbounds.Build(vmessNode)
	if err != nil || obVmess["type"] != "vmess" {
		t.Errorf("unexpected vmess outbound: %+v", obVmess)
	}
	trVmess := obVmess["transport"].(map[string]interface{})
	if trVmess["type"] != "httpupgrade" || trVmess["path"] != "/httpupgrade-path" {
		t.Errorf("unexpected httpupgrade transport: %+v", trVmess)
	}

	// 8. WireGuard Outbound
	wgNode := &ast.ServerProfile{
		Protocol:      ast.ProtoWireGuard,
		Address:       "wg.example.com",
		Port:          51820,
		PrivateKey:    "privkey",
		PeerPublicKey: "pubkey",
		PreSharedKey:  "psk",
		LocalAddress:  []string{"10.0.0.2/32"},
		MTU:           1420,
		ReservedBytes: []int{0, 0, 0},
	}
	obWg, err := sboutbounds.Build(wgNode)
	if err != nil || obWg["type"] != "wireguard" || obWg["mtu"] != 1420 {
		t.Errorf("unexpected wireguard outbound: %+v", obWg)
	}

	// 9. Direct & Block
	obDirect, err := sboutbounds.Build(&ast.ServerProfile{Protocol: ast.ProtoDirect})
	if err != nil || obDirect["type"] != "direct" {
		t.Errorf("unexpected direct outbound: %+v", obDirect)
	}
	obBlock, err := sboutbounds.Build(&ast.ServerProfile{Protocol: ast.ProtoBlock})
	if err != nil || obBlock["type"] != "block" {
		t.Errorf("unexpected block outbound: %+v", obBlock)
	}
}

func TestSingboxCompiler_ClientInbounds(t *testing.T) {
	c := NewCompiler()

	// 1. SOCKS with auth, HTTP, and TUN Inbound
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:             ast.InboundModeDesktopTun,
			ListenAddress:    "127.0.0.1",
			SocksPort:        10808,
			HTTPPort:         10809,
			AuthEnabled:      true,
			AuthUsername:     "sentinel_user",
			AuthPassword:     "sentinel_pass",
			TunInterfaceName: "sentinel-wintun",
			TunStack:         "gvisor",
			MTU:              1500,
			EndpointIP:       "172.19.0.1/30",
			StrictRoute:      true,
			IncludePackages:  []string{"com.example.app"},
			ExcludePackages:  []string{"com.example.bypass"},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile client inbounds: %v", err)
	}

	expectedSnippets := []string{
		`"tag": "socks-in"`,
		`"username": "sentinel_user"`,
		`"password": "sentinel_pass"`,
		`"tag": "http-in"`,
		`"tag": "tun-in"`,
		`"interface_name": "sentinel-wintun"`,
		`"stack": "gvisor"`,
		`"mtu": 1500`,
		`"strict_route": true`,
		`"include_package": [`,
		`"exclude_package": [`,
		`"action": "hijack-dns"`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in compiled singbox client config, got:\n%s", snippet, cfg)
		}
	}

	// 2. Default fallback inbound when ClientInbound is empty
	specEmpty := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
	}
	cfgEmpty, _, err := c.Compile(specEmpty)
	if err != nil {
		t.Fatalf("failed to compile empty spec: %v", err)
	}
	if !strings.Contains(cfgEmpty, `"tag": "socks-in"`) || !strings.Contains(cfgEmpty, `10808`) {
		t.Errorf("expected default socks-in 10808 inbound, got:\n%s", cfgEmpty)
	}
}

func TestSingboxCompiler_ServerInbounds(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ServerInbounds: []ast.ServerInboundSpec{
			// VLESS with Reality
			{
				Tag:           "vless-reality-in",
				Protocol:      "vless",
				Port:          443,
				ListenAddress: "0.0.0.0",
				Security:      "reality",
				SNI:           "gateway.icloud.com",
				PrivateKey:    "private-key-base64",
				ShortIDs:      []string{"12345678"},
				StreamSettings: map[string]interface{}{
					"realitySettings": map[string]interface{}{
						"dest": "gateway.icloud.com:443",
					},
				},
				Clients: []ast.ServerInboundClient{
					{UUID: "uuid-1", Email: "vless-user@test.com", Flow: "xtls-rprx-vision"},
				},
			},
			// Trojan with TLS
			{
				Tag:      "trojan-tls-in",
				Protocol: "trojan",
				Port:     8443,
				Security: "tls",
				CertPath: "/etc/ssl/cert.pem",
				KeyPath:  "/etc/ssl/key.pem",
				SNI:      "trojan.example.com",
				Clients: []ast.ServerInboundClient{
					{Password: "trojan-password", Email: "trojan-user@test.com"},
				},
			},
			// Hysteria 2 server inbound
			{
				Tag:           "hy2-server-in",
				Protocol:      "hysteria2",
				Port:          9443,
				ObfsType:      "salamander",
				ObfsPassword:  "salamander-secret",
				BandwidthUp:   "100mbps",
				BandwidthDown: "500mbps",
				Clients: []ast.ServerInboundClient{
					{Password: "hy2-password", Email: "hy2-user@test.com"},
				},
			},
			// VMess server inbound
			{
				Tag:      "vmess-server-in",
				Protocol: "vmess",
				Port:     10443,
				Clients: []ast.ServerInboundClient{
					{ID: "vmess-uuid", Email: "vmess-user@test.com"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile server inbounds: %v", err)
	}

	expectedSnippets := []string{
		"vless-reality-in",
		"trojan-tls-in",
		"hy2-server-in",
		"vmess-server-in",
		`"server_name": "gateway.icloud.com"`,
		`"private_key": "private-key-base64"`,
		`"certificate_path": "/etc/ssl/cert.pem"`,
		`"key_path": "/etc/ssl/key.pem"`,
		`"salamander-secret"`,
		`"up_mbps": 100`,
		`"down_mbps": 500`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in compiled server config, got:\n%s", snippet, cfg)
		}
	}
}

func TestSingboxCompiler_RoutingAndRuleSets(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.12.0",
		ClashAPIAddress: "127.0.0.1:9090",
		DNS: &ast.DNSSpec{
			RemoteServer: "https://1.1.1.1/dns-query",
			DirectServer: "8.8.8.8",
			Strategy:     "prefer_ipv4",
		},
		ServerNode: &ast.ServerProfile{
			Protocol: ast.ProtoVLESS,
			Address:  "vless.example.com",
			Port:     443,
			UUID:     "uuid-vless",
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Outbounds: []map[string]interface{}{
				{"tag": "direct", "protocol": "direct"},
				{"tag": "block", "protocol": "block"},
				{"tag": "custom-direct", "protocol": "freedom"},
				{"tag": "custom-block", "protocol": "blackhole"},
				{
					"tag":      "hy2-routing-out",
					"protocol": "hysteria2",
					"settings": map[string]interface{}{
						"address":       "hy2.example.com",
						"port":          float64(443),
						"password":      "secret",
						"obfs_type":     "salamander",
						"obfs_password": "obfspassword",
					},
					"stream_settings": map[string]interface{}{
						"tlsSettings": map[string]interface{}{
							"serverName":    "hy2.example.com",
							"allowInsecure": true,
						},
					},
				},
			},
			Rules: []ast.RoutingRule{
				{
					Action:       ast.ActionDirect,
					Domains:      []string{"geosite:ru", "regexp:.*\\.ru$", "regex:^test\\.", "domain:google.com", "full:exact.com", "suffix:example.org", "keyword:login", "plain.domain.com"},
					IPs:          []string{"geoip:private", "geoip:ru", "ip:192.168.1.0/24", "10.10.0.0/16"},
					Ports:        []string{"80", "443"},
					Protocols:    []string{"tcp", "udp", "quic", "http"},
					Users:        []string{"user1@test.com"},
					PackageUIDs:  []string{"10002"},
					ProcessNames: []string{"curl.exe", "discord.exe"},
					InboundTags:  []string{"socks-in"},
				},
				{
					Action:      ast.ActionProxy,
					OutboundTag: "hy2-routing-out",
					Domains:     []string{"openai.com"},
				},
				{
					Action:      ast.ActionBlock,
					OutboundTag: "blocked", // Should map to "block"
					Domains:     []string{"ads.example.com"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile routing and rulesets config: %v", err)
	}

	expectedSnippets := []string{
		`"rule_set"`,
		`"geosite-ru"`,
		`"geoip-ru"`,
		`"domain_regex"`,
		`"domain_suffix"`,
		`"domain_keyword"`,
		`"ip_cidr"`,
		`"10.0.0.0/8"`,
		`"192.168.0.0/16"`,
		`"clash_mode": "Direct"`,
		`"external_controller": "127.0.0.1:9090"`,
		`"dns-remote"`,
		`"detour": "proxy"`,
		`"strategy": "prefer_ipv4"`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in config, got:\n%s", snippet, cfg)
		}
	}
}

func TestSingboxCompiler_RuleSets_V114_Modern(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		ServerNode: &ast.ServerProfile{
			Protocol: ast.ProtoVLESS,
			Address:  "vless.example.com",
			Port:     443,
			UUID:     "uuid-vless",
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{
					Action:  ast.ActionDirect,
					Domains: []string{"geosite:ru"},
					IPs:     []string{"geoip:ru"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile modern sing-box config: %v", err)
	}

	// In 1.14+, legacy download_detour MUST NOT be present
	if strings.Contains(cfg, `"download_detour"`) {
		t.Errorf("expected no legacy download_detour in 1.14+ config, but found it:\n%s", cfg)
	}

	expectedSnippets := []string{
		`"http_clients"`,
		`"tag": "rules-client"`,
		`"default_http_client": "rules-client"`,
		`"http_client": "rules-client"`,
		`"initial_path": "rules/geosite-ru.srs"`,
		`"initial_path": "rules/geoip-ru.srs"`,
		"geosite-ru.srs",
		"geoip-ru.srs",
	}

	for _, s := range expectedSnippets {
		if !strings.Contains(cfg, s) {
			t.Errorf("expected snippet %q in 1.14+ config, got:\n%s", s, cfg)
		}
	}
}

func TestSingboxCompiler_ServerWithProxyOutbounds_AutoDetour(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Port:     10443,
				Protocol: "vless",
				Tag:      "inbound-test",
			},
		},
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{"tag": "direct", "type": "direct"},
				{"tag": "block", "type": "block"},
				{"tag": "proxy-backup", "type": "hysteria2"},
				{
					"tag":  "proxy-urltest-group",
					"type": "urltest",
					"outbounds": []interface{}{
						"proxy-primary",
						"proxy-backup",
					},
				},
			},
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionDirect,
					Domains:     []string{"geosite:category-ru"},
					IPs:         []string{"geoip:ru"},
					OutboundTag: "direct",
				},
				{
					Action:      ast.ActionProxy,
					InboundTags: []string{"inbound-test"},
					OutboundTag: "proxy-urltest-group",
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile server config with proxy outbounds: %v", err)
	}

	// It must automatically select urltest or proxy outbound as detour for rules-client!
	if !strings.Contains(cfg, `"detour": "proxy-urltest-group"`) {
		t.Errorf("expected automatic detour to urltest proxy outbound, got config:\n%s", cfg)
	}
}


func TestSingboxCompiler_LogLevelsAndPaths(t *testing.T) {
	c := NewCompiler()

	levels := []string{"trace", "debug", "info", "warn", "error", "fatal", "panic"}
	for _, lvl := range levels {
		spec := &ast.ConfigSpec{
			TargetCore: ast.CoreSingBox,
			LogLevel:   lvl,
			LogPath:    "/var/log/singbox.log",
		}
		cfg, _, err := c.Compile(spec)
		if err != nil {
			t.Fatalf("failed to compile loglevel %s: %v", lvl, err)
		}
		if !strings.Contains(cfg, `"level": "`+lvl+`"`) || !strings.Contains(cfg, `"/var/log/singbox.log"`) {
			t.Errorf("expected loglevel %s and output path in config: %s", lvl, cfg)
		}
	}

	// Invalid loglevel fallback to "info"
	specInvalid := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		LogLevel:   "unknown_level",
	}
	cfgInvalid, _, _ := c.Compile(specInvalid)
	if !strings.Contains(cfgInvalid, `"level": "info"`) {
		t.Errorf("expected fallback loglevel info: %s", cfgInvalid)
	}
}

func TestSingboxCompiler_AdditionalBranches(t *testing.T) {
	c := NewCompiler()

	// 1. JSON string settings and stream_settings in Routing.Outbounds
	// 2. User ID / Password fallbacks in Server Inbounds
	// 3. Fallback TLS server_name for Hysteria2 outbound
	// 4. Bandwidth parser fallback
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		DNS: &ast.DNSSpec{
			RemoteServer: "tcp://1.0.0.1",
			DirectServer: "1.1.1.1",
			Strategy:     "ipv4_only",
		},
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "vless-fallback-users",
				Protocol: "vless",
				Port:     443,
				Clients: []ast.ServerInboundClient{
					{Password: "pwd-as-uuid"}, // fallback from ID/UUID to Password
				},
				StreamSettings: map[string]interface{}{
					"security": "reality",
					"realitySettings": map[string]interface{}{
						"privateKey":  "priv-key",
						"dest":        "customdest.com:8443",
						"serverNames": []interface{}{"customdest.com"},
						"shortIds":    []interface{}{"11223344"},
					},
				},
			},
			{
				Tag:      "trojan-fallback-users",
				Protocol: "trojan",
				Port:     8443,
				Clients: []ast.ServerInboundClient{
					{UUID: "uuid-as-pwd"}, // fallback from Password to UUID
					{ID: "id-as-pwd"},     // fallback from Password/UUID to ID
				},
				StreamSettings: map[string]interface{}{
					"security": "tls",
					"tlsSettings": map[string]interface{}{
						"serverName":      "trojan.custom.com",
						"certificateFile": "/path/to/cert.crt",
						"keyFile":         "/path/to/key.key",
					},
				},
			},
		},
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":             "hy2-json-settings",
					"protocol":        "hysteria",
					"settings":        `{"address": "hy2-server.com", "port": 443, "password": "pass"}`,
					"stream_settings": `{"tlsSettings": {"allowInsecure": true}}`,
				},
				{
					"tag":             "hy2-int-port",
					"protocol":        "hysteria2",
					"settings":        map[string]interface{}{"address": "hy2.org", "port": 443},
					"stream_settings": map[string]interface{}{"tlsSettings": map[string]interface{}{"allowInsecure": false}},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile additional branches spec: %v", err)
	}

	if !strings.Contains(cfg, `"uuid": "pwd-as-uuid"`) {
		t.Errorf("expected pwd-as-uuid: %s", cfg)
	}
	if !strings.Contains(cfg, `"password": "uuid-as-pwd"`) || !strings.Contains(cfg, `"password": "id-as-pwd"`) {
		t.Errorf("expected fallback passwords: %s", cfg)
	}
	if !strings.Contains(cfg, `"server_port": 8443`) {
		t.Errorf("expected parsed handshake server_port 8443: %s", cfg)
	}
}

func TestSingboxCompiler_ShadowsocksInbounds(t *testing.T) {
	c := NewCompiler()

	// 1. Legacy AEAD Shadowsocks (aes-256-gcm) with "tcp,udp" network
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "ss-legacy-in",
				Protocol: "shadowsocks",
				Port:     20136,
				RawSettings: map[string]interface{}{
					"method":   "aes-256-gcm",
					"password": "secret_password",
					"network":  "tcp,udp",
				},
				Clients: []ast.ServerInboundClient{
					{
						Email:    "test_client_b",
						Password: "secret_password",
					},
				},
			},
			{
				Tag:      "ss-2022-in",
				Protocol: "shadowsocks",
				Port:     20137,
				RawSettings: map[string]interface{}{
					"method":   "2022-blake3-aes-128-gcm",
					"password": "server_psk_key",
					"network":  "tcp",
				},
				Clients: []ast.ServerInboundClient{
					{
						Email:    "user1",
						Password: "user1_key",
					},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile Shadowsocks inbounds: %v", err)
	}

	// For ss-legacy: "method": "aes-256-gcm", "password": "secret_password", NO "network": "tcp,udp"
	if strings.Contains(cfg, `"network": "tcp,udp"`) {
		t.Errorf("config must NOT contain 'network: tcp,udp', got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"method": "aes-256-gcm"`) {
		t.Errorf("expected method aes-256-gcm, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"network": "tcp"`) {
		t.Errorf("expected network tcp for ss-2022, got:\n%s", cfg)
	}
}

func TestSingboxCompiler_Hysteria2PortHoppingOutbound(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "hy2-relay",
					"protocol": "hysteria2",
					"settings": map[string]interface{}{
						"address":  "example.com",
						"port":     "20000-30000",
						"password": "secret_password_123",
						"obfs": map[string]interface{}{
							"type": "salamander",
							"salamander": map[string]interface{}{
								"password": "salamander_secret",
							},
						},
					},
					"streamSettings": map[string]interface{}{
						"security": "tls",
						"tlsSettings": map[string]interface{}{
							"serverName":    "test.example.com",
							"allowInsecure": true,
						},
					},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile Hysteria 2 outbound: %v", err)
	}

	if !strings.Contains(cfg, `"20000:30000"`) {
		t.Errorf("expected server_ports with 20000:30000, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"secret_password_123"`) {
		t.Errorf("expected password secret_password_123, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"test.example.com"`) {
		t.Errorf("expected server_name, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"salamander_secret"`) {
		t.Errorf("expected obfs password salamander_secret, got:\n%s", cfg)
	}
	if strings.Contains(cfg, `"salamander": {`) {
		t.Errorf("sing-box obfs should be flat and not contain nested salamander struct, got:\n%s", cfg)
	}
}

func TestSingboxCompiler_FallbackURLTestGroup(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "hy2-out",
					"protocol": "hysteria2",
					"settings": map[string]interface{}{
						"address":               "hy2.example.com",
						"port":                  443,
						"password":              "pass123",
						"fallback_outbound":     "vless-backup",
						"health_check_url":      "https://www.gstatic.com/generate_204",
						"health_check_interval": 15,
						"fallback_strategy":     "priority",
					},
					"streamSettings": map[string]interface{}{
						"security": "tls",
						"tlsSettings": map[string]interface{}{
							"serverName": "hy2.example.com",
						},
					},
				},
				{
					"tag":      "vless-backup",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "vless.example.com",
								"port":    443,
								"users": []interface{}{
									map[string]interface{}{
										"id": "e99dc462-8409-4e45-bf28-665544332211",
									},
								},
							},
						},
					},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile fallback config: %v", err)
	}

	if !strings.Contains(cfg, `"type": "urltest"`) {
		t.Errorf("expected urltest group in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"tag": "hy2-out"`) {
		t.Errorf("expected urltest group with tag hy2-out, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"hy2-out-primary"`) {
		t.Errorf("expected hy2-out-primary node tag, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"vless-backup"`) {
		t.Errorf("expected vless-backup in outbounds list, got:\n%s", cfg)
	}
}

func TestSingboxCompiler_AllInboundProtocols(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ServerInbounds: []ast.ServerInboundSpec{
			// 1. Shadowsocks Classic (chacha20-ietf-poly1305) with clients
			{
				Tag:      "ss-classic-in",
				Port:     20136,
				Protocol: "shadowsocks",
				RawSettings: map[string]interface{}{
					"method":  "chacha20-ietf-poly1305",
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
					"method": "2022-blake3-aes-128-gcm",
				},
				Clients: []ast.ServerInboundClient{
					{
						Password: "key1",
						Email:    "user1@test.com",
					},
					{
						ID:    "key2",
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
			// 4. VMess
			{
				Tag:      "vmess-in",
				Port:     30001,
				Protocol: "vmess",
				Clients: []ast.ServerInboundClient{
					{
						UUID:  "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
						Email: "vmess-user",
					},
				},
			},
			// 5. Trojan
			{
				Tag:      "trojan-in",
				Port:     30002,
				Protocol: "trojan",
				Security: "tls",
				SNI:      "example.com",
				Clients: []ast.ServerInboundClient{
					{
						ID:    "trojan-pass",
						Email: "trojan-user",
					},
				},
			},
			// 6. Hysteria 2 with Salamander obfs and masquerade
			{
				Tag:          "hy2-in",
				Port:         8443,
				Protocol:     "hysteria2",
				ObfsType:     "salamander",
				ObfsPassword: "my-obfs-password",
				MasqType:     "proxy",
				MasqValue:    "https://yahoo.com",
				Clients: []ast.ServerInboundClient{
					{
						Password: "hy2-user-password",
						Email:    "hy2-user",
					},
				},
			},
			// 7. TUIC
			{
				Tag:      "tuic-in",
				Port:     30003,
				Protocol: "tuic",
				Clients: []ast.ServerInboundClient{
					{
						UUID:     "tuic-uuid-1234",
						Password: "tuic-password",
						Email:    "tuic-user",
					},
				},
			},
			// 8. SOCKS5 with Auth
			{
				Tag:      "socks-in",
				Port:     30004,
				Protocol: "socks",
				Clients: []ast.ServerInboundClient{
					{
						Email:    "socks-user",
						Password: "socks-pass",
					},
				},
			},
			// 9. HTTP with Auth
			{
				Tag:      "http-in",
				Port:     30005,
				Protocol: "http",
				Clients: []ast.ServerInboundClient{
					{
						Email:    "http-user",
						Password: "http-pass",
					},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile all Sing-box inbound protocols: %v", err)
	}

	// 1. Shadowsocks Classic password
	if !strings.Contains(cfg, `"password": "mock-ss-pass-16c"`) {
		t.Errorf("expected shadowsocks password: %s", cfg)
	}

	// 2. Shadowsocks 2022 users
	if !strings.Contains(cfg, `"password": "key1"`) || !strings.Contains(cfg, `"password": "key2"`) {
		t.Errorf("expected ss 2022 users: %s", cfg)
	}

	// 3. VLESS Reality + Vision
	if !strings.Contains(cfg, `"flow": "xtls-rprx-vision"`) {
		t.Errorf("expected vless vision flow: %s", cfg)
	}

	// 4. Trojan & VMess
	if !strings.Contains(cfg, `"password": "trojan-pass"`) {
		t.Errorf("expected trojan password: %s", cfg)
	}
	if !strings.Contains(cfg, `"uuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890"`) {
		t.Errorf("expected vmess uuid: %s", cfg)
	}

	// 5. Hysteria 2 obfs and masquerade
	if !strings.Contains(cfg, `"type": "salamander"`) || !strings.Contains(cfg, `"password": "my-obfs-password"`) {
		t.Errorf("expected hysteria2 salamander obfs: %s", cfg)
	}
	if !strings.Contains(cfg, `"type": "proxy"`) || !strings.Contains(cfg, `"url": "https://yahoo.com"`) {
		t.Errorf("expected hysteria2 masquerade proxy: %s", cfg)
	}

	// 6. TUIC
	if !strings.Contains(cfg, `"type": "tuic"`) || !strings.Contains(cfg, `"uuid": "tuic-uuid-1234"`) {
		t.Errorf("expected tuic uuid: %s", cfg)
	}

	// 7. SOCKS & HTTP
	if !strings.Contains(cfg, `"username": "socks-user"`) || !strings.Contains(cfg, `"password": "socks-pass"`) {
		t.Errorf("expected socks user/pass: %s", cfg)
	}
	if !strings.Contains(cfg, `"username": "http-user"`) || !strings.Contains(cfg, `"password": "http-pass"`) {
		t.Errorf("expected http user/pass: %s", cfg)
	}
}





func TestSingboxCompiler_RuleSet_MultiTierFallback(t *testing.T) {
	c := NewCompiler()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		LogLevel:   "info",
		ServerNode: &ast.ServerProfile{
			Name:     "Test-Proxy-Outbound",
			Protocol: ast.ProtoVLESS,
			Address:  "1.2.3.4",
			Port:     443,
			UUID:     "b9f3857a-ce20-4e1e-b5e0-6f3d141fa2b2",
		},
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{
					Action:  ast.ActionDirect,
					Domains: []string{"geosite:category-ru"},
					IPs:     []string{"geoip:ru"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile: %v", err)
	}

	// When direct mirrors are reachable (isDirect=true), rules-client must NOT detour through the proxy!
	var parsed struct {
		HttpClients []struct {
			Tag    string `json:"tag"`
			Detour string `json:"detour"`
		} `json:"http_clients"`
	}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("failed to parse json: %v", err)
	}
	for _, cl := range parsed.HttpClients {
		if cl.Tag == "rules-client" && cl.Detour == "Test-Proxy-Outbound" {
			t.Errorf("rules-client should not detour through proxy when direct mirror is reachable, got: %s", cfg)
		}
	}
	if !strings.Contains(cfg, `"initial_path": "rules/geosite-category-ru.srs"`) {
		t.Errorf("expected initial_path for geosite-category-ru, got: %s", cfg)
	}
	if !strings.Contains(cfg, `"initial_path": "rules/geoip-ru.srs"`) {
		t.Errorf("expected initial_path for geoip-ru, got: %s", cfg)
	}
}

func TestCompile_BlockIPv6Rule(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionBlock,
					OutboundTag: "block",
					IPs:         []string{"::/0"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile: %v", err)
	}

	if !strings.Contains(cfg, `"ip_version": 6`) {
		t.Errorf("expected ip_version: 6 in compiled config, got: %s", cfg)
	}
	if !strings.Contains(cfg, `"action": "reject"`) {
		t.Errorf("expected action: reject in compiled config, got: %s", cfg)
	}
}

func TestCompile_SingBoxMultiHopChain(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ChainNodes: []*ast.ServerProfile{
			{
				Name:      "EntryNode",
				Protocol:  ast.ProtoHysteria2,
				Address:   "1.1.1.1",
				Port:      443,
				Password:  "hy2pass123",
			},
			{
				Name:      "RelayNode",
				Protocol:  ast.ProtoTrojan,
				Address:   "2.2.2.2",
				Port:      443,
				Password:  "trojanpass123",
			},
			{
				Name:      "ExitNode",
				Protocol:  ast.ProtoVLESS,
				Address:   "3.3.3.3",
				Port:      443,
				UUID:      "c0000000-0000-0000-0000-000000000003",
			},
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{
					Action:  ast.ActionProxy,
					Domains: []string{"domain:youtube.com"},
				},
			},
		},
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile multi-hop sing-box config: %v", err)
	}

	// 1. Tags
	if !strings.Contains(cfg, `"tag": "chain-1-EntryNode"`) {
		t.Errorf("expected chain-1-EntryNode tag in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"tag": "chain-2-RelayNode"`) {
		t.Errorf("expected chain-2-RelayNode tag in config, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"tag": "chain-3-ExitNode"`) {
		t.Errorf("expected chain-3-ExitNode tag in config, got:\n%s", cfg)
	}

	// 2. Detour chaining
	if !strings.Contains(cfg, `"detour": "chain-1-EntryNode"`) {
		t.Errorf("expected detour: chain-1-EntryNode for RelayNode, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"detour": "chain-2-RelayNode"`) {
		t.Errorf("expected detour: chain-2-RelayNode for ExitNode, got:\n%s", cfg)
	}

	// 3. Final routing to exit node
	if !strings.Contains(cfg, `"final": "chain-3-ExitNode"`) {
		t.Errorf("expected final route to be chain-3-ExitNode, got:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"outbound": "chain-3-ExitNode"`) {
		t.Errorf("expected routing rule to target chain-3-ExitNode, got:\n%s", cfg)
	}
}

func TestSingboxCompiler_FallbackStrategiesAndClashModeOrder(t *testing.T) {
	c := NewCompiler()

	buildSpec := func(strategy string, clashAddr string, interval int) *ast.ConfigSpec {
		return &ast.ConfigSpec{
			TargetCore:      ast.CoreSingBox,
			ClashAPIAddress: clashAddr,
			Routing: &ast.RoutingSpec{
				DefaultAction: ast.ActionDirect,
				Outbounds: []map[string]interface{}{
					{
						"tag":      "hy2-out",
						"protocol": "hysteria2",
						"settings": map[string]interface{}{
							"address":               "1.2.3.4",
							"port":                  443,
							"password":              "secret",
							"backup_outbounds":      []string{"vless-bak"},
							"fallback_strategy":     strategy,
							"health_check_interval": interval,
						},
					},
					{
						"tag":      "vless-bak",
						"protocol": "vless",
						"settings": map[string]interface{}{
							"address": "5.6.7.8",
							"port":    443,
							"id":      "uuid-1234",
						},
					},
				},
				Rules: []ast.RoutingRule{
					{
						Action:      ast.ActionProxy,
						OutboundTag: "hy2-out",
						InboundTags: []string{"inbound-11"},
					},
				},
			},
		}
	}

	// 1. Strict priority + ClashAPI -> selector with default=primary, interrupt_exist_connections=false, clash_mode before inbound rule
	cfgJSON, warnings, err := c.Compile(buildSpec("priority", "127.0.0.1:9090", 120))
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("expected no warnings for Clash-managed priority, got %+v", warnings)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	outbounds := parsed["outbounds"].([]interface{})
	var hyGroup map[string]interface{}
	for _, ob := range outbounds {
		m := ob.(map[string]interface{})
		if m["tag"] == "hy2-out" {
			hyGroup = m
			break
		}
	}
	if hyGroup == nil {
		t.Fatalf("missing hy2-out group")
	}
	if hyGroup["type"] != "selector" {
		t.Errorf("expected selector type for priority+clash_api, got %v", hyGroup["type"])
	}
	if hyGroup["default"] != "hy2-out-primary" {
		t.Errorf("expected default=hy2-out-primary, got %v", hyGroup["default"])
	}
	if hyGroup["interrupt_exist_connections"] != false {
		t.Errorf("expected interrupt_exist_connections=false, got %v", hyGroup["interrupt_exist_connections"])
	}

	rules := parsed["route"].(map[string]interface{})["rules"].([]interface{})
	clashIdx, inboundIdx := -1, -1
	for i, r := range rules {
		rm := r.(map[string]interface{})
		if rm["clash_mode"] == "Direct" {
			clashIdx = i
		}
		if rm["outbound"] == "hy2-out" {
			inboundIdx = i
		}
	}
	if clashIdx < 0 || inboundIdx < 0 || clashIdx >= inboundIdx {
		t.Errorf("expected clash_mode=Direct (idx %d) before inbound rule (idx %d)", clashIdx, inboundIdx)
	}

	// 2. least_ping + custom 180s interval -> urltest with tolerance=50, interval="180s" (not 15s), interrupt_exist_connections=false
	cfgLeast, _, err := c.Compile(buildSpec("least_ping", "127.0.0.1:9090", 180))
	if err != nil {
		t.Fatalf("compile least_ping failed: %v", err)
	}
	var parsedLeast map[string]interface{}
	_ = json.Unmarshal([]byte(cfgLeast), &parsedLeast)
	for _, ob := range parsedLeast["outbounds"].([]interface{}) {
		m := ob.(map[string]interface{})
		if m["tag"] == "hy2-out" {
			if m["type"] != "urltest" {
				t.Errorf("expected urltest for least_ping, got %v", m["type"])
			}
			if int(m["tolerance"].(float64)) != 50 {
				t.Errorf("expected tolerance 50 for least_ping, got %v", m["tolerance"])
			}
			if m["interval"] != "180s" {
				t.Errorf("expected interval 180s (not capped to 15s), got %v", m["interval"])
			}
			if m["interrupt_exist_connections"] != false {
				t.Errorf("expected interrupt_exist_connections=false, got %v", m["interrupt_exist_connections"])
			}
		}
	}

	// 3. round_robin -> urltest tolerance=50 + downgrade NegotiationWarning
	cfgRR, rrWarnings, err := c.Compile(buildSpec("round_robin", "127.0.0.1:9090", 0))
	if err != nil {
		t.Fatalf("compile round_robin failed: %v", err)
	}
	if len(rrWarnings) == 0 {
		t.Errorf("expected warning for round_robin on sing-box")
	}
	if !strings.Contains(cfgRR, `"interval": "30s"`) {
		t.Errorf("expected default interval 30s, got:\n%s", cfgRR)
	}
}

func TestSingboxCompiler_ServerSniffingDefaults(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "ss-nil",
				Protocol: ast.ProtoShadowsocks,
				Port:     20136,
				RawSettings: map[string]interface{}{
					"method":   "chacha20-ietf-poly1305",
					"password": "pass",
				},
				Sniffing: nil,
			},
			{
				Tag:      "http-empty",
				Protocol: ast.ProtoHTTP,
				Port:     37366,
				Sniffing: map[string]interface{}{},
			},
			{
				Tag:      "vless-enabled",
				Protocol: ast.ProtoVLESS,
				Port:     48423,
				Sniffing: map[string]interface{}{"enabled": true},
			},
			{
				Tag:      "socks-disabled",
				Protocol: ast.ProtoSocks,
				Port:     1080,
				Sniffing: map[string]interface{}{"enabled": false},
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
	rules := parsed["route"].(map[string]interface{})["rules"].([]interface{})
	var sniffInbounds []string
	for _, r := range rules {
		rm := r.(map[string]interface{})
		if rm["action"] == "sniff" {
			for _, inb := range rm["inbound"].([]interface{}) {
				sniffInbounds = append(sniffInbounds, inb.(string))
			}
		}
	}

	want := map[string]bool{"ss-nil": true, "http-empty": true, "vless-enabled": true}
	got := map[string]bool{}
	for _, s := range sniffInbounds {
		got[s] = true
	}
	if len(got) != len(want) || got["socks-disabled"] {
		t.Fatalf("unexpected sniffed inbounds %v, want ss-nil, http-empty, vless-enabled (excluding socks-disabled)", sniffInbounds)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing expected sniffed inbound %q in %v", k, sniffInbounds)
		}
	}
}

func TestSingboxCompiler_BitTorrentSplitAndCombinedProtocol(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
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
	rules := parsed["route"].(map[string]interface{})["rules"].([]interface{})

	var foundBTProtoOnly, foundBTDomainOnly, foundQUICCombined bool
	for _, r := range rules {
		rm := r.(map[string]interface{})
		protos, hasProto := rm["protocol"].([]interface{})
		_, hasExact := rm["domain"]
		_, hasKW := rm["domain_keyword"]
		_, hasSuffix := rm["domain_suffix"]

		if hasProto && len(protos) == 1 && protos[0] == "bittorrent" && !hasExact && !hasKW && !hasSuffix {
			foundBTProtoOnly = true
		}
		if !hasProto && hasSuffix && hasKW {
			foundBTDomainOnly = true
		}
		if hasProto && len(protos) == 1 && protos[0] == "quic" && hasSuffix {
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

func TestSingboxCompiler_DisabledRulesSkipped(t *testing.T) {
	c := NewCompiler()
	disabledFalse := false
	disabledZero := false
	enabledTrue := true

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionBlock,
					Protocols:   []string{"udp"},
					OutboundTag: "block",
					Enable:      &disabledFalse,
				},
				{
					Action:      ast.ActionBlock,
					Domains:     []string{"disabled-site.com"},
					OutboundTag: "block",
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
	rules := parsed["route"].(map[string]interface{})["rules"].([]interface{})

	for _, r := range rules {
		rm := r.(map[string]interface{})
		if net, ok := rm["network"].(string); ok && net == "udp" {
			t.Errorf("disabled UDP block rule was compiled into Sing-box config: %v", rm)
		}
		if doms, ok := rm["domain"].([]interface{}); ok {
			for _, d := range doms {
				if d == "disabled-site.com" {
					t.Errorf("disabled domain rule was compiled into Sing-box config: %v", rm)
				}
			}
		}
	}
}

func TestSingboxCompiler_RegressionFixes(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		ServerNode: &ast.ServerProfile{
			Name:      "proxy-out",
			Protocol:  ast.ProtoVLESS,
			Address:   "vpn.example.com",
			Port:      443,
			UUID:      "11111111-1111-1111-1111-111111111111",
			Security:  ast.SecurityTLS,
			SNI:       "vpn.example.com",
		},
		ClientInbound: &ast.ClientInboundSpec{
			Mode:         ast.InboundModeSystemProxy,
			HTTPPort:     10809,
			AuthEnabled:  true,
			AuthUsername: "alice",
			AuthPassword: "secret",
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionDirect,
			Rules: []ast.RoutingRule{
				{
					Action:           ast.ActionProxy,
					OutboundTag:      "proxy",
					Domains:          []string{"domain:example.org", "full:exact.example.org"},
					IPs:              []string{"1.2.3.4/32", "::/0"},
					PackageUIDs:      []string{"1001", "1002"},
					NetworkProtocols: []string{"tcp", "udp"},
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

	route := parsed["route"].(map[string]interface{})
	if final, _ := route["final"].(string); final != "direct" {
		t.Errorf("expected route.final='direct' for DefaultAction Direct, got %q", final)
	}

	// Verify HTTP inbound auth
	var foundHTTPAuth bool
	for _, ibRaw := range parsed["inbounds"].([]interface{}) {
		ib := ibRaw.(map[string]interface{})
		if ib["tag"] == "http-in" {
			users, ok := ib["users"].([]interface{})
			if ok && len(users) == 1 {
				foundHTTPAuth = true
			}
		}
	}
	if !foundHTTPAuth {
		t.Errorf("expected auth users on http-in inbound, got %v", parsed["inbounds"])
	}

	// Verify rules: domain_suffix, domain, numeric user_id, resolved proxy tag, separated ::/0 ip_version:6
	var foundSuffix, foundFull, foundUIDs, foundIPv6Wildcard, foundResolvedTag bool
	for _, rRaw := range route["rules"].([]interface{}) {
		rm := rRaw.(map[string]interface{})
		if ds, ok := rm["domain_suffix"].([]interface{}); ok {
			for _, d := range ds {
				if d == "example.org" {
					foundSuffix = true
				}
			}
		}
		if dm, ok := rm["domain"].([]interface{}); ok {
			for _, d := range dm {
				if d == "exact.example.org" {
					foundFull = true
				}
			}
		}
		if uids, ok := rm["user_id"].([]interface{}); ok && len(uids) == 2 {
			foundUIDs = true
		}
		if ipv, ok := rm["ip_version"].(float64); ok && ipv == 6 {
			foundIPv6Wildcard = true
			if _, hasCidr := rm["ip_cidr"]; hasCidr {
				t.Errorf("ip_version:6 wildcard rule should not share ip_cidr: %v", rm)
			}
		}
		if ob, ok := rm["outbound"].(string); ok && ob == "proxy-out" {
			foundResolvedTag = true
		}
		if ob, ok := rm["outbound"].(string); ok && ob == "proxy" {
			t.Errorf("abstract 'proxy' tag should have been resolved to 'proxy-out'")
		}
	}
	if !foundSuffix || !foundFull || !foundUIDs || !foundIPv6Wildcard || !foundResolvedTag {
		t.Errorf("missing expected rule fields: suffix=%v full=%v uids=%v ipv6=%v resolvedTag=%v rules=%v",
			foundSuffix, foundFull, foundUIDs, foundIPv6Wildcard, foundResolvedTag, route["rules"])
	}

	// Verify Global Proxy does NOT emit .ru direct DNS rule
	globalSpec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		ServerNode: &ast.ServerProfile{
			ID:       "proxy-out",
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
	if strings.Contains(globalCfg, `"xn--p1ai"`) {
		t.Errorf("global proxy config should not force .ru/.xn--p1ai DNS direct:\n%s", globalCfg)
	}
}

func TestSingboxCompiler_WorkDirAndPathSafety(t *testing.T) {
	c := NewCompiler()

	// 1. Valid Unix WorkDir resolves cache.db and rules/<tag>.srs cleanly
	unixSpec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		WorkDir:     "/var/lib/sentinel/singbox",
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionDirect, Domains: []string{"geosite:ru"}},
			},
		},
	}
	cfgUnix, _, err := c.Compile(unixSpec)
	if err != nil {
		t.Fatalf("Compile with valid Unix WorkDir failed: %v", err)
	}
	if !strings.Contains(cfgUnix, `"path": "/var/lib/sentinel/singbox/cache.db"`) {
		t.Errorf("expected cache_file.path under Unix WorkDir, got:\n%s", cfgUnix)
	}
	if !strings.Contains(cfgUnix, `"initial_path": "/var/lib/sentinel/singbox/rules/geosite-ru.srs"`) {
		t.Errorf("expected initial_path under Unix WorkDir, got:\n%s", cfgUnix)
	}

	// 2. Valid Windows WorkDir preserves Windows backslash separators
	winSpec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		WorkDir:     `C:\ProgramData\Sentinel\sb`,
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionDirect, Domains: []string{"geosite:ru"}},
			},
		},
	}
	cfgWin, _, err := c.Compile(winSpec)
	if err != nil {
		t.Fatalf("Compile with valid Windows WorkDir failed: %v", err)
	}
	if !strings.Contains(cfgWin, `cache.db`) || !strings.Contains(cfgWin, `rules\\geosite-ru.srs`) {
		t.Errorf("expected Windows paths under WorkDir, got:\n%s", cfgWin)
	}

	// 3. Reject unsafe WorkDir values (relative, traversal, UNC)
	for _, badDir := range []string{"relative/dir", "/var/../etc", `\\attacker\share\sb`, "/tmp\x00evil"} {
		badSpec := &ast.ConfigSpec{
			TargetCore: ast.CoreSingBox,
			WorkDir:    badDir,
		}
		if _, _, err := c.Compile(badSpec); err == nil {
			t.Errorf("expected WorkDir %q to be rejected", badDir)
		}
	}

	// 4. Reject unsafe rule-set tag traversal
	badTagSpec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		WorkDir:     "/var/lib/sentinel/sb",
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionBlock, Domains: []string{"geosite:../../etc/passwd"}},
			},
		},
	}
	if _, _, err := c.Compile(badTagSpec); err == nil {
		t.Errorf("expected unsafe geosite tag traversal to be rejected")
	}
}

func TestSingboxCompiler_FakeIPAndFindProcess(t *testing.T) {
	c := NewCompiler()

	// 1. FakeIP enabled with custom IPv4 + IPv6 range & SystemProxy ProcessNames enables find_process
	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		ClientInbound: &ast.ClientInboundSpec{
			Mode:      ast.InboundModeSystemProxy,
			SocksPort: 10808,
		},
		ServerNode: &ast.ServerProfile{
			Name:     "proxy-out",
			Protocol: ast.ProtoVLESS,
			Address:  "203.0.113.10",
			Port:     443,
			UUID:     "11111111-1111-1111-1111-111111111111",
		},
		DNS: &ast.DNSSpec{
			RemoteServer: "https://1.1.1.1/dns-query",
			DirectServer: "8.8.8.8",
			Strategy:     "prefer_ipv4",
			FakeIP:       true,
			FakeIPRange:  "10.250.0.0/16, fc00::/18",
		},
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionDirect, Domains: []string{"geosite:ru"}},
				{Action: ast.ActionProxy, ProcessNames: []string{"chrome.exe"}},
			},
		},
	}

	cfgStr, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("Compile with FakeIP + ProcessNames failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfgStr), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	route, _ := parsed["route"].(map[string]interface{})
	if fp, _ := route["find_process"].(bool); !fp {
		t.Errorf("expected route.find_process=true for system_proxy with ProcessNames rule, got: %v", route["find_process"])
	}

	dnsCfg, _ := parsed["dns"].(map[string]interface{})
	if _, hasIC := dnsCfg["independent_cache"]; hasIC {
		t.Errorf("expected deprecated dns.independent_cache to be omitted on Sing-box 1.14+, got: %v", dnsCfg["independent_cache"])
	}
	servers, _ := dnsCfg["servers"].([]interface{})
	foundFakeIPSrv := false
	for _, item := range servers {
		s, _ := item.(map[string]interface{})
		if s["tag"] == "dns-fakeip" && s["type"] == "fakeip" && s["inet4_range"] == "10.250.0.0/16" && s["inet6_range"] == "fc00::/18" {
			foundFakeIPSrv = true
		}
	}
	if !foundFakeIPSrv {
		t.Errorf("expected dns-fakeip server with inet4_range and inet6_range, got: %+v", servers)
	}
	dnsRules, _ := dnsCfg["rules"].([]interface{})
	if len(dnsRules) < 2 {
		t.Fatalf("expected at least 2 DNS rules (.ru direct + fakeip), got: %+v", dnsRules)
	}
	lastRule, _ := dnsRules[len(dnsRules)-1].(map[string]interface{})
	if lastRule["server"] != "dns-fakeip" {
		t.Errorf("expected final fakeip rule last so direct rules match first, got: %+v", dnsRules)
	}

	// 2. Default FakeIPRange falls back to 198.18.0.0/15, MobileVpn omits find_process
	mobileSpec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.0",
		ClientInbound: &ast.ClientInboundSpec{
			Mode:      ast.InboundModeMobileVpn,
			SocksPort: 10808,
		},
		ServerNode: spec.ServerNode,
		DNS: &ast.DNSSpec{
			RemoteServer: "1.1.1.1",
			DirectServer: "8.8.8.8",
			Strategy:     "ipv4_only",
			FakeIP:       true,
		},
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionProxy, ProcessNames: []string{"chrome.exe"}},
			},
		},
	}
	mobileCfg, _, err := c.Compile(mobileSpec)
	if err != nil {
		t.Fatalf("mobile compile failed: %v", err)
	}
	if !strings.Contains(mobileCfg, `"inet4_range": "198.18.0.0/15"`) {
		t.Errorf("expected default 198.18.0.0/15 inet4_range, got:\n%s", mobileCfg)
	}
	if strings.Contains(mobileCfg, `"find_process"`) {
		t.Errorf("expected find_process omitted for mobile_vpn, got:\n%s", mobileCfg)
	}
}

func TestCompile_SingBoxChainStripsStaleInheritedDetour(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		ChainNodes: []*ast.ServerProfile{
			{
				Name:        "Entry",
				Protocol:    ast.ProtoVLESS,
				Address:     "198.51.100.1",
				Port:        443,
				UUID:        "11111111-1111-4111-8111-111111111111",
				Detour:      "stale-detour",
				DialerProxy: "stale-dialer",
				Extra:       map[string]interface{}{"detour": "stale-extra"},
			},
			{
				Name:     "Exit",
				Protocol: ast.ProtoTrojan,
				Address:  "203.0.113.2",
				Port:     443,
				Password: "pw",
				Security: ast.SecurityTLS,
				SNI:      "exit.example.com",
			},
		},
	}
	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("Sing-box ChainNodes compile failed: %v", err)
	}
	if strings.Contains(cfg, "stale-detour") || strings.Contains(cfg, "stale-dialer") || strings.Contains(cfg, "stale-extra") {
		t.Fatalf("ChainNodes[0] must not retain stale detour/dialerProxy:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"detour": "chain-1-Entry"`) {
		t.Fatalf("expected hop 2 detour pointing to chain-1-Entry:\n%s", cfg)
	}
}
