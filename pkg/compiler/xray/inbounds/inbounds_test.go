package inbounds

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestBuild_EmptyFallbackAndClientInbounds(t *testing.T) {
	emptyInbs, err := Build(&ast.ConfigSpec{})
	if err != nil {
		t.Fatalf("Build empty spec failed: %v", err)
	}
	if len(emptyInbs) != 1 || emptyInbs[0]["tag"] != "socks-in" || emptyInbs[0]["port"] != 10808 {
		t.Fatalf("unexpected fallback inbound: %+v", emptyInbs)
	}

	spec := &ast.ConfigSpec{
		ClientInbound: &ast.ClientInboundSpec{
			Mode:              ast.InboundModeDesktopTun,
			SocksPort:         10808,
			HTTPPort:          10809,
			AuthEnabled:       true,
			AuthUsername:      "u",
			AuthPassword:      "p",
			LanSharingEnabled: true,
			LanHTTPPort:       20809,
			LanSocksPort:      20808,
		},
	}
	inbs, err := Build(spec)
	if err != nil {
		t.Fatalf("Build client spec failed: %v", err)
	}
	tags := make(map[string]map[string]interface{}, len(inbs))
	for _, in := range inbs {
		tags[in["tag"].(string)] = in
	}
	for _, req := range []string{"socks-in", "http-in", "tun-in", "lan-http-in", "lan-socks-in"} {
		if _, ok := tags[req]; !ok {
			t.Errorf("missing expected client inbound %q", req)
		}
	}
}

func TestBuild_ServerInboundsAndUnsupportedError(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:       "vless-tcp",
				Protocol:  "vless",
				Port:      443,
				Transport: "tcp",
				Security:  "reality",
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
				Protocol:  "vless",
				Port:      8443,
				Transport: "ws",
				Security:  "tls",
				SNI:       "ws.example.com",
				CertPath:  "/etc/ssl/cert.pem",
				KeyPath:   "/etc/ssl/key.pem",
				Clients: []ast.ServerInboundClient{
					{Email: "u2", UUID: "22222222-2222-2222-2222-222222222222", Flow: "xtls-rprx-vision"},
				},
			},
			{
				Tag:      "trojan-in",
				Protocol: "trojan",
				Port:     9443,
				Security: "tls",
				CertPath: "/etc/ssl/cert.pem",
				KeyPath:  "/etc/ssl/key.pem",
				Clients:  []ast.ServerInboundClient{{Email: "t1", Password: "pw"}},
			},
			{
				Tag:      "ss-in",
				Protocol: "shadowsocks",
				Port:     8388,
				RawSettings: map[string]interface{}{
					"method":   "aes-256-gcm",
					"password": "secret",
				},
			},
			{
				Tag:      "socks-srv",
				Protocol: "socks",
				Port:     1080,
				Clients:  []ast.ServerInboundClient{{Email: "alice", Password: "pw"}},
			},
			{
				Tag:      "wg-in",
				Protocol: "wireguard",
				Port:     51820,
				RawSettings: map[string]interface{}{
					"secretKey": "privk",
				},
			},
		},
	}

	inbs, err := Build(spec)
	if err != nil {
		t.Fatalf("Build server inbounds failed: %v", err)
	}
	if len(inbs) != 6 {
		t.Fatalf("expected 6 server inbounds, got %d", len(inbs))
	}

	// TCP+REALITY retains xtls-rprx-vision flow; WS+TLS clears it.
	c1 := inbs[0]["settings"].(map[string]interface{})["clients"].([]map[string]interface{})[0]
	if c1["flow"] != "xtls-rprx-vision" {
		t.Errorf("expected flow xtls-rprx-vision on TCP+REALITY, got %+v", c1)
	}
	c2 := inbs[1]["settings"].(map[string]interface{})["clients"].([]map[string]interface{})[0]
	if _, hasFlow := c2["flow"]; hasFlow {
		t.Errorf("expected flow stripped on WS+TLS, got %+v", c2)
	}

	if _, err := Build(&ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{{Tag: "bad", Protocol: "nonexistent-proto", Port: 9999}},
	}); err == nil {
		t.Errorf("expected error for unsupported xray inbound protocol")
	}
}

func TestBuild_ExtendedProtocolsStreamSettingsAndErrors(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:       "vmess-xhttp",
				Protocol:  "vmess",
				Port:      12001,
				Transport: "h2",
				Security:  ast.SecurityTLS,
				SNI:       "vm.example.com",
				CertPath:  "/etc/c.pem",
				KeyPath:   "/etc/k.pem",
				Clients: []ast.ServerInboundClient{
					{Email: "vm1", UUID: "11111111-1111-1111-1111-111111111111", AlterID: 2, Security: "aes-128-gcm"},
				},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"allowInsecure": true,
						"alpn":          "h2,http/1.1",
						"curves":        "X25519,P-256",
					},
				},
			},
			{
				Tag:      "vmess-auto",
				Protocol: "vmess",
				Port:     12002,
			},
			{
				Tag:      "http-srv",
				Protocol: "http",
				Port:     12003,
				Clients:  []ast.ServerInboundClient{{Email: "hu", Password: "hp"}},
			},
			{
				Tag:      "inbound-hybridge-socks",
				Protocol: "socks",
				Port:     12004,
				Clients:  []ast.ServerInboundClient{{Email: "su", Password: "sp"}},
			},
			{
				Tag:      "dokodemo-in",
				Protocol: "dokodemo-door",
				Port:     12005,
			},
			{
				Tag:      "tun-srv",
				Protocol: "tun",
				RawSettings: map[string]interface{}{
					"mtu":     1400,
					"DNS":     "1.1.1.1,8.8.8.8",
					"gateway": "10.0.0.1/24",
				},
			},
			{
				Tag:      "masque-in",
				Protocol: "masque",
				Port:     12006,
				SNI:      "mq.example.com",
				CertPath: "/etc/c.pem",
				KeyPath:  "/etc/k.pem",
				Clients:  []ast.ServerInboundClient{{Email: "mq1", UUID: "22222222-2222-2222-2222-222222222222"}},
			},
			{
				Tag:      "hy2-native",
				Protocol: "hysteria",
				Port:     12007,
				SNI:      "hy.example.com",
				CertPath: "/etc/c.pem",
				KeyPath:  "/etc/k.pem",
			},
			{
				Tag:      "hy2-socks-bridge",
				Protocol: "hysteria2",
				Port:     12008,
			},
			{
				Tag:       "wg-rich",
				Protocol:  "wireguard",
				Port:      12009,
				Transport: "tcp",
				Clients: []ast.ServerInboundClient{
					{ID: "peer1", Password: "pub1", PreSharedKey: "psk1", KeepAlive: 25},
				},
				FinalMask: map[string]interface{}{
					"udp": []interface{}{map[string]interface{}{"type": "salamander"}},
				},
			},
			{
				Tag:       "tcp-http-norm",
				Protocol:  "vless",
				Port:      12010,
				Transport: "kcp",
				Security:  ast.SecurityReality,
				SNI:       "www.microsoft.com",
				PrivateKey: "privk",
				ShortIDs:  []string{"ab"},
				FinalMask: map[string]interface{}{"udp": []interface{}{"mask"}},
				StreamSettings: map[string]interface{}{
					"finalmask": map[string]interface{}{"existing": true},
					"tcpSettings": map[string]interface{}{
						"header": map[string]interface{}{
							"request": map[string]interface{}{
								"path":    "/a,/b",
								"headers": map[string]interface{}{"Host": "a.com,b.com"},
							},
						},
					},
					"realitySettings": map[string]interface{}{
						"shortIds": "abcd,ef01",
					},
				},
			},
		},
	}

	inbs, err := Build(spec)
	if err != nil {
		t.Fatalf("Build extended Xray inbounds failed: %v", err)
	}
	if len(inbs) != 11 {
		t.Fatalf("expected 11 inbounds, got %d", len(inbs))
	}

	// h2 normalized to xhttp, allowInsecure removed from Xray 26 TLS, ALPN parsed.
	vmStream := inbs[0]["streamSettings"].(map[string]interface{})
	vmTLS := vmStream["tlsSettings"].(map[string]interface{})
	if vmStream["network"] != "xhttp" || vmTLS["allowInsecure"] != nil || len(vmTLS["alpn"].([]string)) != 2 {
		t.Errorf("unexpected normalized vmess stream/tls: %+v", vmStream)
	}
	// Auto-generated VMess client when omitted.
	if cls := inbs[1]["settings"].(map[string]interface{})["clients"].([]map[string]interface{}); len(cls) != 1 || cls[0]["email"] != "default" {
		t.Errorf("expected auto-generated vmess default client, got %+v", cls)
	}
	// Bridge socks gets userLevel=99.
	if inbs[3]["settings"].(map[string]interface{})["userLevel"] != 99 {
		t.Errorf("expected userLevel=99 for internal bridge socks, got %+v", inbs[3]["settings"])
	}
	// TUN normalized MTU and DNS slice.
	tunSet := inbs[5]["settings"].(map[string]interface{})
	if tunSet["MTU"] != 1400 || len(tunSet["DNS"].([]string)) != 2 {
		t.Errorf("unexpected TUN settings: %+v", tunSet)
	}
	// Native Hysteria sets network=hysteria & auto client, while hy2-socks-bridge sets 127.0.0.1 socks.
	if inbs[7]["protocol"] != "hysteria" || inbs[8]["protocol"] != "socks" || inbs[8]["listen"] != "127.0.0.1" {
		t.Errorf("unexpected hysteria2 native vs bridge: native=%+v bridge=%+v", inbs[7], inbs[8])
	}
	// WireGuard preserves peers + finalmask.
	if inbs[9]["streamSettings"].(map[string]interface{})["finalmask"] == nil {
		t.Errorf("expected finalmask on WireGuard inbound")
	}
	// REALITY normalized kcp->mkcp, shortIds CSV->slice, dest auto-filled from SNI, finalmask merged.
	kcpStream := inbs[10]["streamSettings"].(map[string]interface{})
	rs := kcpStream["realitySettings"].(map[string]interface{})
	if kcpStream["network"] != "mkcp" || rs["dest"] != "www.microsoft.com:443" || len(rs["shortIds"].([]string)) != 2 {
		t.Errorf("unexpected reality/mkcp normalization: %+v", kcpStream)
	}

	// Strict validation errors: REALITY without SNI, TLS without SNI or certs.
	_, errNoSNI := Build(&ast.ConfigSpec{
		StrictMode: true,
		ServerInbounds: []ast.ServerInboundSpec{{Tag: "rel-nosni", Protocol: "vless", Port: 443, Security: ast.SecurityReality}},
	})
	if errNoSNI == nil {
		t.Errorf("expected error for REALITY inbound without SNI")
	}
	_, errTLS := Build(&ast.ConfigSpec{
		StrictMode: true,
		ServerInbounds: []ast.ServerInboundSpec{{Tag: "tls-empty", Protocol: "vless", Port: 443, Security: ast.SecurityTLS}},
	})
	if errTLS == nil {
		t.Errorf("expected strict error for TLS inbound without SNI or cert files")
	}
}

func TestBuild_RawClientsArraysAutoKeysAndPeers(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "vless-rawclients",
				Protocol: "vless",
				Port:     13001,
				RawSettings: map[string]interface{}{
					"clients": []interface{}{
						map[string]interface{}{"id": "u-raw-1", "email": "r1@test", "flow": "xtls-rprx-vision"},
					},
				},
			},
			{
				Tag:      "vless-autouuid",
				Protocol: "vless",
				Port:     13002,
			},
			{
				Tag:      "vmess-rawclients",
				Protocol: "vmess",
				Port:     13003,
				RawSettings: map[string]interface{}{
					"clients": []interface{}{
						map[string]interface{}{"uuid": "u-vm-1", "email": "vmr@test", "alterId": float64(4), "security": "auto"},
					},
				},
			},
			{
				Tag:      "trojan-raw-and-autokey",
				Protocol: "trojan",
				Port:     13004,
				RawSettings: map[string]interface{}{
					"clients": []interface{}{
						map[string]interface{}{"password": "tr-pw", "email": "tr@test"},
					},
				},
				Fallbacks: []map[string]interface{}{{"dest": 80}},
			},
			{
				Tag:      "trojan-autogen",
				Protocol: "trojan",
				Port:     13005,
			},
			{
				Tag:      "ss-2022-multi",
				Protocol: "shadowsocks",
				Port:     13006,
				Clients: []ast.ServerInboundClient{
					{Email: "s1@test", Password: "p1"},
					{Email: "s2@test", UUID: "p2"},
				},
			},
			{
				Tag:      "ss-legacy-autogen",
				Protocol: "shadowsocks",
				Port:     13007,
				RawSettings: map[string]interface{}{
					"cipher": "aes-256-gcm",
				},
			},
			{
				Tag:      "wg-rawpeers",
				Protocol: "wireguard",
				Port:     13008,
				RawSettings: map[string]interface{}{
					"peers": []interface{}{
						map[string]interface{}{"publicKey": "pk1", "allowedIPs": "10.0.0.2/32,10.0.0.3/32"},
					},
				},
			},
		},
	}

	inbs, err := Build(spec)
	if err != nil {
		t.Fatalf("Build raw clients/autogen failed: %v", err)
	}
	if len(inbs) != 8 {
		t.Fatalf("expected 8 inbounds, got %d", len(inbs))
	}

	if cls := inbs[1]["settings"].(map[string]interface{})["clients"].([]map[string]interface{}); len(cls) != 1 || cls[0]["id"] == "" {
		t.Errorf("expected auto-generated UUID on vless-autouuid")
	}
	if cls := inbs[4]["settings"].(map[string]interface{})["clients"].([]map[string]interface{}); len(cls) != 1 || cls[0]["password"] == "" {
		t.Errorf("expected auto-generated password on trojan-autogen")
	}
	if ss22 := inbs[5]["settings"].(map[string]interface{}); ss22["method"] != "2022-blake3-aes-128-gcm" || len(ss22["clients"].([]map[string]interface{})) != 2 {
		t.Errorf("unexpected ss-2022-multi settings: %+v", ss22)
	}
	if ssLeg := inbs[6]["settings"].(map[string]interface{}); ssLeg["password"] == "" || ssLeg["clients"] != nil {
		t.Errorf("expected legacy AEAD generated password without clients array, got %+v", ssLeg)
	}
	wgPeers := inbs[7]["settings"].(map[string]interface{})["peers"].([]map[string]interface{})
	if len(wgPeers) != 1 || len(wgPeers[0]["allowedIPs"].([]string)) != 2 {
		t.Errorf("unexpected normalized WireGuard raw peers: %+v", wgPeers)
	}
}

func TestBuild_RealityXverAndOCSPStringCoercedToInt(t *testing.T) {
	spec := &ast.ConfigSpec{
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:       "vless-reality-str-xver",
				Protocol:  "vless",
				Port:      443,
				Transport: "tcp",
				Security:  "reality",
				SNI:       "apple.com",
				Clients: []ast.ServerInboundClient{
					{Email: "u1", UUID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision"},
				},
				StreamSettings: map[string]interface{}{
					"realitySettings": map[string]interface{}{
						"privateKey":  "privk",
						"shortIds":    []string{"ab"},
						"xver":        "2",
						"maxTimeDiff": "500",
					},
				},
			},
			{
				Tag:       "vless-reality-empty-sid",
				Protocol:  "vless",
				Port:      8443,
				Transport: "tcp",
				Security:  "reality",
				SNI:       "apple.com",
				Clients: []ast.ServerInboundClient{
					{Email: "u2", UUID: "22222222-2222-2222-2222-222222222222", Flow: "xtls-rprx-vision"},
				},
				StreamSettings: map[string]interface{}{
					"realitySettings": map[string]interface{}{
						"privateKey": "privk2",
					},
				},
			},
			{
				Tag:       "vmess-tls-str-ocsp",
				Protocol:  "vmess",
				Port:      9443,
				Transport: "tcp",
				Security:  "tls",
				SNI:       "vmess-ocsp.sentinel.test",
				Clients: []ast.ServerInboundClient{
					{Email: "u3", UUID: "33333333-3333-3333-3333-333333333333"},
				},
				RawSettings: map[string]interface{}{
					"alterId": "2",
				},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"ocspStapling": "3600",
						"certificates": []interface{}{
							map[string]interface{}{
								"certificateFile": "/etc/ssl/test.crt",
								"keyFile":         "/etc/ssl/test.key",
								"ocspStapling":    "1800",
							},
						},
					},
				},
			},
			{
				Tag:      "doko-str-ints",
				Protocol: "dokodemo-door",
				Port:     9444,
				RawSettings: map[string]interface{}{
					"address":   "127.0.0.1",
					"port":      "8080",
					"timeout":   "30",
					"userLevel": "0",
				},
			},
		},
	}
	inbs, err := Build(spec)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	rs := inbs[0]["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
	xver, ok := rs["xver"].(int)
	if !ok || xver != 2 {
		t.Fatalf("expected integer realitySettings.xver=2, got %T (%#v)", rs["xver"], rs["xver"])
	}
	mtd, ok := rs["maxTimeDiff"].(int)
	if !ok || mtd != 500 {
		t.Fatalf("expected integer realitySettings.maxTimeDiff=500, got %T (%#v)", rs["maxTimeDiff"], rs["maxTimeDiff"])
	}
	rs2 := inbs[1]["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
	sids2, ok := rs2["shortIds"].([]string)
	if !ok || len(sids2) != 1 || sids2[0] != "" {
		t.Fatalf("expected shortIds defaulted to [\"\"], got %#v", rs2["shortIds"])
	}
	vmSet := inbs[2]["settings"].(map[string]interface{})
	vmCls := vmSet["clients"].([]map[string]interface{})
	if alt, ok := vmCls[0]["alterId"].(int); !ok || alt != 2 {
		t.Fatalf("expected integer vmess alterId=2, got %T (%#v)", vmCls[0]["alterId"], vmCls[0]["alterId"])
	}
	vmTLS := inbs[2]["streamSettings"].(map[string]interface{})["tlsSettings"].(map[string]interface{})
	if ocsp, ok := vmTLS["ocspStapling"].(int); !ok || ocsp != 3600 {
		t.Fatalf("expected integer tlsSettings.ocspStapling=3600, got %T (%#v)", vmTLS["ocspStapling"], vmTLS["ocspStapling"])
	}
	dokoSet := inbs[3]["settings"].(map[string]interface{})
	if dp, ok := dokoSet["port"].(int); !ok || dp != 8080 {
		t.Fatalf("expected integer dokodemo port=8080, got %T (%#v)", dokoSet["port"], dokoSet["port"])
	}
}

func TestBuild_MobileVpnSniffingDisabledAndCustomOverrides(t *testing.T) {
	routeOnly := true
	specDisabled := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:             ast.InboundModeMobileVpn,
			SocksPort:        10808,
			SniffingDisabled: true,
		},
	}
	inbsDisabled, err := Build(specDisabled)
	if err != nil {
		t.Fatalf("Build disabled sniffing failed: %v", err)
	}
	for _, inb := range inbsDisabled {
		tag, _ := inb["tag"].(string)
		if tag == "tun-in" || tag == "socks-in" {
			sniff, ok := inb["sniffing"].(map[string]interface{})
			if !ok || sniff["enabled"] != false {
				t.Fatalf("expected %s sniffing.enabled=false, got %+v", tag, inb["sniffing"])
			}
		}
	}

	specCustom := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:              ast.InboundModeMobileVpn,
			SocksPort:         10808,
			SniffingDisabled:  false,
			SniffDestOverride: []string{"http", "tls"},
			SniffRouteOnly:    &routeOnly,
		},
	}
	inbsCustom, err := Build(specCustom)
	if err != nil {
		t.Fatalf("Build custom sniffing failed: %v", err)
	}
	for _, inb := range inbsCustom {
		tag, _ := inb["tag"].(string)
		if tag == "tun-in" || tag == "socks-in" {
			sniff, ok := inb["sniffing"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected %s sniffing object, got %T", tag, inb["sniffing"])
			}
			if sniff["enabled"] != true || sniff["routeOnly"] != true {
				t.Fatalf("expected %s enabled=true & routeOnly=true, got %+v", tag, sniff)
			}
			dests, ok := sniff["destOverride"].([]string)
			if !ok || len(dests) != 2 || dests[0] != "http" || dests[1] != "tls" {
				t.Fatalf("expected %s destOverride=[http tls], got %#v", tag, sniff["destOverride"])
			}
		}
	}
}
