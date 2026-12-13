package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func TestXrayV26InboundsAndStrictValidation(t *testing.T) {
	c := NewCompiler()
	wgKeys, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("wg keygen failed: %v", err)
	}
	realityKeys, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("reality keygen failed: %v", err)
	}

	// 1. Strict TLS inbound without SNI or certs -> MUST fail (no hardcoded SNI)
	_, _, err = c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "tls-no-sni",
				Port:     8443,
				Protocol: ast.ProtoVLESS,
				Security: ast.SecurityTLS,
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "SNI") {
		t.Fatalf("expected explicit SNI error for strict TLS inbound without SNI/certs, got: %v", err)
	}

	// 2. Non-strict TLS inbound without SNI/certs (legacy DB compatibility) -> compiles without fake SNI
	cfgNonStrict, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: false,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "tls-legacy",
				Port:     8443,
				Protocol: ast.ProtoVLESS,
				Security: ast.SecurityTLS,
			},
		},
	})
	if err != nil {
		t.Fatalf("expected non-strict TLS inbound compile without error, got: %v", err)
	}
	if strings.Contains(cfgNonStrict, "cloudflare") || strings.Contains(cfgNonStrict, "mydomain.com") {
		t.Fatalf("non-strict compile must never invent fallback SNI:\n%s", cfgNonStrict)
	}

	// 3. REALITY inbound without SNI -> MUST fail
	_, _, err = c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:        "reality-no-sni",
				Port:       443,
				Protocol:   ast.ProtoVLESS,
				Security:   ast.SecurityReality,
				PrivateKey: realityKeys.PrivateKey,
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "SNI") {
		t.Fatalf("expected explicit SNI error for REALITY inbound without SNI, got: %v", err)
	}

	// 4. Unknown inbound protocol -> MUST fail instead of falling through to VLESS
	_, _, err = c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		ServerInbounds: []ast.ServerInboundSpec{
			{Tag: "bad-proto", Port: 9999, Protocol: "nonexistent-proto"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported xray inbound protocol") {
		t.Fatalf("expected error for unknown protocol, got: %v", err)
	}

	// 5. All new Xray inbounds: wireguard, dokodemo-door, tun, masque, native hysteria, vmess per-client
	cfg, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "wg-in",
				Port:     51820,
				Protocol: ast.ProtoWireGuard,
				RawSettings: map[string]interface{}{
					"secretKey": wgKeys.PrivateKey,
					"mtu":       1420,
					"peers": []map[string]interface{}{
						{"publicKey": wgKeys.PublicKey, "allowedIPs": []string{"10.0.0.2/32"}},
					},
				},
			},
			{
				Tag:      "doko-in",
				Port:     12345,
				Protocol: ast.ProtoDokodemo,
				RawSettings: map[string]interface{}{
					"address": "8.8.8.8",
					"port":    53,
					"network": "tcp,udp",
				},
			},
			{
				Tag:      "tun-in",
				Port:     0,
				Protocol: ast.ProtoTun,
				RawSettings: map[string]interface{}{
					"name":                     "xray-srv0",
					"MTU":                      1500,
					"autoSystemRoutingTable":   true,
					"autoOutboundsInterface":   true,
					"autoSystemDnsToGateway":   true,
				},
			},
			{
				Tag:      "masque-in",
				Port:     8443,
				Protocol: ast.ProtoMasque,
				SNI:      "masque.example.test",
				RawSettings: map[string]interface{}{"address": "10.0.0.1/24"},
				StreamSettings: map[string]interface{}{
					"tlsSettings": map[string]interface{}{
						"serverName": "masque.example.test",
						"certificates": []map[string]interface{}{
							{"certificateFile": "/tmp/cert.pem", "keyFile": "/tmp/key.pem"},
						},
					},
				},
			},
			{
				Tag:      "hy-native-in",
				Port:     9443,
				Protocol: "hysteria",
				SNI:      "hy.example.test",
				FinalMask: map[string]interface{}{
					"quicParams": map[string]interface{}{
						"brutalUp":   "100mbps",
						"brutalDown": "200mbps",
					},
				},
			},
			{
				Tag:      "vmess-in",
				Port:     10002,
				Protocol: ast.ProtoVMess,
				Clients: []ast.ServerInboundClient{
					{ID: "11111111-1111-1111-1111-111111111111", Email: "u1", AlterID: 2, Security: "aes-128-gcm"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile failed for full v26 inbounds: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid compiled JSON: %v", err)
	}
	inbByTag := map[string]map[string]interface{}{}
	for _, raw := range parsed["inbounds"].([]interface{}) {
		ib := raw.(map[string]interface{})
		inbByTag[ib["tag"].(string)] = ib
	}

	if inbByTag["wg-in"]["protocol"] != "wireguard" {
		t.Errorf("wg-in protocol mismatch: %v", inbByTag["wg-in"]["protocol"])
	}
	if inbByTag["doko-in"]["protocol"] != "dokodemo-door" {
		t.Errorf("doko-in protocol mismatch: %v", inbByTag["doko-in"]["protocol"])
	}
	if inbByTag["tun-in"]["protocol"] != "tun" {
		t.Errorf("tun-in protocol mismatch: %v", inbByTag["tun-in"]["protocol"])
	}
	if _, hasPort := inbByTag["tun-in"]["port"]; hasPort {
		t.Errorf("tun-in should omit port 0")
	}
	masqAddrs, _ := inbByTag["masque-in"]["settings"].(map[string]interface{})["address"].([]interface{})
	if len(masqAddrs) != 1 || masqAddrs[0] != "10.0.0.1/24" {
		t.Errorf("masque-in address must be []string, got: %+v", inbByTag["masque-in"]["settings"])
	}
	hyStream := inbByTag["hy-native-in"]["streamSettings"].(map[string]interface{})
	if hyStream["network"] != "hysteria" || hyStream["finalmask"] == nil {
		t.Errorf("hy-native-in expected network=hysteria + finalmask, got: %+v", hyStream)
	}
	vmClient := inbByTag["vmess-in"]["settings"].(map[string]interface{})["clients"].([]interface{})[0].(map[string]interface{})
	if vmClient["alterId"] != float64(2) || vmClient["security"] != "aes-128-gcm" {
		t.Errorf("vmess client expected alterId=2 security=aes-128-gcm, got: %+v", vmClient)
	}
}

func TestXrayV26OutboundsMuxSockoptLoopbackAndRoutingFilter(t *testing.T) {
	c := NewCompiler()

	// 1. Outbound TLS without SNI in strict mode -> MUST fail
	_, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Name:     "tls-missing-sni",
			Protocol: ast.ProtoVLESS,
			Address:  "203.0.113.10",
			Port:     443,
			UUID:     "11111111-1111-1111-1111-111111111111",
			Security: ast.SecurityTLS,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "SNI") {
		t.Fatalf("expected SNI error for strict TLS outbound without SNI, got: %v", err)
	}

	// 2. Full Outbound compile: mux, sockopt, finalmask, pqv, ech, loopback, masque, dns, sing-box filtering
	cfg, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Name:              "vless-pq",
			Protocol:          ast.ProtoVLESS,
			Address:           "example.org",
			Port:              443,
			UUID:              "11111111-1111-1111-1111-111111111111",
			Transport:         ast.TransportXHTTP,
			Security:          ast.SecurityReality,
			SNI:               "yahoo.com",
			PublicKey:         "test-pbk",
			ShortID:           "1a2b",
			Mldsa65Verify:     "pqv-verify-token",
			Mux:               true,
			MuxConcurrency:    8,
			XUDPConcurrency:   16,
			XUDPProxyUDP443:   "reject",
			SockoptMark:       255,
			TCPFastOpen:       true,
			InterfaceName:     "eth0",
			DomainStrategy:    "UseIPv4",
			TCPMptcp:          true,
		},
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{"tag": "tuic-ignored", "protocol": "tuic", "settings": map[string]interface{}{"host": "1.2.3.4", "port": 443}},
				{"tag": "stls-ignored", "protocol": "shadowtls", "settings": map[string]interface{}{"host": "1.2.3.4", "port": 443}},
				{"tag": "loop-out", "protocol": "loopback", "settings": map[string]interface{}{"inboundTag": "socks-in"}},
				{"tag": "dns-out", "protocol": "dns", "settings": map[string]interface{}{"nonIPQuery": "reject"}},
				{
					"tag":      "masq-out",
					"protocol": "masque",
					"settings": map[string]interface{}{"address": "10.0.0.2/32", "port": 443, "endpoint": "198.51.100.1:443"},
					"streamSettings": map[string]interface{}{
						"tlsSettings": map[string]interface{}{"serverName": "masq.example.test"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	if strings.Contains(cfg, "tuic-ignored") || strings.Contains(cfg, "stls-ignored") {
		t.Fatalf("xray compiler must filter out sing-box-only tuic/shadowtls outbounds:\n%s", cfg)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	obByTag := map[string]map[string]interface{}{}
	for _, raw := range parsed["outbounds"].([]interface{}) {
		ob := raw.(map[string]interface{})
		obByTag[ob["tag"].(string)] = ob
	}

	proxy := obByTag["vless-pq"]
	if proxy == nil {
		t.Fatalf("expected primary outbound 'vless-pq' in config outbounds")
	}
	muxObj, _ := proxy["mux"].(map[string]interface{})
	if muxObj == nil || muxObj["enabled"] != true || muxObj["xudpProxyUDP443"] != "reject" {
		t.Errorf("expected mux enabled with xudpProxyUDP443, got: %+v", muxObj)
	}
	sockopt, _ := proxy["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
	if sockopt == nil || sockopt["mark"] != float64(255) || sockopt["tcpMptcp"] != true {
		t.Errorf("expected sockopt mark/tcpMptcp, got: %+v", sockopt)
	}
	rs, _ := proxy["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
	if rs["mldsa65Verify"] != "pqv-verify-token" {
		t.Errorf("expected mldsa65Verify on realitySettings, got: %+v", rs)
	}
	if obByTag["loop-out"]["protocol"] != "loopback" {
		t.Errorf("expected loop-out loopback protocol, got: %+v", obByTag["loop-out"])
	}
	if obByTag["masq-out"]["protocol"] != "masque" {
		t.Errorf("expected masq-out masque protocol, got: %+v", obByTag["masq-out"])
	}
}
