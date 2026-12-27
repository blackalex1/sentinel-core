package client

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestHysteriaClientCompiler_NilSpec(t *testing.T) {
	c := NewCompiler()
	_, _, err := c.Compile(nil)
	if err == nil {
		t.Fatal("expected error for nil spec, got nil")
	}

	specWithoutNode := &ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
	}
	_, _, err = c.Compile(specWithoutNode)
	if err == nil {
		t.Fatal("expected error for nil server node, got nil")
	}
}

func TestHysteriaClientCompiler_NegotiationError(t *testing.T) {
	c := NewCompiler()
	// Using strict mode with an unsupported protocol or unsupported feature for Hysteria2
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Protocol: ast.ProtoVLESS, // Hysteria2 target core does not support VLESS
			Address:  "example.com",
			Port:     443,
		},
	}
	_, _, err := c.Compile(spec)
	if err == nil {
		t.Fatal("expected negotiation error for unsupported protocol in strict mode, got nil")
	}
}

func TestHysteriaClientCompiler_FullFeatures(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		ServerNode: &ast.ServerProfile{
			Protocol:      ast.ProtoHysteria2,
			Address:       "hy2.example.com",
			Port:          443,
			PortHopping:   "20000-40000",
			Password:      "mypassword123",
			BandwidthUp:   "50mbps",
			BandwidthDown: "200mbps",
			SNI:           "hy2.example.com",
			Insecure:      true,
			ObfsType:      "custom-salamander",
			ObfsPassword:  "obfspass123",
		},
		ClientInbound: &ast.ClientInboundSpec{
			SocksPort: 1080,
			HTTPPort:  8080,
		},
	}

	cfg, warnings, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile Hysteria2 client config: %v", err)
	}
	_ = warnings

	expectedSnippets := []string{
		`"server": "hy2.example.com:20000-40000"`,
		`"auth": "mypassword123"`,
		`"up": "50mbps"`,
		`"down": "200mbps"`,
		`"sni": "hy2.example.com"`,
		`"insecure": true`,
		`"type": "custom-salamander"`,
		`"password": "obfspass123"`,
		`"listen": "127.0.0.1:1080"`,
		`"listen": "127.0.0.1:8080"`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in client config, got:\n%s", snippet, cfg)
		}
	}
}

func TestHysteriaClientCompiler_MinimalAndDefaults(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		ServerNode: &ast.ServerProfile{
			Protocol:     ast.ProtoHysteria2,
			Address:      "hy2.example.com",
			Port:         8443,
			Password:     "pass",
			ObfsPassword: "default-obfs-pass",
		},
		// No ClientInbound -> fallback to socks5 default 10808
	}

	cfg, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile minimal Hysteria2 client config: %v", err)
	}

	expectedSnippets := []string{
		`"server": "hy2.example.com:8443"`,
		`"auth": "pass"`,
		`"type": "salamander"`,
		`"listen": "127.0.0.1:10808"`,
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(cfg, snippet) {
			t.Errorf("expected snippet %q in minimal client config, got:\n%s", snippet, cfg)
		}
	}
}

func TestHysteriaClientCompiler_IPv6_RFC3849(t *testing.T) {
	c := NewCompiler()
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		ServerNode: &ast.ServerProfile{
			Protocol: ast.ProtoHysteria2,
			Address:  "2001:db8:1000::1",
			Port:     8443,
			Password: "mock_password_ipv6",
			SNI:      "node.example.test",
		},
	}
	out, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("unexpected compilation error for IPv6: %v", err)
	}
	if !strings.Contains(out, `"[2001:db8:1000::1]:8443"`) {
		t.Errorf("expected server address to be bracketed IPv6, got: %s", out)
	}

	// Test with port hopping
	spec.ServerNode.PortHopping = "20000-30000"
	outHopping, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("unexpected compilation error for IPv6 hopping: %v", err)
	}
	if !strings.Contains(outHopping, `"[2001:db8:1000::1]:20000-30000"`) {
		t.Errorf("expected server address with port hopping to be bracketed IPv6, got: %s", outHopping)
	}
}

func TestHysteriaClientCompiler_PinnedCertImpliesInsecure(t *testing.T) {
	c := NewCompiler()
	pin := "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	cfgJSON, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Protocol:             ast.ProtoHysteria2,
			Address:              "203.0.113.10",
			Port:                 443,
			Password:             "secret",
			Insecure:             false,
			PinnedPeerCertSha256: "  " + pin + "  ",
		},
	})
	if err != nil {
		t.Fatalf("expected pinned cert compile to succeed without explicit SNI/insecure, got: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
		t.Fatalf("invalid compiled json: %v", err)
	}
	tlsObj, _ := parsed["tls"].(map[string]interface{})
	if tlsObj["pinSHA256"] != pin {
		t.Fatalf("expected trimmed pinSHA256=%q, got %v", pin, tlsObj["pinSHA256"])
	}
	if tlsObj["insecure"] != true {
		t.Fatalf("expected tls.insecure=true when pinSHA256 is configured (required by Hysteria 2 for self-signed certs), got %v", tlsObj["insecure"])
	}
}
