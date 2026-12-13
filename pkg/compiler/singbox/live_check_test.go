package singbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func locateSingBoxBinary() string {
	candidates := []string{
		filepath.Join("..", "..", "..", "..", "panel", "bin", "sing-box.exe"),
		filepath.Join("..", "..", "..", "..", "panel", "bin", "sing-box"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return ""
}

func generateTestCertAndSPKIPin(t *testing.T, dir string, domain string) (certPath, keyPath, spkiPin string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate EC key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	spkiPin = base64.StdEncoding.EncodeToString(spkiHash[:])

	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("failed to marshal EC key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath, spkiPin
}

func runSingBoxGenerate(t *testing.T, bin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"generate"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box generate %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func parseKeypairOutput(out string) (privKey, pubKey string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PrivateKey:") {
			privKey = strings.TrimSpace(strings.TrimPrefix(line, "PrivateKey:"))
		} else if strings.HasPrefix(line, "PublicKey:") {
			pubKey = strings.TrimSpace(strings.TrimPrefix(line, "PublicKey:"))
		}
	}
	return
}

func splitECHPemBlocks(out string) (configsPEM, keysPEM string) {
	cfgIdx := strings.Index(out, "-----BEGIN ECH CONFIGS-----")
	cfgEnd := strings.Index(out, "-----END ECH CONFIGS-----")
	keyIdx := strings.Index(out, "-----BEGIN ECH KEYS-----")
	keyEnd := strings.Index(out, "-----END ECH KEYS-----")
	if cfgIdx >= 0 && cfgEnd > cfgIdx {
		configsPEM = strings.TrimSpace(out[cfgIdx : cfgEnd+len("-----END ECH CONFIGS-----")])
	}
	if keyIdx >= 0 && keyEnd > keyIdx {
		keysPEM = strings.TrimSpace(out[keyIdx : keyEnd+len("-----END ECH KEYS-----")])
	}
	return
}

func TestSingBox1147_LiveBinaryCheck_AllProtocolsAndFeatures(t *testing.T) {
	bin := locateSingBoxBinary()
	if bin == "" {
		t.Skip("panel/bin/sing-box binary not found; skipping live binary schema check")
	}

	tmpDir := t.TempDir()
	certPath, keyPath, spkiPin := generateTestCertAndSPKIPin(t, tmpDir, "vpn.example.com")
	realityPriv, realityPub := parseKeypairOutput(runSingBoxGenerate(t, bin, "reality-keypair"))
	wgPriv, wgPub := parseKeypairOutput(runSingBoxGenerate(t, bin, "wg-keypair"))
	echCfgPEM, echKeyPEM := splitECHPemBlocks(runSingBoxGenerate(t, bin, "ech-keypair", "public.example.com"))
	if realityPriv == "" || realityPub == "" || wgPriv == "" || wgPub == "" || echCfgPEM == "" || echKeyPEM == "" {
		t.Fatalf("failed to generate required crypto material via %s", bin)
	}
	ssPSK := "Z0FBQUFBQm5kUXh1VGx3Sw=="
	testUUID := "11111111-1111-1111-1111-111111111111"

	tlsStream := func(net string) map[string]interface{} {
		return map[string]interface{}{
			"network":  net,
			"security": "tls",
			"tlsSettings": map[string]interface{}{
				"serverName": "vpn.example.com",
				"minVersion": "1.2",
				"maxVersion": "1.3",
				"certificates": []map[string]interface{}{
					{"certificateFile": certPath, "keyFile": keyPath},
				},
			},
		}
	}

	boolTrue := true
	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.7",
		StrictMode:  true,
		WorkDir:     tmpDir,
		LogLevel:    "info",
		ServerInbounds: []ast.ServerInboundSpec{
			{
				Tag:      "in-vless-reality",
				Protocol: ast.ProtoVLESS,
				Port:     8443,
				Security: ast.SecurityReality,
				Clients:  []ast.ServerInboundClient{{Email: "u1", UUID: testUUID, Flow: "xtls-rprx-vision"}},
				StreamSettings: map[string]interface{}{
					"network":  "tcp",
					"security": "reality",
					"realitySettings": map[string]interface{}{
						"dest":        "www.apple.com:443",
						"serverNames": []string{"www.apple.com"},
						"privateKey":  realityPriv,
						"shortIds":    []string{"0123456789abcdef"},
						"maxTimeDiff": 5000,
					},
				},
			},
			{
				Tag:      "in-vless-ws-mux",
				Protocol: ast.ProtoVLESS,
				Port:     8444,
				Clients:  []ast.ServerInboundClient{{Email: "u2", UUID: testUUID}},
				StreamSettings: func() map[string]interface{} {
					m := tlsStream("ws")
					m["wsSettings"] = map[string]interface{}{
						"path":                   "/ws",
						"host":                   "vpn.example.com",
						"max_early_data":         2048,
						"early_data_header_name": "Sec-WebSocket-Protocol",
					}
					return m
				}(),
				RawSettings: func() map[string]interface{} {
					mux := map[string]interface{}{
						"enabled": true,
						"padding": true,
					}
					if runtime.GOOS == "linux" {
						mux["brutal"] = map[string]interface{}{"enabled": true, "up_mbps": 100, "down_mbps": 100}
					}
					return map[string]interface{}{
						"tcp_fast_open": true,
						"multiplex":     mux,
					}
				}(),
			},
			{
				Tag:      "in-vmess-h2",
				Protocol: ast.ProtoVMess,
				Port:     8445,
				Clients:  []ast.ServerInboundClient{{Email: "vm1", UUID: testUUID, AlterID: 0}},
				StreamSettings: func() map[string]interface{} {
					m := tlsStream("h2")
					m["httpSettings"] = map[string]interface{}{
						"path":         "/h2",
						"host":         []string{"vpn.example.com"},
						"method":       "PUT",
						"idle_timeout": "15s",
						"ping_timeout": "15s",
						"headers":      map[string]interface{}{"X-Custom": "1"},
					}
					return m
				}(),
			},
			{
				Tag:      "in-trojan-grpc",
				Protocol: ast.ProtoTrojan,
				Port:     8446,
				Clients:  []ast.ServerInboundClient{{Email: "tr1", Password: "trojan-secret-password"}},
				StreamSettings: func() map[string]interface{} {
					m := tlsStream("grpc")
					m["grpcSettings"] = map[string]interface{}{
						"serviceName":           "grpc-tun",
						"idle_timeout":          15,
						"ping_timeout":          15,
						"permit_without_stream": true,
					}
					return m
				}(),
				RawSettings: map[string]interface{}{
					"fallback": "127.0.0.1:8080",
					"fallback_for_alpn": map[string]interface{}{
						"http/1.1": map[string]interface{}{"server": "127.0.0.1", "server_port": 8081},
					},
				},
			},
			{
				Tag:      "in-ss-2022",
				Protocol: ast.ProtoShadowsocks,
				Port:     8447,
				Clients:  []ast.ServerInboundClient{{Email: "ss1", Password: ssPSK}},
				RawSettings: map[string]interface{}{
					"method":   "2022-blake3-aes-128-gcm",
					"password": ssPSK,
				},
			},
			{
				Tag:      "in-tuic-v5",
				Protocol: ast.ProtoTUIC,
				Port:     8448,
				Clients:  []ast.ServerInboundClient{{Email: "tu1", UUID: testUUID, Password: "tuic-password"}},
				StreamSettings: map[string]interface{}{
					"security": "tls",
					"tlsSettings": map[string]interface{}{
						"serverName":      "vpn.example.com",
						"certificatePath": certPath,
						"keyPath":         keyPath,
					},
					"tuic": map[string]interface{}{
						"congestionControl":         "bbr",
						"zeroRttHandshake":          true,
						"authTimeout":               "3s",
						"heartbeat":                 "10s",
						"idle_timeout":              "30s",
						"keep_alive_period":         "10s",
						"stream_receive_window":     8388608,
						"connection_receive_window": 20971520,
						"max_concurrent_streams":    1024,
					},
				},
			},
			{
				Tag:      "in-shadowtls-v3",
				Protocol: ast.ProtoShadowTLS,
				Port:     8449,
				Clients:  []ast.ServerInboundClient{{Email: "st1", Password: "stls-password"}},
				RawSettings: map[string]interface{}{
					"version":         3,
					"handshakeServer": "www.apple.com",
					"strict_mode":     true,
					"wildcard_sni":    "authed",
					"handshake_for_server_name": map[string]interface{}{
						"cdn.example.com": "www.cloudflare.com:443",
					},
				},
			},
			{
				Tag:           "in-hysteria2-acme",
				Protocol:      ast.ProtoHysteria2,
				Port:          8450,
				Clients:       []ast.ServerInboundClient{{Email: "hy2u", Password: "hy2-password"}},
				ObfsType:      "salamander",
				ObfsPassword:  "obfs-password",
				BandwidthUp:   "100",
				BandwidthDown: "100",
				StreamSettings: map[string]interface{}{
					"hysteria": map[string]interface{}{
						"sni":         "acme.example.com",
						"certMode":    "acme",
						"acmeDomains": "acme.example.com",
						"acmeEmail":   "admin@example.com",
						"acmeCa":      "letsencrypt",
						"bbrProfile":  "conservative",
						"brutalDebug": true,
						"quic": map[string]interface{}{
							"maxIdleTimeout":          "45s",
							"keepAlivePeriod":         "10s",
							"initStreamReceiveWindow": 8388608,
							"initConnReceiveWindow":   20971520,
						},
					},
				},
			},
			{
				Tag:      "in-anytls",
				Protocol: ast.ProtoAnyTLS,
				Port:     8451,
				Clients:  []ast.ServerInboundClient{{Email: "any1", Password: "anytls-password"}},
				StreamSettings: map[string]interface{}{
					"security": "tls",
					"tlsSettings": map[string]interface{}{
						"serverName":      "vpn.example.com",
						"certificatePath": certPath,
						"keyPath":         keyPath,
						"echServerKeys":   echKeyPEM,
					},
				},
				RawSettings: map[string]interface{}{
					"padding_scheme": "stop=8,0=30-30",
				},
			},
			{
				Tag:            "in-naive",
				Protocol:       ast.ProtoNaive,
				Port:           8452,
				Clients:        []ast.ServerInboundClient{{Email: "nv1", Password: "naive-password"}},
				StreamSettings: tlsStream("tcp"),
				RawSettings: map[string]interface{}{
					"network":                 "tcp",
					"quic_congestion_control": "bbr",
				},
			},
			{
				Tag:            "in-mixed",
				Protocol:       ast.ProtoMixed,
				Port:           8453,
				Clients:        []ast.ServerInboundClient{{Email: "mx1", Password: "mixed-password"}},
				StreamSettings: tlsStream("tcp"),
			},
			{
				Tag:      "in-http",
				Protocol: ast.ProtoHTTP,
				Port:     8454,
				Clients:  []ast.ServerInboundClient{{Email: "ht1", Password: "http-password"}},
			},
			{
				Tag:      "in-socks",
				Protocol: ast.ProtoSocks,
				Port:     8455,
				Clients:  []ast.ServerInboundClient{{Email: "sk1", Password: "socks-password"}},
			},
			{
				Tag:            "in-hy1",
				Protocol:       ast.ProtoHysteria1,
				Port:           8456,
				Clients:        []ast.ServerInboundClient{{Email: "hy1u", Password: "hy1-password"}},
				BandwidthUp:    "50",
				BandwidthDown:  "50",
				ObfsPassword:   "hy1-obfs",
				StreamSettings: tlsStream("quic"),
			},
			{
				Tag:      "in-direct",
				Protocol: ast.ProtoDirect,
				Port:     8457,
				RawSettings: map[string]interface{}{
					"network":          "tcp",
					"override_address": "127.0.0.1",
					"override_port":    80,
				},
			},
			{
				Tag:        "ep-wg-server",
				Protocol:   ast.ProtoWireGuard,
				Port:       51820,
				PrivateKey: wgPriv,
				RawSettings: map[string]interface{}{
					"address": []string{"10.0.0.1/24"},
					"mtu":     1420,
					"workers": 2,
					"peers": []map[string]interface{}{
						{
							"public_key":  wgPub,
							"allowed_ips": []string{"10.0.0.2/32"},
						},
					},
				},
			},
			{
				Tag:      "in-tun-server",
				Protocol: ast.ProtoTun,
				RawSettings: map[string]interface{}{
					"interface_name": "sb-tun0",
					"address":        []string{"10.9.0.1/30"},
					"mtu":            1500,
					"stack":          "gvisor",
					"auto_route":     false,
				},
			},
		},
		ServerNode: &ast.ServerProfile{
			Name:           "ob-vless-reality",
			Protocol:       ast.ProtoVLESS,
			Address:        "198.51.100.1",
			Port:           443,
			UUID:           testUUID,
			Flow:           "xtls-rprx-vision",
			Security:       ast.SecurityReality,
			SNI:            "www.apple.com",
			PublicKey:      realityPub,
			ShortID:        "0123",
			Fingerprint:    "chrome",
			PacketEncoding: "xudp",
			Detour:         "direct",
			ConnectTimeout: "5s",
			UDPFragment:    &boolTrue,
			BackupProfiles: []*ast.ServerProfile{
				{
					Name:        "ob-freedom",
					Protocol:    ast.ProtoDirect,
					TCPFastOpen: "true",
				},
				{
					Name:                "ob-vmess-h2",
					Protocol:            ast.ProtoVMess,
					Address:             "198.51.100.2",
					Port:                443,
					UUID:                testUUID,
					Cipher:              "aes-128-gcm",
					Transport:           ast.TransportH2,
					Host:                "vpn.example.com",
					Path:                "/h2",
					Security:            ast.SecurityTLS,
					SNI:                 "vpn.example.com",
					GlobalPadding:       true,
					AuthenticatedLength: true,
					Mux:                 true,
					MultiplexProtocol:   "h2mux",
					MuxMaxConnections:   4,
					MuxPadding:          true,
				},
				{
					Name:                     "ob-trojan-frag",
					Protocol:                 ast.ProtoTrojan,
					Address:                  "198.51.100.3",
					Port:                     443,
					Password:                 "trojan-pass",
					Transport:                ast.TransportHTTPUpgrade,
					Host:                     "vpn.example.com",
					Path:                     "/hu",
					Security:                 ast.SecurityTLS,
					SNI:                      "vpn.example.com",
					TLSFragment:              true,
					TLSFragmentFallbackDelay: "500ms",
					TLSRecordFragment:        true,
					PinnedPeerCertSha256:     spkiPin,
					ECHConfigList:            echCfgPEM,
				},
				{
					Name:       "ob-ss-uot",
					Protocol:   ast.ProtoShadowsocks,
					Address:    "198.51.100.4",
					Port:       8388,
					Cipher:     "2022-blake3-aes-128-gcm",
					Password:   ssPSK,
					UDPOverTCP: true,
				},
				{
					Name:              "ob-tuic",
					Protocol:          ast.ProtoTUIC,
					Address:           "198.51.100.5",
					Port:              443,
					UUID:              testUUID,
					Password:          "tuic-pass",
					Security:          ast.SecurityTLS,
					SNI:               "vpn.example.com",
					CongestionControl: "bbr",
					UDPRelayMode:      "native",
					UDPOverStream:     true,
					ZeroRTTHandshake:  true,
					Heartbeat:         "10s",
				},
				{
					Name:             "ob-shadowtls",
					Protocol:         ast.ProtoShadowTLS,
					Address:          "198.51.100.6",
					Port:             443,
					ShadowTLSVersion: 3,
					Password:         "stls-pass",
					Security:         ast.SecurityTLS,
					SNI:              "www.apple.com",
					Fingerprint:      "chrome",
				},
				{
					Name:                "ob-hy2",
					Protocol:            ast.ProtoHysteria2,
					Address:             "198.51.100.7",
					Port:                443,
					PortHopping:         "20000-30000",
					HopInterval:         "300s",
					HopIntervalMax:      "600s",
					Password:            "hy2-pass",
					BandwidthUp:         "100 mbps",
					BandwidthDown:       "100 mbps",
					ObfsType:            "salamander",
					ObfsPassword:        "obfs-pw",
					Security:            ast.SecurityTLS,
					SNI:                 "vpn.example.com",
					BBRProfile:          "standard",
					BrutalDebug:         true,
					DisableChromeParrot: true,
					QUICMaxIdleTimeout:  "30s",
					QUICKeepAlivePeriod: "10s",
				},
				{
					Name:                     "ob-anytls",
					Protocol:                 ast.ProtoAnyTLS,
					Address:                  "198.51.100.8",
					Port:                     443,
					Password:                 "anytls-pass",
					Security:                 ast.SecurityTLS,
					SNI:                      "vpn.example.com",
					IdleSessionCheckInterval: "30s",
					IdleSessionTimeout:       "30s",
					MinIdleSession:           5,
				},
				{
					Name:          "ob-hy1",
					Protocol:      ast.ProtoHysteria1,
					Address:       "198.51.100.10",
					Port:          443,
					Password:      "hy1-auth",
					BandwidthUp:   "50 mbps",
					BandwidthDown: "50 mbps",
					ObfsPassword:  "hy1-obfs",
					Security:      ast.SecurityTLS,
					SNI:           "vpn.example.com",
				},
				{
					Name:       "ob-socks",
					Protocol:   ast.ProtoSocks,
					Address:    "127.0.0.1",
					Port:       1080,
					UDPOverTCP: true,
				},
				{
					Name:     "ob-http-tls",
					Protocol: ast.ProtoHTTP,
					Address:  "127.0.0.1",
					Port:     8443,
					Security: ast.SecurityTLS,
					SNI:      "vpn.example.com",
				},
				{
					Name:          "ob-wg-client",
					Protocol:      ast.ProtoWireGuard,
					Address:       "198.51.100.11",
					Port:          51820,
					PrivateKey:    wgPriv,
					PeerPublicKey: wgPub,
					LocalAddress:  []string{"10.8.0.2/32"},
					MTU:           1280,
					Workers:       2,
				},
			},
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{
					Action:  ast.ActionBlock,
					Domains: []string{"ads.example.com"},
				},
				{
					Action: ast.ActionDirect,
					IPs:    []string{"10.0.0.0/8"},
				},
			},
		},
	}

	c := NewCompiler()
	compiledJSON, _, err := c.Compile(spec)
	if err != nil {
		t.Fatalf("Compile(spec) failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(compiledJSON), &parsed); err != nil {
		t.Fatalf("unmarshal compiled JSON: %v", err)
	}
	if _, hasProviders := parsed["certificate_providers"]; !hasProviders {
		t.Fatalf("expected top-level certificate_providers for ACME in 1.14.7 config")
	}
	if _, hasEndpoints := parsed["endpoints"]; !hasEndpoints {
		t.Fatalf("expected top-level endpoints for WireGuard in 1.14.7 config")
	}

	cfgFile := filepath.Join(tmpDir, "singbox-1147-full.json")
	if err := os.WriteFile(cfgFile, []byte(compiledJSON), 0600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	cmd := exec.Command(bin, "check", "-c", cfgFile)
	out, err := cmd.CombinedOutput()
	outStr := string(out)
	if err != nil {
		t.Fatalf("sing-box check failed: %v\noutput:\n%s\nconfig:\n%s", err, outStr, compiledJSON)
	}
	if strings.Contains(outStr, "WARN") || strings.Contains(strings.ToLower(outStr), "deprecated") {
		t.Fatalf("sing-box check emitted deprecation/warning:\n%s", outStr)
	}

	// Verify NaiveProxy outbound compiles cleanly to 1.14.7 schema and verify Redirect/TProxy inbounds
	naiveSpec := &ast.ConfigSpec{
		TargetCore:  ast.CoreSingBox,
		CoreVersion: "1.14.7",
		StrictMode:  true,
		WorkDir:     tmpDir,
		ServerNode: &ast.ServerProfile{
			Name:                  "ob-naive",
			Protocol:              ast.ProtoNaive,
			Address:               "198.51.100.9",
			Port:                  443,
			Username:              "nvuser",
			Password:              "nvpass",
			Security:              ast.SecurityTLS,
			SNI:                   "vpn.example.com",
			QUIC:                  true,
			QUICCongestionControl: "bbr",
			InsecureConcurrency:   2,
			UDPOverTCP:            true,
			Headers:               map[string]string{"X-Test": "1"},
		},
	}
	naiveJSON, _, err := c.Compile(naiveSpec)
	if err != nil {
		t.Fatalf("Compile(naiveSpec) failed: %v", err)
	}
	if !strings.Contains(naiveJSON, `"type": "naive"`) || !strings.Contains(naiveJSON, `"quic_congestion_control": "bbr"`) || !strings.Contains(naiveJSON, `"extra_headers"`) {
		t.Fatalf("unexpected naive outbound JSON:\n%s", naiveJSON)
	}

	linuxOnlySpec := &ast.ConfigSpec{
		TargetCore: ast.CoreSingBox,
		StrictMode: true,
		WorkDir:    tmpDir,
		ServerInbounds: []ast.ServerInboundSpec{
			{Tag: "in-redirect", Protocol: ast.ProtoRedirect, Port: 12345},
			{Tag: "in-tproxy", Protocol: ast.ProtoTProxy, Port: 12346, RawSettings: map[string]interface{}{"network": "udp", "udp_mapping": "port"}},
		},
	}
	linuxJSON, _, err := c.Compile(linuxOnlySpec)
	if err != nil {
		t.Fatalf("Compile(linuxOnlySpec) failed: %v", err)
	}
	if !strings.Contains(linuxJSON, `"type": "redirect"`) || !strings.Contains(linuxJSON, `"type": "tproxy"`) {
		t.Fatalf("expected redirect and tproxy inbounds in JSON:\n%s", linuxJSON)
	}
	if runtime.GOOS == "linux" {
		linuxCfg := filepath.Join(tmpDir, "singbox-linux.json")
		if err := os.WriteFile(linuxCfg, []byte(linuxJSON), 0600); err == nil {
			if out, err := exec.Command(bin, "check", "-c", linuxCfg).CombinedOutput(); err != nil {
				t.Fatalf("linux check failed: %v\n%s", err, string(out))
			}
		}
	}
}

func TestSingBox1147_StrictValidation_NoFallbackSNI(t *testing.T) {
	c := NewCompiler()
	cases := []struct {
		name string
		spec *ast.ConfigSpec
	}{
		{
			name: "missing_sni_reality_inbound",
			spec: &ast.ConfigSpec{
				TargetCore: ast.CoreSingBox,
				StrictMode: true,
				ServerInbounds: []ast.ServerInboundSpec{
					{
						Tag:      "bad-reality",
						Protocol: ast.ProtoVLESS,
						Port:     443,
						Security: ast.SecurityReality,
						Clients:  []ast.ServerInboundClient{{Email: "u", UUID: "11111111-1111-1111-1111-111111111111"}},
						StreamSettings: map[string]interface{}{
							"security": "reality",
							"realitySettings": map[string]interface{}{
								"privateKey": "priv",
								"shortIds":   []string{"01"},
							},
						},
					},
				},
			},
		},
		{
			name: "missing_handshake_shadowtls_inbound",
			spec: &ast.ConfigSpec{
				TargetCore: ast.CoreSingBox,
				StrictMode: true,
				ServerInbounds: []ast.ServerInboundSpec{
					{
						Tag:      "bad-stls",
						Protocol: ast.ProtoShadowTLS,
						Port:     443,
						Clients:  []ast.ServerInboundClient{{Email: "u", Password: "pw"}},
						RawSettings: map[string]interface{}{
							"version": 3,
						},
					},
				},
			},
		},
		{
			name: "missing_sni_tls_outbound",
			spec: &ast.ConfigSpec{
				TargetCore: ast.CoreSingBox,
				StrictMode: true,
				ServerNode: &ast.ServerProfile{
					Name:     "bad-trojan-ob",
					Protocol: ast.ProtoTrojan,
					Address:  "198.51.100.1",
					Port:     443,
					Password: "pw",
					Security: ast.SecurityTLS,
				},
			},
		},
		{
			name: "missing_sni_shadowtls_outbound",
			spec: &ast.ConfigSpec{
				TargetCore: ast.CoreSingBox,
				StrictMode: true,
				ServerNode: &ast.ServerProfile{
					Name:             "bad-stls-ob",
					Protocol:         ast.ProtoShadowTLS,
					Address:          "198.51.100.1",
					Port:             443,
					ShadowTLSVersion: 3,
					Password:         "pw",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := c.Compile(tc.spec); err == nil {
				t.Fatalf("expected strict mode error for %s, got nil", tc.name)
			}
		})
	}
}
