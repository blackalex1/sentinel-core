package tests

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
	hyclient "github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/client"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
	"github.com/blackalex1/sentinel-core/pkg/matrix"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

const (
	synthTLSSNI        = "tls-srv.sentinel.test"
	synthRealitySNI    = "reality-target.sentinel.invalid"
	synthRealityDest   = "reality-target.sentinel.invalid:443"
	synthECHSNI        = "ech-outer.sentinel.test"
	synthHost          = "edge.sentinel.test"
	synthGRPCAuthority = "grpc.sentinel.test"
	synthMasqProxyURL  = "https://decoy.sentinel.test"
	synthDNSRemote     = "198.51.100.53"
	synthDNSDirect     = "192.0.2.53"
	synthIPv4A         = "192.0.2.10"
	synthIPv4B         = "198.51.100.20"
	synthIPv4C         = "203.0.113.30"
	synthUUID          = "aaaaaaaa-1111-4222-8333-bbbbbbbbbbbb"
)

var (
	forbiddenRealDomains = []string{
		"apple.com", "google.com", "dns.google", "microsoft.com", "yahoo.com",
		"cloudflare.com", "icloud.com", "bing.com", "github.com", "adguard-dns.com",
		"yandex.", "telegram.org",
	}
	ipv4ExtractRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

type syntheticCryptoBundle struct {
	CertPath    string
	KeyPath     string
	CertPin     string
	SPKIPin     string
	ClientCA    string
	RealityKP   *crypto.KeyPair
	MLDSA65     *crypto.MLDSA65KeyPair
	VlessEnc    *crypto.VlessEncKeys
	WGServer    *crypto.WireGuardKeyPair
	WGClient    *crypto.WireGuardKeyPair
	ECHXray     *crypto.ECHKeyPair
	ECHSingbox  *crypto.ECHKeyPair
	ECHHysteria *crypto.ECHKeyPair
	SSKeys      map[string]string
	Cleanup     func()
}

func generateSyntheticCryptoBundle(t *testing.T) *syntheticCryptoBundle {
	t.Helper()
	tmpDir := t.TempDir()

	certPath := filepath.Join(tmpDir, "synth_srv.crt")
	keyPath := filepath.Join(tmpDir, "synth_srv.key")
	st, err := crypto.EnsureSelfSignedCert(crypto.CertRequest{
		CertPath:     certPath,
		KeyPath:      keyPath,
		ServerDomain: synthTLSSNI,
		ServerIP:     synthIPv4A,
		SNIs:         []string{synthTLSSNI, synthHost, synthECHSNI},
		ValidDays:    30,
	})
	if err != nil || !st.Valid {
		t.Fatalf("EnsureSelfSignedCert failed: st=%+v err=%v", st, err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read generated cert: %v", err)
	}
	pin := ""
	if spki, err := diagnostics.CertSPKISha256Base64FromPEM(certPEM); err == nil {
		pin = spki
	} else if hexPin, err := diagnostics.CertPinSHA256FromPEM(certPEM); err == nil {
		pin = hexPin
	} else {
		sum := sha256.Sum256(certPEM)
		pin = hex.EncodeToString(sum[:])
	}
	hexCertPin := ""
	if hp, err := diagnostics.CertPinSHA256FromPEM(certPEM); err == nil {
		hexCertPin = hp
	} else {
		sum := sha256.Sum256(certPEM)
		hexCertPin = hex.EncodeToString(sum[:])
	}

	caCertPath := filepath.Join(tmpDir, "synth_ca.crt")
	caKeyPath := filepath.Join(tmpDir, "synth_ca.key")
	if _, err := crypto.EnsureSelfSignedCert(crypto.CertRequest{
		CertPath:     caCertPath,
		KeyPath:      caKeyPath,
		ServerDomain: "client-ca.sentinel.test",
		SNIs:         []string{"client-ca.sentinel.test"},
		ValidDays:    30,
	}); err != nil {
		t.Fatalf("EnsureSelfSignedCert CA failed: %v", err)
	}

	realityKP, err := crypto.GenerateX25519KeyPair()
	if err != nil || realityKP.PrivateKey == "" || realityKP.PublicKey == "" {
		t.Fatalf("GenerateX25519KeyPair failed: %+v err=%v", realityKP, err)
	}
	mldsaKP, err := crypto.GenerateMLDSA65KeyPair()
	if err != nil || mldsaKP.Seed == "" || mldsaKP.Verify == "" {
		t.Fatalf("GenerateMLDSA65KeyPair failed: %+v err=%v", mldsaKP, err)
	}
	vlessEnc, err := crypto.GenerateVlessEncKeys()
	if err != nil || !strings.HasPrefix(vlessEnc.MLKEM768.Decryption, "mlkem768x25519plus.") ||
		!strings.HasPrefix(vlessEnc.MLKEM768.Encryption, "mlkem768x25519plus.") {
		t.Fatalf("GenerateVlessEncKeys (ML-KEM-768) failed: %+v err=%v", vlessEnc, err)
	}
	wgSrv, err := crypto.GenerateWireGuardKeyPair()
	if err != nil || wgSrv.PrivateKey == "" || wgSrv.PublicKey == "" || wgSrv.PreSharedKey == "" {
		t.Fatalf("GenerateWireGuardKeyPair server failed: %+v err=%v", wgSrv, err)
	}
	wgCli, err := crypto.GenerateWireGuardKeyPair()
	if err != nil || wgCli.PrivateKey == "" || wgCli.PublicKey == "" {
		t.Fatalf("GenerateWireGuardKeyPair client failed: %+v err=%v", wgCli, err)
	}
	echXray, err := crypto.GenerateECHKeyPair(synthECHSNI, "xray", "")
	if err != nil || echXray.ECHConfigList == "" || echXray.ECHServerKeys == "" {
		t.Fatalf("GenerateECHKeyPair xray failed: %+v err=%v", echXray, err)
	}
	echSB, err := crypto.GenerateECHKeyPair(synthECHSNI, "singbox", "")
	if err != nil || echSB.ECHConfigList == "" || echSB.ECHServerKeys == "" {
		t.Fatalf("GenerateECHKeyPair singbox failed: %+v err=%v", echSB, err)
	}
	hyECHPath := filepath.Join(tmpDir, "hy_ech.pem")
	echHy, err := crypto.GenerateECHKeyPair(synthECHSNI, "hysteria", hyECHPath)
	if err != nil || echHy.ECHConfigList == "" || echHy.ECHKeyPath == "" {
		t.Fatalf("GenerateECHKeyPair hysteria failed: %+v err=%v", echHy, err)
	}

	ciphers := []string{
		"2022-blake3-aes-128-gcm",
		"2022-blake3-aes-256-gcm",
		"2022-blake3-chacha20-poly1305",
		"aes-256-gcm",
		"aes-128-gcm",
		"chacha20-ietf-poly1305",
	}
	ssKeys := make(map[string]string, len(ciphers))
	for _, c := range ciphers {
		k, err := crypto.GenerateShadowsocksKey(c)
		if err != nil || k == "" {
			t.Fatalf("GenerateShadowsocksKey(%s) failed: k=%q err=%v", c, k, err)
		}
		ssKeys[c] = k
	}

	return &syntheticCryptoBundle{
		CertPath:    certPath,
		KeyPath:     keyPath,
		CertPin:     hexCertPin,
		SPKIPin:     pin,
		ClientCA:    caCertPath,
		RealityKP:   realityKP,
		MLDSA65:     mldsaKP,
		VlessEnc:    vlessEnc,
		WGServer:    wgSrv,
		WGClient:    wgCli,
		ECHXray:     echXray,
		ECHSingbox:  echSB,
		ECHHysteria: echHy,
		SSKeys:      ssKeys,
		Cleanup:     func() {},
	}
}

func isAllowedSyntheticIPv4(ipStr string) bool {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	// RFC 5737 TEST-NET-1/2/3 & mask literals
	a, b, c := ip[0], ip[1], ip[2]
	if (a == 192 && b == 0 && c == 2) || (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
		return true
	}
	if a == 255 {
		return true
	}
	return false
}

func assertOnlySyntheticTargets(t *testing.T, label, payload string) {
	t.Helper()
	lower := strings.ToLower(payload)
	for _, dom := range forbiddenRealDomains {
		if strings.Contains(lower, dom) {
			t.Fatalf("[%s] found forbidden real domain %q in synthetic test payload:\n%s", label, dom, payload)
		}
	}
	// Skip certificate/key base64/pem blocks when checking IPv4 strings (versions like 1.2/26.1 have 2 dots, regex checks 4 octets)
	for _, ip := range ipv4ExtractRe.FindAllString(payload, -1) {
		// Ignore dotted version-like strings with octets >255, validate valid IPv4s against synthetic ranges
		if net.ParseIP(ip) != nil && !isAllowedSyntheticIPv4(ip) {
			t.Fatalf("[%s] found non-synthetic public IPv4 %q in payload", label, ip)
		}
	}
}

func synthPanelSettings(workDir string) adapter.PanelSettings {
	return adapter.PanelSettings{
		DNSPreset:              "custom",
		DNSRemoteServer:        synthDNSRemote,
		DNSDirectServer:        synthDNSDirect,
		DNSCustomServers:       synthDNSRemote + "," + synthDNSDirect,
		DNSStrategy:            "ipv4_only",
		PanelPort:              2053,
		HysteriaInternalSecret: "synth-internal-secret-token",
		XrayLogLevel:           "warning",
		SingboxLogLevel:        "warn",
		HysteriaLogLevel:       "info",
		WorkDir:                workDir,
	}
}

func validateSynthXrayConfig(t *testing.T, xrayBin, label, cfgJSON string) {
	t.Helper()
	assertOnlySyntheticTargets(t, label, cfgJSON)
	if xrayBin == "" {
		t.Skip("xray binary not found, skipping live check")
		return
	}
	tmpCfg := filepath.Join(t.TempDir(), "xray-synth.json")
	if err := os.WriteFile(tmpCfg, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write xray config: %v", err)
	}
	cmd := exec.Command(xrayBin, "run", "-test", "-config", tmpCfg)
	cmd.Dir = filepath.Dir(xrayBin)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(xrayBin), "V2RAY_LOCATION_ASSET="+filepath.Dir(xrayBin))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("[%s] xray -test failed: %v\nOutput:\n%s\nConfig:\n%s", label, err, string(out), cfgJSON)
	}
}

func validateSynthSingboxConfig(t *testing.T, singboxBin, label, cfgJSON string) {
	t.Helper()
	assertOnlySyntheticTargets(t, label, cfgJSON)
	assertSingboxConfigValid(t, singboxBin, cfgJSON)
}

func validateSynthHysteriaConfig(t *testing.T, hyBin, label, mode, cfgJSON string) {
	t.Helper()
	assertOnlySyntheticTargets(t, label, cfgJSON)
	assertHysteriaConfigValid(t, hyBin, mode, cfgJSON)
}

func freeTestPortForMatrix() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	return nextTestPort()
}

func schemaTransportsForEngine(cap types.ProtocolCapability, engine string) []string {
	if cap.EngineTransports != nil {
		if ts := cap.EngineTransports[engine]; len(ts) > 0 {
			return ts
		}
	}
	if len(cap.SupportedTransports) > 0 {
		return cap.SupportedTransports
	}
	return []string{""}
}

func schemaSecuritiesForEngine(cap types.ProtocolCapability, engine string) []string {
	if cap.EngineSecurity != nil {
		if ss := cap.EngineSecurity[engine]; len(ss) > 0 {
			return ss
		}
	}
	if len(cap.SupportedSecurity) > 0 {
		return cap.SupportedSecurity
	}
	return []string{"none"}
}

func isValidProtocolTransportSecurity(proto, engine, transport, security string) bool {
	if security == "reality" {
		if engine == "xray-core" {
			return transport == "" || transport == "tcp" || transport == "raw" || transport == "grpc" || transport == "xhttp"
		}
		if engine == "sing-box" {
			return transport == "" || transport == "tcp" || transport == "raw"
		}
		return false
	}
	if engine == "xray-core" && (proto == "hysteria" || proto == "masque") {
		return security == "tls"
	}
	return true
}

func buildMaximalStreamSettings(
	proto, engine, transport, security string,
	k *syntheticCryptoBundle,
	useHTTPHeader bool,
	xhttpMode string,
	grpcMulti bool,
	mkcpHeader string,
	realityXver interface{},
	omitShortIDs bool,
	useACME bool,
) map[string]interface{} {
	ss := map[string]interface{}{}
	if transport != "" {
		ss["network"] = transport
	}
	if security != "" {
		ss["security"] = security
	}

	switch transport {
	case "tcp", "raw":
		if engine == "xray-core" {
			tcpSet := map[string]interface{}{
				"acceptProxyProtocol": !useHTTPHeader && security != "reality",
			}
			if useHTTPHeader {
				tcpSet["header"] = map[string]interface{}{
					"type": "http",
					"request": map[string]interface{}{
						"version": "1.1",
						"method":  "GET",
						"path":    "/synth-tcp,/alt",
						"headers": map[string]interface{}{
							"Host":         synthHost,
							"X-Test-Trace": "sentinel-max",
						},
					},
					"response": map[string]interface{}{
						"version": "1.1",
						"status":  "200",
						"reason":  "OK",
						"headers": map[string]interface{}{"Content-Type": []string{"application/octet-stream"}},
					},
				}
			} else {
				tcpSet["header"] = map[string]interface{}{"type": "none"}
			}
			ss["tcpSettings"] = tcpSet
		}
	case "ws":
		wsSet := map[string]interface{}{
			"path": "/synth-ws",
			"headers": map[string]interface{}{
				"Host":         synthHost,
				"X-Synth-Ws":   "true",
			},
		}
		if engine == "xray-core" {
			wsSet["acceptProxyProtocol"] = false
		}
		if engine == "sing-box" {
			wsSet["max_early_data"] = 2048
			wsSet["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		ss["wsSettings"] = wsSet
	case "httpupgrade":
		huSet := map[string]interface{}{
			"path": "/synth-upgrade",
			"host": synthHost,
			"headers": map[string]interface{}{
				"X-Synth-Upgrade": "1",
			},
		}
		if engine == "xray-core" {
			huSet["acceptProxyProtocol"] = false
		}
		ss["httpupgradeSettings"] = huSet
	case "grpc":
		grpcSet := map[string]interface{}{
			"serviceName":           "synth.grpc.Service",
			"idle_timeout":          20,
			"health_check_timeout":  15,
			"permit_without_stream": true,
		}
		if engine == "xray-core" {
			grpcSet["authority"] = synthGRPCAuthority
			grpcSet["multiMode"] = grpcMulti
			grpcSet["initial_windows_size"] = 65536
		}
		ss["grpcSettings"] = grpcSet
	case "xhttp":
		if xhttpMode == "" {
			xhttpMode = "auto"
		}
		ss["xhttpSettings"] = map[string]interface{}{
			"mode": xhttpMode,
			"host": synthHost,
			"path": "/synth-xhttp",
			"extra": map[string]interface{}{
				"xPaddingBytes": "100-200",
				"headers":       map[string]interface{}{"X-Synth-XHTTP": "on"},
			},
		}
	case "h2", "http":
		if engine == "sing-box" {
			ss["httpSettings"] = map[string]interface{}{
				"path":         "/synth-h2",
				"host":         []string{synthHost},
				"method":       "PUT",
				"headers":      map[string]interface{}{"X-Synth-H2": "1"},
				"idle_timeout": "20s",
				"ping_timeout": "15s",
			}
		}
	case "mkcp":
		if mkcpHeader == "" {
			mkcpHeader = "none"
		}
		ss["kcpSettings"] = map[string]interface{}{
			"header":           map[string]interface{}{"type": mkcpHeader},
			"seed":             "synth-kcp-seed-01",
			"mtu":              1350,
			"tti":              50,
			"uplinkCapacity":   10,
			"downlinkCapacity": 40,
			"readBufferSize":   4,
			"writeBufferSize":  4,
			"congestion":       true,
		}
	}

	if engine == "xray-core" && proto == "hysteria" {
		ss["network"] = "hysteria"
		ss["hysteriaSettings"] = map[string]interface{}{"version": "2"}
		ss["finalmask"] = map[string]interface{}{
			"quicParams": map[string]interface{}{"brutalUp": "50mbps", "brutalDown": "100mbps"},
			"udp":        []map[string]interface{}{{"type": "salamander", "settings": map[string]interface{}{"password": "synth-salamander-pass"}}},
		}
	} else if engine == "xray-core" && transport == "mkcp" {
		ss["finalmask"] = map[string]interface{}{
			"udp": []map[string]interface{}{{"type": "salamander", "settings": map[string]interface{}{"password": "synth-mkcp-mask-pass"}}},
		}
	}

	if security == "tls" {
		ts := map[string]interface{}{
			"serverName": synthTLSSNI,
			"alpn":       "h2,http/1.1",
			"minVersion": "1.2",
			"maxVersion": "1.3",
			"fingerprint": "chrome",
		}
		if engine == "xray-core" {
			ts["certificates"] = []map[string]interface{}{
				{"certificateFile": k.CertPath, "keyFile": k.KeyPath, "usage": "encipherment", "ocspStapling": "3600"},
			}
			ts["rejectUnknownSni"] = true
			ts["disableSystemRoot"] = false
			ts["ocspStapling"] = 3600
			ts["curves"] = "X25519MLKEM768,X25519"
			ts["echServerKeys"] = k.ECHXray.ECHServerKeys
		} else if engine == "sing-box" {
			ts["handshakeTimeout"] = "10s"
			ts["echServerKeys"] = k.ECHSingbox.ECHServerKeys
			ts["clientAuthentication"] = "request"
			ts["clientCertificatePath"] = k.ClientCA
			if useACME {
				ts["acme"] = map[string]interface{}{
					"enabled":             true,
					"domains":             synthTLSSNI,
					"email":               "admin@sentinel.test",
					"provider":            "letsencrypt",
					"alternativeHttpPort": 18080,
					"alternativeTlsPort":  18443,
				}
			} else {
				ts["certificates"] = []map[string]interface{}{
					{"certificateFile": k.CertPath, "keyFile": k.KeyPath},
				}
			}
		}
		ss["tlsSettings"] = ts
	} else if security == "reality" {
		rs := map[string]interface{}{
			"dest":        synthRealityDest,
			"serverNames": []string{synthRealitySNI},
			"privateKey":  k.RealityKP.PrivateKey,
			"publicKey":   k.RealityKP.PublicKey,
			"maxTimeDiff": "5000",
		}
		if !omitShortIDs {
			rs["shortIds"] = []string{"0123456789abcdef", ""}
		}
		if engine == "xray-core" {
			rs["spiderX"] = "/synth-spider"
			rs["minClientVer"] = "26.1.0"
			rs["maxClientVer"] = "26.99.0"
			rs["xver"] = realityXver
			rs["mldsa65Seed"] = k.MLDSA65.Seed
			rs["mldsa65Verify"] = k.MLDSA65.Verify
		}
		ss["realitySettings"] = rs
	}

	return ss
}

func buildMaximalInboundRecord(
	id, port int,
	proto, engine, transport, security string,
	k *syntheticCryptoBundle,
	opts struct {
		useMLKEM768   bool
		useFallbacks  bool
		useHTTPHeader bool
		xhttpMode     string
		grpcMulti     bool
		mkcpHeader    string
		ssCipher      string
		shadowTLSVer  int
		hyCertMode    string
		hyMasqType    string
		hyObfsType    string
		hyBridgeXray  bool
		realityXver   interface{}
		omitShortIDs  bool
		useACME       bool
	},
) adapter.PanelInboundRecord {
	tag := fmt.Sprintf("in-%s-%s-%s-%s-%d", proto, engine, transport, security, id)
	listenAddr := "0.0.0.0"
	settings := map[string]interface{}{}
	clients := []adapter.PanelClientRecord{}
	ss := buildMaximalStreamSettings(
		proto, engine, transport, security, k,
		opts.useHTTPHeader, opts.xhttpMode, opts.grpcMulti, opts.mkcpHeader,
		opts.realityXver, opts.omitShortIDs, opts.useACME,
	)
	sniff := map[string]interface{}{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}

	if engine == "sing-box" {
		settings["udp_timeout"] = "5m"
		settings["reuse_addr"] = true
		settings["tcp_keep_alive"] = "5m"
		settings["tcp_keep_alive_interval"] = "75s"
		settings["disable_tcp_keep_alive"] = false
	}

	switch proto {
	case "vless":
		flow := ""
		if (transport == "tcp" || transport == "" || transport == "raw") && (security == "tls" || security == "reality") {
			flow = "xtls-rprx-vision"
		}
		clients = append(clients, adapter.PanelClientRecord{
			ID: 1, Email: "vless@sentinel.test", ClientUUIDOrPwd: synthUUID, Flow: flow, Enable: 1,
		})
		if engine == "xray-core" {
			if opts.useMLKEM768 {
				settings["decryption"] = k.VlessEnc.MLKEM768.Decryption
				settings["encryption"] = k.VlessEnc.MLKEM768.Encryption
			} else {
				settings["decryption"] = "none"
				if opts.useFallbacks && security != "reality" {
					settings["fallbacks"] = []interface{}{
						map[string]interface{}{"alpn": "http/1.1", "dest": "127.0.0.1:18081", "xver": "1"},
					}
				}
			}
		} else if engine == "sing-box" {
			if transport == "ws" || transport == "tcp" || transport == "grpc" {
				settings["multiplex"] = map[string]interface{}{"enabled": true, "padding": true}
			}
		}
	case "vmess":
		clients = append(clients, adapter.PanelClientRecord{
			ID: 2, Email: "vmess@sentinel.test", ClientUUIDOrPwd: synthUUID, Enable: 1,
		})
		settings["clients"] = []interface{}{
			map[string]interface{}{"id": synthUUID, "email": "vmess@sentinel.test", "alterId": "0", "security": "auto"},
		}
	case "trojan":
		clients = append(clients, adapter.PanelClientRecord{
			ID: 3, Email: "trojan@sentinel.test", Password: "synth-trojan-password", Enable: 1,
		})
		if engine == "xray-core" && opts.useFallbacks {
			settings["fallbacks"] = []interface{}{
				map[string]interface{}{"dest": "127.0.0.1:18082", "xver": 1},
			}
		} else if engine == "sing-box" && opts.useFallbacks {
			settings["fallback"] = "127.0.0.1:18082"
			settings["fallback_for_alpn"] = map[string]interface{}{
				"http/1.1": map[string]interface{}{"server": "127.0.0.1", "server_port": 18083},
			}
		}
	case "shadowsocks":
		cipher := opts.ssCipher
		if cipher == "" {
			cipher = "2022-blake3-aes-128-gcm"
		}
		pwd := k.SSKeys[cipher]
		settings["method"] = cipher
		settings["password"] = pwd
		settings["network"] = "tcp,udp"
		if engine == "xray-core" {
			settings["ivCheck"] = true
		}
		clients = append(clients, adapter.PanelClientRecord{
			ID: 4, Email: "ss@sentinel.test", Password: pwd, Enable: 1,
		})
	case "socks":
		settings["auth"] = "password"
		settings["udp"] = true
		settings["ip"] = "127.0.0.1"
		settings["userLevel"] = 0
		settings["accounts"] = []interface{}{
			map[string]interface{}{"user": "synth_socks_u", "pass": "synth_socks_p"},
		}
		clients = append(clients, adapter.PanelClientRecord{
			ID: 5, Email: "synth_socks_u", Password: "synth_socks_p", Enable: 1,
		})
	case "http":
		settings["allowTransparent"] = false
		settings["userLevel"] = 0
		settings["accounts"] = []interface{}{
			map[string]interface{}{"user": "synth_http_u", "pass": "synth_http_p"},
		}
		clients = append(clients, adapter.PanelClientRecord{
			ID: 6, Email: "synth_http_u", Password: "synth_http_p", Enable: 1,
		})
	case "mixed":
		settings["set_system_proxy"] = false
		clients = append(clients, adapter.PanelClientRecord{
			ID: 7, Email: "synth_mixed_u", Password: "synth_mixed_p", Enable: 1,
		})
	case "dokodemo-door":
		settings["address"] = synthIPv4B
		settings["port"] = 8443
		settings["network"] = "tcp,udp"
		settings["followRedirect"] = false
	case "tun":
		port = 0
		if engine == "xray-core" {
			settings["name"] = fmt.Sprintf("xr-tun%d", id)
			settings["MTU"] = 1500
			settings["autoSystemRoutingTable"] = true
			settings["autoOutboundsInterface"] = true
			settings["autoSystemDnsToGateway"] = true
			settings["gateway"] = []string{"10.99.1.1"}
			settings["DNS"] = []string{synthDNSRemote}
		} else {
			settings["interface_name"] = fmt.Sprintf("sb-tun%d", id)
			settings["address"] = []string{"10.99.2.1/30"}
			settings["mtu"] = 1500
			settings["stack"] = "gvisor"
			settings["auto_route"] = true
			settings["strict_route"] = true
		}
	case "wireguard":
		settings["secretKey"] = k.WGServer.PrivateKey
		settings["privateKey"] = k.WGServer.PrivateKey
		settings["mtu"] = "1420"
		if engine == "sing-box" {
			settings["address"] = []string{"10.99.3.1/24", "fd99:3::1/64"}
			settings["workers"] = 2
		}
		clients = append(clients, adapter.PanelClientRecord{
			ID: 8, Email: "wg@sentinel.test", Password: k.WGClient.PublicKey, AllowedIPs: "10.99.3.2/32", Enable: 1,
		})
		settings["clients"] = []interface{}{
			map[string]interface{}{
				"email":         "wg@sentinel.test",
				"password":      k.WGClient.PublicKey,
				"preSharedKey":  k.WGServer.PreSharedKey,
				"allowedIPs":    []string{"10.99.3.2/32"},
				"keepAlive":     25,
			},
		}
	case "masque":
		settings["address"] = []string{"10.99.4.1/24"}
		clients = append(clients, adapter.PanelClientRecord{
			ID: 9, Email: "masque@sentinel.test", ClientUUIDOrPwd: synthUUID, Enable: 1,
		})
	case "hysteria":
		settings["version"] = 2
		settings["ignoreClientBandwidth"] = true
		clients = append(clients, adapter.PanelClientRecord{
			ID: 10, Email: "hy-xray@sentinel.test", Password: "synth-hy-xray-pass", Enable: 1,
		})
	case "hysteria1":
		settings["up_mbps"] = 50
		settings["down_mbps"] = 100
		settings["obfs"] = "synth-hy1-obfs"
		clients = append(clients, adapter.PanelClientRecord{
			ID: 11, Email: "hy1@sentinel.test", Password: "synth-hy1-pass", Enable: 1,
		})
	case "hysteria2":
		clients = append(clients, adapter.PanelClientRecord{
			ID: 12, Email: "hy2@sentinel.test", Password: "synth-hy2-pass", Enable: 1,
		})
		cm := opts.hyCertMode
		if cm == "" {
			cm = "custom"
		}
		obType := opts.hyObfsType
		if obType == "" {
			obType = "salamander"
		}
		obPass := ""
		if obType == "salamander" {
			obPass = "synth-salamander-pass"
		}
		mqType := opts.hyMasqType
		if mqType == "" {
			mqType = "proxy"
		}
		hyMap := map[string]interface{}{
			"certMode":              cm,
			"certPath":              k.CertPath,
			"keyPath":               k.KeyPath,
			"sni":                   synthTLSSNI,
			"sniGuard":              "dns-san",
			"echKeyPath":            k.ECHHysteria.ECHKeyPath,
			"echConfigList":         k.ECHHysteria.ECHConfigList,
			"obfsType":              obType,
			"obfsPassword":          obPass,
			"upMbps":                100,
			"downMbps":              300,
			"ignoreClientBandwidth": true,
			"disableUDP":            false,
			"udpIdleTimeout":        "60s",
			"speedTest":             true,
			"trafficStatsSecret":    "synth-stats-secret",
			"hop":                   fmt.Sprintf("%d-%d", port+100, port+110),
			"routingViaXray":        opts.hyBridgeXray,
			"socksUsername":         "hy_socks_u",
			"socksPassword":         "hy_socks_p",
			"quic": map[string]interface{}{
				"initStreamReceiveWindow": 8388608,
				"maxStreamReceiveWindow":  8388608,
				"initConnReceiveWindow":   20971520,
				"maxConnReceiveWindow":    20971520,
				"maxIdleTimeout":          "30s",
				"maxIncomingStreams":      1024,
				"disablePathMTUDiscovery": false,
			},
			"masqType":        mqType,
			"masqRewriteHost": true,
			"masqInsecure":    true,
			"masqHeaders":     map[string]interface{}{"X-Synth-Mask": "1"},
		}
		switch mqType {
		case "proxy":
			hyMap["masqValue"] = synthMasqProxyURL
		case "status":
			hyMap["masqStatusCode"] = 404
		case "file":
			hyMap["masqValue"] = os.TempDir()
		}
		if cm == "acme" {
			delete(hyMap, "certPath")
			delete(hyMap, "keyPath")
			hyMap["acmeDomains"] = synthTLSSNI
			hyMap["acmeEmail"] = "acme@sentinel.test"
			hyMap["acmeCa"] = "letsencrypt"
			hyMap["acmeType"] = "tls"
			hyMap["acmeAltPort"] = 18443
		}
		if engine == "sing-box" {
			hyMap["echKeyPath"] = k.ECHSingbox.ECHServerKeys
		}
		ss["hysteria"] = hyMap
	case "tuic":
		clients = append(clients, adapter.PanelClientRecord{
			ID: 13, Email: "tuic@sentinel.test", ClientUUIDOrPwd: synthUUID, Password: "synth-tuic-pass", Enable: 1,
		})
		ss["tuic"] = map[string]interface{}{
			"congestionControl": "bbr",
			"authTimeout":       "3s",
			"zeroRttHandshake":  true,
			"heartbeat":         "10s",
		}
	case "anytls":
		clients = append(clients, adapter.PanelClientRecord{
			ID: 14, Email: "anytls@sentinel.test", Password: "synth-anytls-pass", Enable: 1,
		})
		settings["padding_scheme"] = []string{"stop=8", "0=30-30"}
	case "naive":
		clients = append(clients, adapter.PanelClientRecord{
			ID: 15, Email: "naive_user", Password: "synth-naive-pass", Enable: 1,
		})
		if transport == "quic" {
			settings["quic_congestion_control"] = "bbr"
		}
	case "shadowtls":
		ver := opts.shadowTLSVer
		if ver == 0 {
			ver = 3
		}
		settings["version"] = ver
		settings["handshakeServer"] = synthRealitySNI
		settings["strict_mode"] = true
		settings["password"] = "synth-stls-pass"
		if ver == 3 {
			settings["wildcard_sni"] = "authed"
			settings["handshake_for_server_name"] = map[string]interface{}{
				synthTLSSNI: map[string]interface{}{"server": synthTLSSNI, "server_port": 443},
			}
			clients = append(clients, adapter.PanelClientRecord{
				ID: 16, Email: "stls@sentinel.test", Password: "synth-stls-user-pass", Enable: 1,
			})
		}
		ss["shadowtls"] = map[string]interface{}{"handshakePort": 443}
	case "direct":
		settings["network"] = transport
		settings["override_address"] = synthIPv4B
		settings["override_port"] = 8443
	case "redirect":
		// listen + port + common dialer
	case "tproxy":
		settings["network"] = transport
	}

	if len(clients) > 0 {
		if _, exists := settings["clients"]; !exists {
			mirrored := make([]interface{}, 0, len(clients))
			for _, c := range clients {
				mirrored = append(mirrored, map[string]interface{}{
					"id":       c.ClientUUIDOrPwd,
					"uuid":     c.ClientUUIDOrPwd,
					"password": c.Password,
					"email":    c.Email,
					"flow":     c.Flow,
					"enable":   true,
				})
			}
			settings["clients"] = mirrored
		}
	}

	return adapter.PanelInboundRecord{
		ID:             id,
		Tag:            tag,
		Remark:         tag,
		ListenAddress:  listenAddr,
		Port:           port,
		Protocol:       proto,
		Core:           engine,
		Enable:         1,
		Settings:       settings,
		StreamSettings: ss,
		Sniffing:       sniff,
		Clients:        clients,
	}
}

func TestMatrix_AllInbounds_AllEngines_MaximalSynthetic_RealBinaries(t *testing.T) {
	k := generateSyntheticCryptoBundle(t)
	defer k.Cleanup()

	xrayBin := findCoreBin("xray")
	sbBin := findCoreBin("sing-box")
	hyBin := findCoreBin("hysteria")
	schema := matrix.GetConfigurationSchema("en")

	var xrayBatch, singboxBatch []adapter.PanelInboundRecord
	var xrayLabels, sbLabels []string
	var hyRecords []struct {
		label string
		rec   adapter.PanelInboundRecord
	}

	nextID := 1
	addCase := func(label string, rec adapter.PanelInboundRecord, engine string) {
		t.Helper()
		nextID++
		// Verify panel inbound semantic validator accepts the maximal synthetic config
		valRes := adapter.ValidateInbound(adapter.ValidateInboundRequest{
			Remark:         rec.Remark,
			Port:           rec.Port,
			Protocol:       rec.Protocol,
			Core:           engine,
			Settings:       rec.Settings,
			StreamSettings: rec.StreamSettings,
			Sniffing:       rec.Sniffing,
			StrictForm:     true,
			SkipPortCheck:  true,
			Lang:           "en",
		})
		if !valRes.Valid {
			t.Fatalf("[%s] ValidateInbound failed: %+v", label, valRes)
		}

		// Isolate individual compile for precise diagnostics on failure
		switch engine {
		case "xray-core":
			snap := adapter.PanelSnapshot{
				TargetCore: "xray",
				StrictMode: true,
				Inbounds:   []adapter.PanelInboundRecord{rec},
				Outbounds: []adapter.PanelOutboundRecord{
					{Tag: "direct", Protocol: "freedom", Enable: 1},
					{Tag: "blocked", Protocol: "blackhole", Enable: 1},
				},
				Settings: synthPanelSettings(t.TempDir()),
			}
			cfgJSON, err := adapter.CompilePanelServerConfig(snap)
			if err != nil {
				t.Fatalf("[%s] CompilePanelServerConfig(xray) failed: %v", label, err)
			}
			validateSynthXrayConfig(t, xrayBin, label, cfgJSON)
			if rec.Protocol != "tun" {
				xrayBatch = append(xrayBatch, rec)
				xrayLabels = append(xrayLabels, label)
			}
		case "sing-box":
			snap := adapter.PanelSnapshot{
				TargetCore: "singbox",
				StrictMode: true,
				Inbounds:   []adapter.PanelInboundRecord{rec},
				Outbounds: []adapter.PanelOutboundRecord{
					{Tag: "direct", Protocol: "freedom", Enable: 1},
					{Tag: "blocked", Protocol: "blackhole", Enable: 1},
				},
				Settings: synthPanelSettings(t.TempDir()),
			}
			cfgJSON, err := adapter.CompilePanelServerConfig(snap)
			if err != nil {
				t.Fatalf("[%s] CompilePanelServerConfig(singbox) failed: %v", label, err)
			}
			// Compile ACME cleanly, validate non-ACME + Windows-supported configs via live sing-box check
			if tsMap, ok := rec.StreamSettings.(map[string]interface{})["tlsSettings"].(map[string]interface{}); ok {
				if acmeMap, hasAcme := tsMap["acme"].(map[string]interface{}); hasAcme && len(acmeMap) > 0 {
					assertOnlySyntheticTargets(t, label, cfgJSON)
					return
				}
			}
			// tun requires admin/Wintun or root on live run, still verify sing-box check parses JSON cleanly:
			validateSynthSingboxConfig(t, sbBin, label, cfgJSON)
			if rec.Protocol != "tun" && rec.Protocol != "redirect" && rec.Protocol != "tproxy" {
				singboxBatch = append(singboxBatch, rec)
				sbLabels = append(sbLabels, label)
			}
		case "hysteria2":
			hyRecords = append(hyRecords, struct {
				label string
				rec   adapter.PanelInboundRecord
			}{label: label, rec: rec})
		}
	}

	protos := make([]string, 0, len(schema.Protocols))
	for p := range schema.Protocols {
		protos = append(protos, p)
	}
	sort.Strings(protos)

	for _, proto := range protos {
		capDef := schema.Protocols[proto]
		for _, engine := range capDef.SupportedEngines {
			transports := schemaTransportsForEngine(capDef, engine)
			securities := schemaSecuritiesForEngine(capDef, engine)

			for _, tr := range transports {
				for _, sec := range securities {
					if !isValidProtocolTransportSecurity(proto, engine, tr, sec) {
						continue
					}
					switch {
					case proto == "vless" && engine == "xray-core":
						if tr == "xhttp" {
							for _, mode := range []string{"auto", "packet-up", "stream-up", "stream-one"} {
								rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
									useMLKEM768, useFallbacks, useHTTPHeader bool
									xhttpMode                              string
									grpcMulti                              bool
									mkcpHeader, ssCipher                   string
									shadowTLSVer                           int
									hyCertMode, hyMasqType, hyObfsType     string
									hyBridgeXray                           bool
									realityXver                            interface{}
									omitShortIDs, useACME                  bool
								}{useMLKEM768: true, xhttpMode: mode, realityXver: "0"})
								addCase(fmt.Sprintf("%s_%s_%s_%s_%s", proto, engine, tr, mode, sec), rec, engine)
							}
						} else if tr == "mkcp" {
							for _, kh := range []string{"none", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns"} {
								rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
									useMLKEM768, useFallbacks, useHTTPHeader bool
									xhttpMode                              string
									grpcMulti                              bool
									mkcpHeader, ssCipher                   string
									shadowTLSVer                           int
									hyCertMode, hyMasqType, hyObfsType     string
									hyBridgeXray                           bool
									realityXver                            interface{}
									omitShortIDs, useACME                  bool
								}{useMLKEM768: true, mkcpHeader: kh})
								addCase(fmt.Sprintf("%s_%s_%s_%s_%s", proto, engine, tr, kh, sec), rec, engine)
							}
						} else if tr == "grpc" {
							for _, mm := range []bool{false, true} {
								rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
									useMLKEM768, useFallbacks, useHTTPHeader bool
									xhttpMode                              string
									grpcMulti                              bool
									mkcpHeader, ssCipher                   string
									shadowTLSVer                           int
									hyCertMode, hyMasqType, hyObfsType     string
									hyBridgeXray                           bool
									realityXver                            interface{}
									omitShortIDs, useACME                  bool
								}{useMLKEM768: true, grpcMulti: mm, realityXver: "1"})
								addCase(fmt.Sprintf("%s_%s_grpc_mm%v_%s", proto, engine, mm, sec), rec, engine)
							}
						} else if tr == "tcp" && sec == "reality" {
							// Exercise both string xver ("0"/"2") and omitted shortIds edge case
							for _, tc := range []struct {
								tag      string
								xver     interface{}
								omitSIDs bool
								mlkem    bool
							}{
								{"mlkem_xverStr0", "0", false, true},
								{"plain_xverStr2_omitShortIDs", "2", true, false},
							} {
								rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
									useMLKEM768, useFallbacks, useHTTPHeader bool
									xhttpMode                              string
									grpcMulti                              bool
									mkcpHeader, ssCipher                   string
									shadowTLSVer                           int
									hyCertMode, hyMasqType, hyObfsType     string
									hyBridgeXray                           bool
									realityXver                            interface{}
									omitShortIDs, useACME                  bool
								}{useMLKEM768: tc.mlkem, realityXver: tc.xver, omitShortIDs: tc.omitSIDs})
								addCase(fmt.Sprintf("%s_%s_tcp_reality_%s", proto, engine, tc.tag), rec, engine)
							}
						} else {
							// Sub-case A: ML-KEM-768 without fallbacks
							recML := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
								useMLKEM768, useFallbacks, useHTTPHeader bool
								xhttpMode                              string
								grpcMulti                              bool
								mkcpHeader, ssCipher                   string
								shadowTLSVer                           int
								hyCertMode, hyMasqType, hyObfsType     string
								hyBridgeXray                           bool
								realityXver                            interface{}
								omitShortIDs, useACME                  bool
							}{useMLKEM768: true})
							addCase(fmt.Sprintf("%s_%s_%s_%s_mlkem768", proto, engine, tr, sec), recML, engine)
							// Sub-case B: TCP HTTP obfuscation + fallbacks (when decryption=none)
							if tr == "tcp" {
								recFB := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
									useMLKEM768, useFallbacks, useHTTPHeader bool
									xhttpMode                              string
									grpcMulti                              bool
									mkcpHeader, ssCipher                   string
									shadowTLSVer                           int
									hyCertMode, hyMasqType, hyObfsType     string
									hyBridgeXray                           bool
									realityXver                            interface{}
									omitShortIDs, useACME                  bool
								}{useFallbacks: true, useHTTPHeader: true})
								addCase(fmt.Sprintf("%s_%s_tcp_%s_httpHdr_fallbacks", proto, engine, sec), recFB, engine)
							}
						}
					case proto == "shadowsocks":
						for cipher := range k.SSKeys {
							rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
								useMLKEM768, useFallbacks, useHTTPHeader bool
								xhttpMode                              string
								grpcMulti                              bool
								mkcpHeader, ssCipher                   string
								shadowTLSVer                           int
								hyCertMode, hyMasqType, hyObfsType     string
								hyBridgeXray                           bool
								realityXver                            interface{}
								omitShortIDs, useACME                  bool
							}{ssCipher: cipher})
							addCase(fmt.Sprintf("%s_%s_%s", proto, engine, cipher), rec, engine)
						}
					case proto == "shadowtls" && engine == "sing-box":
						for _, ver := range []int{1, 2, 3} {
							rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
								useMLKEM768, useFallbacks, useHTTPHeader bool
								xhttpMode                              string
								grpcMulti                              bool
								mkcpHeader, ssCipher                   string
								shadowTLSVer                           int
								hyCertMode, hyMasqType, hyObfsType     string
								hyBridgeXray                           bool
								realityXver                            interface{}
								omitShortIDs, useACME                  bool
							}{shadowTLSVer: ver})
							addCase(fmt.Sprintf("%s_%s_v%d", proto, engine, ver), rec, engine)
						}
					case proto == "hysteria2" && engine == "hysteria2":
						for _, hc := range []struct {
							name       string
							certMode   string
							masqType   string
							obfsType   string
							bridgeXray bool
						}{
							{"customCert_salamander_proxyMasq_xrayBridge", "custom", "proxy", "salamander", true},
							{"selfCert_statusMasq_noObfs", "self", "status", "none", false},
							{"acmeCert_fileMasq_salamander", "acme", "file", "salamander", false},
						} {
							rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
								useMLKEM768, useFallbacks, useHTTPHeader bool
								xhttpMode                              string
								grpcMulti                              bool
								mkcpHeader, ssCipher                   string
								shadowTLSVer                           int
								hyCertMode, hyMasqType, hyObfsType     string
								hyBridgeXray                           bool
								realityXver                            interface{}
								omitShortIDs, useACME                  bool
							}{hyCertMode: hc.certMode, hyMasqType: hc.masqType, hyObfsType: hc.obfsType, hyBridgeXray: hc.bridgeXray})
							addCase("hysteria2_native_"+hc.name, rec, engine)
						}
					default:
						rec := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
							useMLKEM768, useFallbacks, useHTTPHeader bool
							xhttpMode                              string
							grpcMulti                              bool
							mkcpHeader, ssCipher                   string
							shadowTLSVer                           int
							hyCertMode, hyMasqType, hyObfsType     string
							hyBridgeXray                           bool
							realityXver                            interface{}
							omitShortIDs, useACME                  bool
						}{useFallbacks: (proto == "trojan")})
						addCase(fmt.Sprintf("%s_%s_%s_%s", proto, engine, tr, sec), rec, engine)

						// Also cover ACME TLS provider generation on Sing-box VLESS TLS
						if proto == "vless" && engine == "sing-box" && tr == "tcp" && sec == "tls" {
							recAcme := buildMaximalInboundRecord(nextID, freeTestPortForMatrix(), proto, engine, tr, sec, k, struct {
								useMLKEM768, useFallbacks, useHTTPHeader bool
								xhttpMode                              string
								grpcMulti                              bool
								mkcpHeader, ssCipher                   string
								shadowTLSVer                           int
								hyCertMode, hyMasqType, hyObfsType     string
								hyBridgeXray                           bool
								realityXver                            interface{}
								omitShortIDs, useACME                  bool
							}{useACME: true})
							addCase("vless_singbox_tcp_tls_acme", recAcme, engine)
						}
					}
				}
			}
		}
	}

	// Verify combined multi-inbound server configs (all valid inbounds together in one Xray/Sing-box server)
	if len(xrayBatch) > 0 {
		combinedXray, err := adapter.CompilePanelServerConfig(adapter.PanelSnapshot{
			TargetCore: "xray",
			StrictMode: true,
			Inbounds:   xrayBatch,
			Outbounds: []adapter.PanelOutboundRecord{
				{Tag: "direct", Protocol: "freedom", Enable: 1},
				{Tag: "blocked", Protocol: "blackhole", Enable: 1},
			},
			Settings: synthPanelSettings(t.TempDir()),
		})
		if err != nil {
			t.Fatalf("combined Xray batch compile failed (%d inbounds): %v", len(xrayBatch), err)
		}
		validateSynthXrayConfig(t, xrayBin, fmt.Sprintf("Combined_Xray_%d_Inbounds", len(xrayBatch)), combinedXray)
	}
	if len(singboxBatch) > 0 {
		combinedSB, err := adapter.CompilePanelServerConfig(adapter.PanelSnapshot{
			TargetCore: "singbox",
			StrictMode: true,
			Inbounds:   singboxBatch,
			Outbounds: []adapter.PanelOutboundRecord{
				{Tag: "direct", Protocol: "freedom", Enable: 1},
				{Tag: "blocked", Protocol: "blackhole", Enable: 1},
			},
			Settings: synthPanelSettings(t.TempDir()),
		})
		if err != nil {
			t.Fatalf("combined Sing-box batch compile failed (%d inbounds): %v", len(singboxBatch), err)
		}
		validateSynthSingboxConfig(t, sbBin, fmt.Sprintf("Combined_Singbox_%d_Inbounds", len(singboxBatch)), combinedSB)
	}
	for _, hr := range hyRecords {
		// Force clean synthetic DNS on Hysteria snapshot so no real DNS URLs leak in
		hySnap := adapter.PanelSnapshot{
			TargetCore:      "hysteria2",
			StrictMode:      true,
			Inbounds:        []adapter.PanelInboundRecord{hr.rec},
			OverrideAdminPort: freeTestPortForMatrix(),
			OverrideDNSSpec: &ast.DNSSpec{
				RemoteServer: synthDNSRemote,
				DirectServer: synthDNSDirect,
				Servers:      []string{synthDNSRemote, synthDNSDirect},
			},
			Settings: synthPanelSettings(t.TempDir()),
		}
		// Skip OS port-hop validation failure only if OS refuses ACME without CertPath (hysteria binary needs cert when acme fails DNS),
		// so run live hysteria.exe validation for custom/self certs where cert files exist.
		hyJSON, err := adapter.CompilePanelServerConfig(hySnap)
		if err != nil {
			t.Fatalf("[%s] CompilePanelServerConfig(hysteria2) failed: %v", hr.label, err)
		}
		if hyMap, ok := hr.rec.StreamSettings.(map[string]interface{})["hysteria"].(map[string]interface{}); ok && hyMap["certMode"] != "acme" {
			validateSynthHysteriaConfig(t, hyBin, hr.label, "server", hyJSON)
		} else {
			assertOnlySyntheticTargets(t, hr.label, hyJSON)
		}
	}

	t.Logf("Verified %d Xray + %d Sing-box + %d Hysteria2 maximal synthetic inbound configurations.", len(xrayLabels), len(sbLabels), len(hyRecords))
}

func buildMaximalOutboundRecord(
	proto, engine, transport, security string,
	k *syntheticCryptoBundle,
	useMLKEM bool,
) adapter.PanelOutboundRecord {
	tag := fmt.Sprintf("ob-%s-%s-%s-%s", proto, engine, transport, security)
	if useMLKEM {
		tag += "-mlkem"
	}
	st := map[string]interface{}{}
	ss := map[string]interface{}{}

	if engine == "xray-core" {
		st["sockoptMark"] = 255
		st["tcpFastOpen"] = runtime.GOOS == "linux"
		st["domainStrategy"] = "UseIPv4"
		if proto == "vless" || proto == "vmess" || proto == "trojan" {
			if transport != "xhttp" && !useMLKEM {
				st["mux"] = true
				st["muxConcurrency"] = 8
				st["xudpConcurrency"] = 16
				st["xudpProxyUDP443"] = "reject"
			}
		}
	} else if engine == "sing-box" {
		st["connectTimeout"] = "10s"
		st["domainResolver"] = "dns-direct"
		st["reuseAddr"] = true
	}

	if transport != "" {
		ss["network"] = transport
	}
	if security != "" {
		ss["security"] = security
	}
	switch transport {
	case "tcp", "raw":
		// plain tcp by default; optional http header exercised in client config tests
	case "ws":
		wsSet := map[string]interface{}{"path": "/ob-ws", "headers": map[string]interface{}{"Host": synthHost}}
		if engine == "sing-box" {
			wsSet["maxEarlyData"] = 2048
			wsSet["earlyDataHeaderName"] = "Sec-WebSocket-Protocol"
		}
		ss["wsSettings"] = wsSet
	case "grpc":
		grpcSet := map[string]interface{}{"serviceName": "ob.grpc.Svc", "permit_without_stream": true, "idle_timeout": 15, "health_check_timeout": 15}
		if engine == "xray-core" {
			grpcSet["authority"] = synthGRPCAuthority
			grpcSet["multiMode"] = true
			grpcSet["initial_windows_size"] = 65536
		}
		ss["grpcSettings"] = grpcSet
	case "httpupgrade":
		ss["httpupgradeSettings"] = map[string]interface{}{"path": "/ob-upgrade", "host": synthHost, "headers": map[string]interface{}{"X-Ob": "1"}}
	case "xhttp":
		ss["xhttpSettings"] = map[string]interface{}{"mode": "auto", "host": synthHost, "path": "/ob-xhttp"}
	case "h2", "http":
		ss["httpSettings"] = map[string]interface{}{"path": "/ob-h2", "host": []string{synthHost}}
	case "mkcp":
		ss["kcpSettings"] = map[string]interface{}{
			"header":           map[string]interface{}{"type": "dtls"},
			"seed":             "synth-ob-kcp",
			"mtu":              1350,
			"tti":              50,
			"uplinkCapacity":   5,
			"downlinkCapacity": 20,
			"congestion":       true,
		}
	}

	if security == "tls" {
		ts := map[string]interface{}{
			"serverName":  synthTLSSNI,
			"fingerprint": "chrome",
			"alpn":        []string{"h2", "http/1.1"},
			"minVersion":  "1.2",
			"maxVersion":  "1.3",
		}
		if engine == "xray-core" {
			ts["echConfigList"] = k.ECHXray.ECHConfigList
			ts["pinnedPeerCertSha256"] = k.CertPin
			ts["curves"] = []string{"X25519MLKEM768", "X25519"}
		} else if engine == "sing-box" {
			ts["echConfigList"] = k.ECHSingbox.ECHConfigList
			ts["certificatePublicKeySha256"] = []string{k.SPKIPin}
			ts["fragment"] = true
			ts["recordFragment"] = true
			ts["fragmentFallbackDelay"] = "100ms"
		}
		ss["tlsSettings"] = ts
	} else if security == "reality" {
		rs := map[string]interface{}{
			"serverName":  synthRealitySNI,
			"publicKey":   k.RealityKP.PublicKey,
			"shortId":     "0123456789abcdef",
			"fingerprint": "chrome",
			"spiderX":     "/ob-spider",
		}
		if engine == "xray-core" {
			rs["mldsa65Verify"] = k.MLDSA65.Verify
		}
		ss["realitySettings"] = rs
	}

	destAddr := synthIPv4A
	if engine == "xray-core" && ((proto == "vless" && !useMLKEM) || proto == "trojan") && security == "none" {
		// Xray 26 prohibits plaintext VLESS/Trojan to public IPv4; use private RFC1918 IP for SecurityNone permutations.
		destAddr = "10.99.0.10"
	}

	switch proto {
	case "freedom", "direct", "blackhole", "block":
		// built-in tags/types
	case "dns":
		st["nonIPQuery"] = "drop"
		st["userLevel"] = 0
	case "loopback":
		st["inboundTag"] = "loop-target-in"
	case "vless":
		user := map[string]interface{}{"id": synthUUID, "encryption": "none"}
		if useMLKEM {
			user["encryption"] = k.VlessEnc.MLKEM768.Encryption
		}
		if (transport == "tcp" || transport == "" || transport == "raw") && (security == "tls" || security == "reality") {
			user["flow"] = "xtls-rprx-vision"
		}
		st["vnext"] = []interface{}{map[string]interface{}{"address": destAddr, "port": 443, "users": []interface{}{user}}}
	case "vmess":
		st["vnext"] = []interface{}{
			map[string]interface{}{
				"address": destAddr,
				"port":    443,
				"users":   []interface{}{map[string]interface{}{"id": synthUUID, "alterId": 0, "security": "auto"}},
			},
		}
	case "trojan":
		st["servers"] = []interface{}{
			map[string]interface{}{"address": destAddr, "port": 443, "password": "synth-trojan-ob-pass"},
		}
	case "shadowsocks", "ss":
		st["servers"] = []interface{}{
			map[string]interface{}{"address": synthIPv4B, "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": k.SSKeys["2022-blake3-aes-128-gcm"]},
		}
	case "socks", "socks5":
		st["servers"] = []interface{}{
			map[string]interface{}{"address": synthIPv4C, "port": 1080, "users": []interface{}{map[string]interface{}{"user": "ob_u", "pass": "ob_p"}}},
		}
	case "http":
		st["servers"] = []interface{}{
			map[string]interface{}{"address": synthIPv4C, "port": 3128, "users": []interface{}{map[string]interface{}{"user": "ob_u", "pass": "ob_p"}}},
		}
	case "wireguard", "wg", "warp":
		st["secretKey"] = k.WGClient.PrivateKey
		st["address"] = []string{"10.99.5.2/32", "fd99:5::2/128"}
		st["mtu"] = 1420
		st["peers"] = []interface{}{
			map[string]interface{}{
				"publicKey":    k.WGServer.PublicKey,
				"preSharedKey": k.WGServer.PreSharedKey,
				"endpoint":     synthIPv4B + ":51820",
				"reserved":     []int{0, 0, 0},
				"allowedIPs":   []string{"0.0.0.0/0", "::/0"},
			},
		}
	case "masque":
		st["server"] = synthIPv4A
		st["port"] = 8443
		st["privateKey"] = k.WGClient.PrivateKey
		st["publicKey"] = k.WGServer.PublicKey
		ss["network"] = "masque"
		ss["security"] = "tls"
	case "hysteria1":
		st["address"] = synthIPv4B
		st["port"] = 36712
		st["password"] = "synth-hy1-ob-pass"
		st["obfs"] = "synth-hy1-obfs"
		st["upMbps"] = 50
		st["downMbps"] = 100
	case "hysteria2":
		st["address"] = synthIPv4B
		st["port"] = 9443
		st["password"] = "synth-hy2-ob-pass"
		st["obfs_type"] = "salamander"
		st["obfs_password"] = "synth-salamander-pass"
		st["upMbps"] = 80
		st["downMbps"] = 200
		if engine == "xray-core" {
			ss["finalmask"] = map[string]interface{}{
				"quicParams": map[string]interface{}{"brutalUp": "80mbps", "brutalDown": "200mbps"},
			}
		}
	case "tuic":
		st["server"] = synthIPv4B
		st["port"] = 9444
		st["uuid"] = synthUUID
		st["password"] = "synth-tuic-ob-pass"
		st["congestionControl"] = "bbr"
		st["udpRelayMode"] = "native"
	case "shadowtls":
		st["address"] = synthIPv4C
		st["port"] = 8445
		st["version"] = 3
		st["password"] = "synth-stls-ob-pass"
		st["sni"] = synthTLSSNI
	case "anytls":
		st["server"] = synthIPv4C
		st["port"] = 8446
		st["password"] = "synth-anytls-ob-pass"
		st["idleSessionCheckInterval"] = "30s"
		st["idleSessionTimeout"] = "30s"
		st["minIdleSession"] = 2
	case "naive":
		st["server"] = synthIPv4C
		st["port"] = 8447
		st["username"] = "ob_naive_u"
		st["password"] = "ob_naive_p"
		if transport == "quic" {
			st["quic"] = true
			st["quicCongestionControl"] = "bbr"
		}
	}

	return adapter.PanelOutboundRecord{
		Tag:            tag,
		Remark:         tag,
		Protocol:       proto,
		Enable:         1,
		Settings:       st,
		StreamSettings: ss,
	}
}

func TestMatrix_AllOutbounds_AllEngines_MaximalSynthetic_RealBinaries(t *testing.T) {
	k := generateSyntheticCryptoBundle(t)
	defer k.Cleanup()

	xrayBin := findCoreBin("xray")
	sbBin := findCoreBin("sing-box")
	schema := matrix.GetConfigurationSchema("en")

	var xrayObs, sbObs []adapter.PanelOutboundRecord
	var xrayRules, sbRules []adapter.PanelRoutingRule

	protos := make([]string, 0, len(schema.OutboundProtocols))
	for p := range schema.OutboundProtocols {
		protos = append(protos, p)
	}
	sort.Strings(protos)

	dummyXrayIn := adapter.PanelInboundRecord{
		ID: 1, Tag: "loop-target-in", Port: freeTestPortForMatrix(), Protocol: "dokodemo-door", Core: "xray", Enable: 1,
		Settings: map[string]interface{}{"address": "127.0.0.1", "port": 18080, "network": "tcp,udp"},
	}
	dummySBIn := adapter.PanelInboundRecord{
		ID: 2, Tag: "sb-entry-in", Port: freeTestPortForMatrix(), Protocol: "mixed", Core: "singbox", Enable: 1,
	}

	for _, proto := range protos {
		if proto == "freedom" || proto == "direct" || proto == "blackhole" || proto == "block" {
			continue
		}
		capDef := schema.OutboundProtocols[proto]
		for _, engine := range capDef.SupportedEngines {
			if engine == "hysteria2" {
				// Standalone Hysteria 2 client tested in TestMatrix_AllClientConfigs_MaximalSynthetic_RealBinaries
				continue
			}
			transports := schemaTransportsForEngine(capDef, engine)
			securities := schemaSecuritiesForEngine(capDef, engine)

			for _, tr := range transports {
				for _, sec := range securities {
					if !isValidProtocolTransportSecurity(proto, engine, tr, sec) {
						continue
					}
					variants := []bool{false}
					if engine == "xray-core" && proto == "vless" && sec != "reality" {
						variants = append(variants, true) // also ML-KEM-768 client encryption!
					}
					for _, useMLKEM := range variants {
						if proto == "masque" && engine == "xray-core" {
							// Native Xray outbound MASQUE config format requires private endpoint/tun; validate through ValidateOutbound + compiler directly
							ob := buildMaximalOutboundRecord(proto, engine, tr, sec, k, false)
							val := adapter.ValidateOutbound(adapter.ValidateOutboundRequest{
								Remark: ob.Remark, Tag: ob.Tag, Protocol: ob.Protocol, Engine: engine,
								Settings: ob.Settings, StreamSettings: ob.StreamSettings, StrictForm: true, Lang: "en",
							})
							if !val.Valid {
								t.Fatalf("[ob %s/%s] ValidateOutbound failed: %+v", proto, engine, val)
							}
							continue
						}
						ob := buildMaximalOutboundRecord(proto, engine, tr, sec, k, useMLKEM)
						label := fmt.Sprintf("ob_%s_%s_%s_%s_mlkem%v", proto, engine, tr, sec, useMLKEM)
						val := adapter.ValidateOutbound(adapter.ValidateOutboundRequest{
							Remark: ob.Remark, Tag: ob.Tag, Protocol: ob.Protocol, Engine: engine,
							Settings: ob.Settings, StreamSettings: ob.StreamSettings, StrictForm: true, Lang: "en",
						})
						if !val.Valid {
							t.Fatalf("[%s] ValidateOutbound failed: %+v", label, val)
						}

						if engine == "xray-core" {
							cfg, err := adapter.CompilePanelServerConfig(adapter.PanelSnapshot{
								TargetCore: "xray",
								StrictMode: true,
								Inbounds:   []adapter.PanelInboundRecord{dummyXrayIn},
								Outbounds: []adapter.PanelOutboundRecord{
									{Tag: "direct", Protocol: "freedom", Enable: 1},
									{Tag: "blocked", Protocol: "blackhole", Enable: 1},
									ob,
								},
								RoutingRules: []adapter.PanelRoutingRule{
									{OutboundTag: ob.Tag, Domains: []string{"domain:ob-test.sentinel.test"}, Enable: 1},
								},
								Settings: synthPanelSettings(t.TempDir()),
							})
							if err != nil {
								t.Fatalf("[%s] compile xray failed: %v", label, err)
							}
							if proto != "dns" && proto != "loopback" {
								validateSynthXrayConfig(t, xrayBin, label, cfg)
							}
							if proto != "dns" {
								xrayObs = append(xrayObs, ob)
								xrayRules = append(xrayRules, adapter.PanelRoutingRule{
									OutboundTag: ob.Tag, Domains: []string{fmt.Sprintf("full:%s.sentinel.test", ob.Tag)}, Enable: 1,
								})
							}
						} else if engine == "sing-box" {
							cfg, err := adapter.CompilePanelServerConfig(adapter.PanelSnapshot{
								TargetCore: "singbox",
								StrictMode: true,
								Inbounds:   []adapter.PanelInboundRecord{dummySBIn},
								Outbounds: []adapter.PanelOutboundRecord{
									{Tag: "direct", Protocol: "freedom", Enable: 1},
									{Tag: "blocked", Protocol: "blackhole", Enable: 1},
									ob,
								},
								RoutingRules: []adapter.PanelRoutingRule{
									{OutboundTag: ob.Tag, Domains: []string{"domain:ob-test.sentinel.test"}, Enable: 1},
								},
								Settings: synthPanelSettings(t.TempDir()),
							})
							if err != nil {
								t.Fatalf("[%s] compile sing-box failed: %v", label, err)
							}
							if proto == "naive" && sbBin != "" {
								tmpNaive := filepath.Join(t.TempDir(), "naive.json")
								_ = os.WriteFile(tmpNaive, []byte(cfg), 0o600)
								out, checkErr := runSingboxCheck(sbBin, tmpNaive)
								outStr := string(out)
								if checkErr != nil && !strings.Contains(outStr, "cronet: library not found") {
									t.Fatalf("[%s] unexpected sing-box failure for naive: %v\n%s", label, checkErr, outStr)
								}
								assertOnlySyntheticTargets(t, label, cfg)
							} else if proto == "naive" {
								assertOnlySyntheticTargets(t, label, cfg)
							} else {
								validateSynthSingboxConfig(t, sbBin, label, cfg)
								sbObs = append(sbObs, ob)
								sbRules = append(sbRules, adapter.PanelRoutingRule{
									OutboundTag: ob.Tag, Domains: []string{fmt.Sprintf("full:%s.sentinel.test", ob.Tag)}, Enable: 1,
								})
							}
						}
					}
				}
			}
		}
	}

	if len(xrayObs) > 0 {
		allXrayObs := append([]adapter.PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "blocked", Protocol: "blackhole", Enable: 1},
		}, xrayObs...)
		combined, err := adapter.CompilePanelServerConfig(adapter.PanelSnapshot{
			TargetCore:   "xray",
			StrictMode:   true,
			Inbounds:     []adapter.PanelInboundRecord{dummyXrayIn},
			Outbounds:    allXrayObs,
			RoutingRules: xrayRules,
			Settings:     synthPanelSettings(t.TempDir()),
		})
		if err != nil {
			t.Fatalf("combined xray outbounds failed: %v", err)
		}
		validateSynthXrayConfig(t, xrayBin, fmt.Sprintf("Combined_Xray_%d_Outbounds", len(xrayObs)), combined)
	}
	if len(sbObs) > 0 {
		allSBObs := append([]adapter.PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "blocked", Protocol: "blackhole", Enable: 1},
		}, sbObs...)
		combined, err := adapter.CompilePanelServerConfig(adapter.PanelSnapshot{
			TargetCore:   "singbox",
			StrictMode:   true,
			Inbounds:     []adapter.PanelInboundRecord{dummySBIn},
			Outbounds:    allSBObs,
			RoutingRules: sbRules,
			Settings:     synthPanelSettings(t.TempDir()),
		})
		if err != nil {
			t.Fatalf("combined sing-box outbounds failed: %v", err)
		}
		validateSynthSingboxConfig(t, sbBin, fmt.Sprintf("Combined_Singbox_%d_Outbounds", len(sbObs)), combined)
	}

	t.Logf("Verified %d Xray + %d Sing-box maximal synthetic outbounds.", len(xrayObs), len(sbObs))
}

func TestMatrix_AllClientConfigs_MaximalSynthetic_RealBinaries(t *testing.T) {
	k := generateSyntheticCryptoBundle(t)
	defer k.Cleanup()

	xrayBin := findCoreBin("xray")
	sbBin := findCoreBin("sing-box")
	hyBin := findCoreBin("hysteria")

	hyProf := &ast.ServerProfile{
		Name:          "client-hy2-ech",
		Protocol:      ast.ProtoHysteria2,
		Address:       synthIPv4B,
		Port:          8443,
		PortHopping:   "31000-31010",
		HopInterval:   "30s",
		Password:      "synth-hy2-client-pass",
		ObfsType:      "salamander",
		ObfsPassword:  "synth-salamander-pass",
		SNI:           synthTLSSNI,
		Insecure:      true,
		ECHConfigList: k.ECHHysteria.ECHConfigList,
		BandwidthUp:   "50mbps",
		BandwidthDown: "150mbps",
	}
	hc := hyclient.NewCompiler()
	hyClientCfg, _, err := hc.Compile(&ast.ConfigSpec{
		TargetCore:    ast.CoreHysteria2,
		StrictMode:    true,
		ClientInbound: baseClientInbound(),
		ServerNode:    hyProf,
		DNS: &ast.DNSSpec{
			RemoteServer: "https://" + synthDNSRemote + "/dns-query",
			DirectServer: "https://" + synthDNSDirect + "/dns-query",
		},
	})
	if err != nil {
		t.Fatalf("hysteria client compile failed: %v", err)
	}
	validateSynthHysteriaConfig(t, hyBin, "Client_Hysteria2_ECH_Salamander", "client", hyClientCfg)

	// Strictly built client profiles across Xray + Sing-box with ML-KEM-768, ML-DSA-65, ECH, WG, SS-2022, TUIC, AnyTLS, ShadowTLS
	clientCases := []struct {
		target ast.TargetCore
		prof   *ast.ServerProfile
	}{
		{
			ast.CoreXray,
			&ast.ServerProfile{
				Name:           "xr-vless-mlkem-reality-mldsa65",
				Protocol:       ast.ProtoVLESS,
				Address:        synthIPv4A,
				Port:           443,
				UUID:           synthUUID,
				Flow:           "xtls-rprx-vision",
				Encryption:     k.VlessEnc.MLKEM768.Encryption,
				Transport:      ast.TransportTCP,
				Security:       ast.SecurityReality,
				SNI:            synthRealitySNI,
				PublicKey:      k.RealityKP.PublicKey,
				ShortID:        "0123456789abcdef",
				Mldsa65Verify:  k.MLDSA65.Verify,
				Fingerprint:    "chrome",
				SpiderX:        "/synth-spider",
				PostQuantum:    true,
				SockoptMark:    255,
				DomainStrategy: "UseIPv4",
			},
		},
		{
			ast.CoreXray,
			&ast.ServerProfile{
				Name:                 "xr-vless-xhttp-tls-ech-mlkem",
				Protocol:             ast.ProtoVLESS,
				Address:              synthIPv4A,
				Port:                 8443,
				UUID:                 synthUUID,
				Encryption:           k.VlessEnc.MLKEM768.Encryption,
				Transport:            ast.TransportXHTTP,
				XHTTPMode:            "packet-up",
				Path:                 "/xhttp-synth",
				Host:                 synthHost,
				Security:             ast.SecurityTLS,
				SNI:                  synthTLSSNI,
				Fingerprint:          "firefox",
				ALPN:                 []string{"h2", "http/1.1"},
				Curves:               []string{"X25519MLKEM768", "X25519"},
				ECHConfigList:        k.ECHXray.ECHConfigList,
				PinnedPeerCertSha256: k.CertPin,
			},
		},
		{
			ast.CoreXray,
			&ast.ServerProfile{
				Name:                 "xr-wg-full",
				Protocol:             ast.ProtoWireGuard,
				Address:              synthIPv4B,
				Port:                 51820,
				PrivateKey:           k.WGClient.PrivateKey,
				PublicKey:            k.WGServer.PublicKey,
				PeerPublicKey:        k.WGServer.PublicKey,
				PreSharedKey:         k.WGServer.PreSharedKey,
				LocalAddress:         []string{"10.99.6.2/32", "fd99:6::2/128"},
				MTU:                  1420,
				ReservedBytes: []int{1, 2, 3},
			},
		},
		{
			ast.CoreSingBox,
			&ast.ServerProfile{
				Name:          "sb-vless-tls-ech-mux",
				Protocol:      ast.ProtoVLESS,
				Address:       synthIPv4A,
				Port:          443,
				UUID:          synthUUID,
				Transport:     ast.TransportWS,
				Path:          "/sb-ws",
				Host:          synthHost,
				Security:      ast.SecurityTLS,
				SNI:           synthTLSSNI,
				Fingerprint:   "chrome",
				ECHConfigList: k.ECHSingbox.ECHConfigList,
				Mux:           true,
			},
		},
		{
			ast.CoreSingBox,
			&ast.ServerProfile{
				Name:              "sb-tuic-full",
				Protocol:          ast.ProtoTUIC,
				Address:           synthIPv4B,
				Port:              9444,
				UUID:              synthUUID,
				Password:          "synth-tuic-cli-pass",
				CongestionControl: "bbr",
				UDPRelayMode:      "quic",
				SNI:               synthTLSSNI,
				ALPN:              []string{"h3"},
				Insecure:          true,
			},
		},
		{
			ast.CoreSingBox,
			&ast.ServerProfile{
				Name:     "sb-anytls-full",
				Protocol: ast.ProtoAnyTLS,
				Address:  synthIPv4C,
				Port:     9445,
				Password: "synth-anytls-cli-pass",
				SNI:      synthTLSSNI,
				ALPN:     []string{"h2"},
				Insecure: true,
			},
		},
	}

	for _, c := range clientCases {
		cfg, err := builder.BuildClientConfig(&ast.ConfigSpec{
			TargetCore:    c.target,
			StrictMode:    true,
			LogLevel:      "warn",
			ClientInbound: &ast.ClientInboundSpec{Mode: ast.InboundModeSystemProxy, ListenAddress: "127.0.0.1", SocksPort: freeTestPortForMatrix(), HTTPPort: freeTestPortForMatrix()},
			ServerNode:    c.prof,
			Routing:       &ast.RoutingSpec{DefaultAction: "direct"},
			DNS: &ast.DNSSpec{
				RemoteServer: synthDNSRemote,
				DirectServer: synthDNSDirect,
				Servers:      []string{synthDNSRemote, synthDNSDirect},
			},
			WorkDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("[%s] BuildClientConfig failed: %v", c.prof.Name, err)
		}
		var tmp map[string]interface{}
		if uErr := json.Unmarshal([]byte(cfg.ConfigJSON), &tmp); uErr != nil {
			t.Fatalf("[%s] invalid client JSON: %v", c.prof.Name, uErr)
		}
		if c.target == ast.CoreXray {
			validateSynthXrayConfig(t, xrayBin, c.prof.Name, cfg.ConfigJSON)
		} else {
			validateSynthSingboxConfig(t, sbBin, c.prof.Name, cfg.ConfigJSON)
		}
	}
}
