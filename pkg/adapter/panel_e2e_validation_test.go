package adapter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/crypto"
	"github.com/blackalex1/sentinel-core/pkg/routing"
)

func findCoreBinaryForAdapterTest(names ...string) string {
	dirs := []string{
		filepath.Join("..", "..", "..", "panel", "bin"),
		filepath.Join("..", "..", "bin"),
		"bin",
	}
	for _, d := range dirs {
		for _, n := range names {
			p := filepath.Join(d, n)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				if abs, err := filepath.Abs(p); err == nil {
					return abs
				}
				return p
			}
		}
	}
	for _, n := range names {
		if lp, err := exec.LookPath(n); err == nil {
			return lp
		}
	}
	return ""
}

func generateSelfSignedCertFiles(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ec key: %v", err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func validateWithRealXrayBinary(t *testing.T, name, configJSON string) {
	t.Helper()
	xrayBin := findCoreBinaryForAdapterTest("xray.exe", "xray")
	if xrayBin == "" {
		t.Skip("xray binary not found, skipping live syntax validation")
		return
	}
	tmpCfg := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(tmpCfg, []byte(configJSON), 0o600); err != nil {
		t.Fatalf("write xray config: %v", err)
	}
	cmd := exec.Command(xrayBin, "-test", "-config", tmpCfg)
	cmd.Dir = filepath.Dir(xrayBin)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(xrayBin))
	out, err := cmd.CombinedOutput()
	outStr := string(out)
	if err != nil {
		t.Fatalf("[%s] xray -test failed: %v\nOutput:\n%s\nConfig:\n%s", name, err, outStr, configJSON)
	}
}

func runRealSingboxCheck(t *testing.T, configJSON string) (string, error) {
	t.Helper()
	sbBin := findCoreBinaryForAdapterTest("sing-box.exe", "sing-box")
	if sbBin == "" {
		t.Skip("sing-box binary not found, skipping live syntax validation")
		return "", nil
	}
	tmpCfg := filepath.Join(t.TempDir(), "singbox.json")
	if err := os.WriteFile(tmpCfg, []byte(configJSON), 0o600); err != nil {
		t.Fatalf("write singbox config: %v", err)
	}
	cmd := exec.Command(sbBin, "check", "-c", tmpCfg)
	cmd.Dir = filepath.Dir(sbBin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func validateWithRealSingboxBinary(t *testing.T, name, configJSON string) {
	t.Helper()
	outStr, err := runRealSingboxCheck(t, configJSON)
	if err != nil {
		t.Fatalf("[%s] sing-box check failed: %v\nOutput:\n%s\nConfig:\n%s", name, err, outStr, configJSON)
	}
}

func TestCompilePanelServerConfig_AllXrayInboundsOutbounds_RealBinary(t *testing.T) {
	certPath, keyPath := generateSelfSignedCertFiles(t, "xray.example.com")
	kpReality, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("x25519 keygen: %v", err)
	}
	wgSrv, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("wg server keygen: %v", err)
	}
	wgCli, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("wg client keygen: %v", err)
	}
	ss2022Key, err := crypto.GenerateShadowsocksKey("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatalf("ss2022 keygen: %v", err)
	}
	testUUID := "11111111-1111-4111-8111-111111111111"

	snap := PanelSnapshot{
		TargetCore: "xray",
		Inbounds: []PanelInboundRecord{
			{
				ID: 1, Port: 11001, Protocol: "vless", Core: "xray", Enable: 1,
				Settings:       map[string]interface{}{"decryption": "none"},
				StreamSettings: map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": map[string]interface{}{"dest": "www.microsoft.com:443", "serverNames": []string{"www.microsoft.com"}, "privateKey": kpReality.PrivateKey, "shortIds": []string{"ab"}}},
				Clients:        []PanelClientRecord{{Email: "vl@test", ClientUUIDOrPwd: testUUID, Flow: "xtls-rprx-vision", Enable: 1}},
			},
			{
				ID: 2, Port: 11002, Protocol: "vmess", Core: "xray", Enable: 1,
				StreamSettings: map[string]interface{}{"network": "ws", "security": "tls", "wsSettings": map[string]interface{}{"path": "/vm"}, "tlsSettings": map[string]interface{}{"serverName": "xray.example.com", "certificates": []interface{}{map[string]interface{}{"certificateFile": certPath, "keyFile": keyPath}}}},
				Clients:        []PanelClientRecord{{Email: "vm@test", ClientUUIDOrPwd: testUUID, Enable: 1}},
			},
			{
				ID: 3, Port: 11003, Protocol: "trojan", Core: "xray", Enable: 1,
				StreamSettings: map[string]interface{}{"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "xray.example.com", "certificates": []interface{}{map[string]interface{}{"certificateFile": certPath, "keyFile": keyPath}}}},
				Clients:        []PanelClientRecord{{Email: "tr@test", Password: "trpw", Enable: 1}},
			},
			{
				ID: 4, Port: 11004, Protocol: "shadowsocks", Core: "xray", Enable: 1,
				Settings: map[string]interface{}{"method": "2022-blake3-aes-128-gcm", "password": ss2022Key},
				Clients:  []PanelClientRecord{{Email: "ss@test", Password: ss2022Key, Enable: 1}},
			},
			{
				ID: 5, Port: 11005, Protocol: "socks", Core: "xray", Enable: 1,
				Clients: []PanelClientRecord{{Email: "sk@test", Password: "skpw", Enable: 1}},
			},
			{
				ID: 6, Port: 11006, Protocol: "http", Core: "xray", Enable: 1,
				Clients: []PanelClientRecord{{Email: "ht@test", Password: "htpw", Enable: 1}},
			},
			{
				ID: 7, Port: 11007, Protocol: "dokodemo-door", Core: "xray", Enable: 1,
				Settings: map[string]interface{}{"address": "127.0.0.1", "port": 8080, "network": "tcp,udp"},
			},
			{
				ID: 8, Port: 11008, Protocol: "wireguard", Core: "xray", Enable: 1,
				Settings: map[string]interface{}{"secretKey": wgSrv.PrivateKey, "mtu": 1420},
				Clients:  []PanelClientRecord{{Email: "wg@test", Password: wgCli.PublicKey, AllowedIPs: "10.66.66.2/32", Enable: 1}},
			},
			{
				ID: 9, Port: 11009, Protocol: "hysteria2", Core: "hysteria", Enable: 1,
				StreamSettings: map[string]interface{}{"hysteria": map[string]interface{}{"routingViaXray": true, "socksUsername": "hyu", "socksPassword": "hyp"}},
			},
		},
		Outbounds: []PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "blocked", Protocol: "blackhole", Enable: 1},
			{Tag: "ob-vless", Protocol: "vless", Enable: 1, Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": "198.51.100.1", "port": 443, "users": []interface{}{map[string]interface{}{"id": testUUID, "encryption": "none"}}}}}, StreamSettings: map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": map[string]interface{}{"serverName": "www.microsoft.com", "publicKey": kpReality.PublicKey, "shortId": "ab", "fingerprint": "chrome"}}},
			{Tag: "ob-vmess", Protocol: "vmess", Enable: 1, Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": "198.51.100.2", "port": 443, "users": []interface{}{map[string]interface{}{"id": testUUID, "security": "auto"}}}}}, StreamSettings: map[string]interface{}{"network": "ws", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "vm.example.com"}, "wsSettings": map[string]interface{}{"path": "/ws"}}},
			{Tag: "ob-trojan", Protocol: "trojan", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "198.51.100.3", "port": 443, "password": "pw"}}}, StreamSettings: map[string]interface{}{"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "tr.example.com"}}},
			{Tag: "ob-ss", Protocol: "shadowsocks", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "198.51.100.4", "port": 8388, "method": "aes-256-gcm", "password": "sspw"}}}},
			{Tag: "ob-socks", Protocol: "socks", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "127.0.0.1", "port": 40000}}}},
			{Tag: "ob-http", Protocol: "http", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "127.0.0.1", "port": 3128}}}},
			{Tag: "ob-wg", Protocol: "wireguard", Enable: 1, Settings: map[string]interface{}{"secretKey": wgCli.PrivateKey, "address": []string{"10.77.0.2/32"}, "peers": []interface{}{map[string]interface{}{"publicKey": wgSrv.PublicKey, "endpoint": "198.51.100.5:51820"}}}},
			{Tag: "ob-hy2", Protocol: "hysteria2", Enable: 1, Settings: map[string]interface{}{"address": "198.51.100.6", "port": 443, "password": "hpw"}},
		},
		RoutingRules: []PanelRoutingRule{
			{OutboundTag: "ob-vless", InboundTags: []string{"inbound-9-socks"}, Domains: []string{"domain:vless.test"}, Enable: 1},
			{OutboundTag: "ob-vmess", InboundTags: []string{"inbound-9"}, Domains: []string{"domain:vmess.test"}, Users: []string{"ignored@user"}, Enable: 1},
			{OutboundTag: "ob-trojan", Domains: []string{"domain:trojan.test"}, Enable: 1},
			{OutboundTag: "ob-ss", Domains: []string{"domain:ss.test"}, Enable: 1},
			{OutboundTag: "ob-socks", Domains: []string{"domain:socks.test"}, Enable: 1},
			{OutboundTag: "ob-http", Domains: []string{"domain:http.test"}, Enable: 1},
			{OutboundTag: "ob-wg", Domains: []string{"domain:wg.test"}, Enable: 1},
			{OutboundTag: "ob-hy2", Domains: []string{"domain:hy2.test"}, Enable: 1},
		},
		Settings: PanelSettings{DNSPreset: "google"},
	}

	outJSON, err := CompilePanelServerConfig(snap)
	if err != nil {
		t.Fatalf("CompilePanelServerConfig(xray) failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil {
		t.Fatalf("invalid xray JSON: %v", err)
	}

	// Verify inbound-9 (hysteria2 with routingViaXray) resolved to inbound-9-socks and stripped users.
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	var foundMappedBridgeRule, foundHy2AntiLoop bool
	for _, item := range rules {
		r := item.(map[string]interface{})
		if r["outboundTag"] == "ob-vmess" {
			ibs := r["inboundTag"].([]interface{})
			if len(ibs) == 1 && ibs[0] == "inbound-9-socks" && r["user"] == nil {
				foundMappedBridgeRule = true
			}
		}
		if r["outboundTag"] == "ob-hy2" {
			ibs := r["inboundTag"].([]interface{})
			for _, ib := range ibs {
				if ib == "inbound-9-socks" {
					t.Errorf("global ob-hy2 rule must exclude inbound-9-socks bridge to avoid loop")
				}
			}
			if len(ibs) > 0 {
				foundHy2AntiLoop = true
			}
		}
	}
	if !foundMappedBridgeRule || !foundHy2AntiLoop {
		t.Errorf("missing expected bridge/anti-loop rules: mapped=%v antiLoop=%v", foundMappedBridgeRule, foundHy2AntiLoop)
	}

	validateWithRealXrayBinary(t, "AllXrayInboundsOutbounds+Hy2Bridge", outJSON)
}

func TestCompilePanelServerConfig_AllSingBoxInboundsOutbounds_RealBinary(t *testing.T) {
	certPath, keyPath := generateSelfSignedCertFiles(t, "sb.example.com")
	kpReality, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("x25519 keygen: %v", err)
	}
	wgSrv, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("wg keygen: %v", err)
	}
	wgCli, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("wg cli keygen: %v", err)
	}
	ss2022Key, err := crypto.GenerateShadowsocksKey("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatalf("ss2022 keygen: %v", err)
	}
	testUUID := "22222222-2222-4222-8222-222222222222"

	snap := PanelSnapshot{
		TargetCore: "singbox",
		Inbounds: []PanelInboundRecord{
			{ID: 1, Port: 12001, Protocol: "vless", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": map[string]interface{}{"dest": "www.microsoft.com:443", "serverNames": []string{"www.microsoft.com"}, "privateKey": kpReality.PrivateKey, "shortIds": []string{"ab"}}}, Clients: []PanelClientRecord{{Email: "vl@sb", ClientUUIDOrPwd: testUUID, Flow: "xtls-rprx-vision", Enable: 1}}},
			{ID: 2, Port: 12002, Protocol: "vmess", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"network": "ws", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "sb.example.com", "certificatePath": certPath, "keyPath": keyPath}, "wsSettings": map[string]interface{}{"path": "/ws"}}, Clients: []PanelClientRecord{{Email: "vm@sb", ClientUUIDOrPwd: testUUID, Enable: 1}}},
			{ID: 3, Port: 12003, Protocol: "trojan", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "sb.example.com", "certificatePath": certPath, "keyPath": keyPath}}, Clients: []PanelClientRecord{{Email: "tr@sb", Password: "trpw", Enable: 1}}},
			{ID: 4, Port: 12004, Protocol: "shadowsocks", Core: "singbox", Enable: 1, Settings: map[string]interface{}{"method": "2022-blake3-aes-128-gcm", "password": ss2022Key}, Clients: []PanelClientRecord{{Email: "ss@sb", Password: ss2022Key, Enable: 1}}},
			{ID: 5, Port: 12005, Protocol: "hysteria2", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"hysteria": map[string]interface{}{"certMode": "custom", "certPath": certPath, "keyPath": keyPath}}, Clients: []PanelClientRecord{{Email: "hy@sb", Password: "hypw", Enable: 1}}},
			{ID: 6, Port: 12006, Protocol: "tuic", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "sb.example.com", "certificatePath": certPath, "keyPath": keyPath}}, Clients: []PanelClientRecord{{Email: "tu@sb", ClientUUIDOrPwd: testUUID, Password: "tupw", Enable: 1}}},
			{ID: 7, Port: 12007, Protocol: "shadowtls", Core: "singbox", Enable: 1, Settings: map[string]interface{}{"version": 3, "handshake": "www.microsoft.com:443"}, Clients: []PanelClientRecord{{Email: "st@sb", Password: "stpw", Enable: 1}}},
			{ID: 8, Port: 12008, Protocol: "anytls", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "sb.example.com", "certificatePath": certPath, "keyPath": keyPath}}, Clients: []PanelClientRecord{{Email: "at@sb", Password: "atpw", Enable: 1}}},
			{ID: 9, Port: 12009, Protocol: "naive", Core: "singbox", Enable: 1, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "sb.example.com", "certificatePath": certPath, "keyPath": keyPath}}, Clients: []PanelClientRecord{{Email: "nv@sb", Password: "nvpw", Enable: 1}}},
			{ID: 10, Port: 12010, Protocol: "mixed", Core: "singbox", Enable: 1, Clients: []PanelClientRecord{{Email: "mx@sb", Password: "mxpw", Enable: 1}}},
			{ID: 11, Port: 12011, Protocol: "socks", Core: "singbox", Enable: 1, Clients: []PanelClientRecord{{Email: "sk@sb", Password: "skpw", Enable: 1}}},
			{ID: 12, Port: 12012, Protocol: "http", Core: "singbox", Enable: 1, Clients: []PanelClientRecord{{Email: "ht@sb", Password: "htpw", Enable: 1}}},
			{ID: 13, Port: 12013, Protocol: "wireguard", Core: "singbox", Enable: 1, Settings: map[string]interface{}{"privateKey": wgSrv.PrivateKey, "address": []string{"10.88.88.1/24"}}, Clients: []PanelClientRecord{{Email: "wg@sb", Password: wgCli.PublicKey, AllowedIPs: "10.88.88.2/32", Enable: 1}}},
		},
		Outbounds: []PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "blocked", Protocol: "blackhole", Enable: 1},
			{Tag: "sb-vless", Protocol: "vless", Enable: 1, Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": "198.51.100.1", "port": 443, "users": []interface{}{map[string]interface{}{"id": testUUID}}}}}, StreamSettings: map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": map[string]interface{}{"serverName": "www.microsoft.com", "publicKey": kpReality.PublicKey, "shortId": "ab"}}},
			{Tag: "sb-vmess", Protocol: "vmess", Enable: 1, Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": "198.51.100.2", "port": 443, "users": []interface{}{map[string]interface{}{"id": testUUID}}}}}, StreamSettings: map[string]interface{}{"network": "ws", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "vm.example.com"}}},
			{Tag: "sb-trojan", Protocol: "trojan", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "198.51.100.3", "port": 443, "password": "pw"}}}, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "tr.example.com"}}},
			{Tag: "sb-ss", Protocol: "shadowsocks", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "198.51.100.4", "port": 8388, "method": "aes-256-gcm", "password": "sspw"}}}},
			{Tag: "sb-hy2", Protocol: "hysteria2", Enable: 1, Settings: map[string]interface{}{"server": "198.51.100.5", "port": 443, "password": "hpw"}, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "hy.example.com"}}},
			{Tag: "sb-tuic", Protocol: "tuic", Enable: 1, Settings: map[string]interface{}{"server": "198.51.100.6", "port": 443, "uuid": testUUID, "password": "tpw"}, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "tu.example.com"}}},
			{Tag: "sb-stls", Protocol: "shadowtls", Enable: 1, Settings: map[string]interface{}{"address": "198.51.100.7", "port": 443, "version": 3, "password": "spw", "sni": "www.microsoft.com"}},
			{Tag: "sb-anytls", Protocol: "anytls", Enable: 1, Settings: map[string]interface{}{"server": "198.51.100.8", "port": 443, "password": "apw"}, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "at.example.com"}}},
			{Tag: "sb-naive", Protocol: "naive", Enable: 1, Settings: map[string]interface{}{"server": "198.51.100.9", "port": 443, "username": "u", "password": "p"}, StreamSettings: map[string]interface{}{"security": "tls", "tlsSettings": map[string]interface{}{"serverName": "nv.example.com"}}},
			{Tag: "sb-socks", Protocol: "socks", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "127.0.0.1", "port": 40000}}}},
			{Tag: "sb-http", Protocol: "http", Enable: 1, Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "127.0.0.1", "port": 3128}}}},
			{Tag: "sb-wg", Protocol: "wireguard", Enable: 1, Settings: map[string]interface{}{"secretKey": wgCli.PrivateKey, "address": []string{"10.77.0.2/32"}, "peers": []interface{}{map[string]interface{}{"publicKey": wgSrv.PublicKey, "endpoint": "198.51.100.10:51820"}}}},
		},
		RoutingRules: []PanelRoutingRule{
			{OutboundTag: "sb-vless", Domains: []string{"domain:vless.test"}, Enable: 1},
			{OutboundTag: "sb-vmess", Domains: []string{"domain:vmess.test"}, Enable: 1},
			{OutboundTag: "sb-trojan", Domains: []string{"domain:trojan.test"}, Enable: 1},
			{OutboundTag: "sb-ss", Domains: []string{"domain:ss.test"}, Enable: 1},
			{OutboundTag: "sb-hy2", Domains: []string{"domain:hy2.test"}, Enable: 1},
			{OutboundTag: "sb-tuic", Domains: []string{"domain:tuic.test"}, Enable: 1},
			{OutboundTag: "sb-stls", Domains: []string{"domain:stls.test"}, Enable: 1},
			{OutboundTag: "sb-anytls", Domains: []string{"domain:anytls.test"}, Enable: 1},
			{OutboundTag: "sb-naive", Domains: []string{"domain:naive.test"}, Enable: 1},
			{OutboundTag: "sb-socks", Domains: []string{"domain:socks.test"}, Enable: 1},
			{OutboundTag: "sb-http", Domains: []string{"domain:http.test"}, Enable: 1},
			{OutboundTag: "sb-wg", Domains: []string{"domain:wg.test"}, Enable: 1},
		},
		Settings: PanelSettings{DNSPreset: "google", WorkDir: t.TempDir()},
	}

	outJSON, err := CompilePanelServerConfig(snap)
	if err != nil {
		t.Fatalf("CompilePanelServerConfig(singbox) failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	var naiveOutbound map[string]interface{}
	var filteredOutbounds []interface{}
	for _, item := range parsed["outbounds"].([]interface{}) {
		ob := item.(map[string]interface{})
		if ob["tag"] == "sb-naive" {
			naiveOutbound = ob
			continue
		}
		filteredOutbounds = append(filteredOutbounds, item)
	}
	if naiveOutbound == nil || naiveOutbound["type"] != "naive" || naiveOutbound["server"] != "198.51.100.9" || naiveOutbound["username"] != "u" {
		t.Fatalf("compiled sb-naive outbound invalid: %#v", naiveOutbound)
	}

	outStr, checkErr := runRealSingboxCheck(t, outJSON)
	if checkErr != nil {
		if !strings.Contains(outStr, "cronet: library not found") {
			t.Fatalf("[AllSingBoxInboundsOutbounds] unexpected sing-box check failure: %v\nOutput:\n%s", checkErr, outStr)
		}
		// sing-box.exe on Windows without optional libcronet.dll fails only when initializing naive outbound;
		// re-run sing-box check without sb-naive to verify all other inbounds, endpoints, outbounds, and rules pass.
		parsed["outbounds"] = filteredOutbounds
		routeObj := parsed["route"].(map[string]interface{})
		var filteredRules []interface{}
		for _, rItem := range routeObj["rules"].([]interface{}) {
			rm := rItem.(map[string]interface{})
			if rm["outbound"] == "sb-naive" {
				continue
			}
			filteredRules = append(filteredRules, rItem)
		}
		routeObj["rules"] = filteredRules
		filteredBytes, _ := json.Marshal(parsed)
		validateWithRealSingboxBinary(t, "AllSingBoxInboundsOutbounds(sans libcronet.dll)", string(filteredBytes))
	}
}

func TestCompilePanelServerConfig_All9PresetsAndPorts_RealBinaries(t *testing.T) {
	pm := routing.GetPresetManager()
	summaries := routing.GetAvailablePresets()
	if len(summaries) < 9 {
		t.Fatalf("expected at least 9 built-in presets, got %d", len(summaries))
	}

	var rules []PanelRoutingRule
	for idx, s := range summaries {
		p, err := pm.GetPreset(s.ID)
		if err != nil || p == nil {
			t.Fatalf("load preset %s: %v", s.ID, err)
		}
		target := p.DefaultTarget
		if target == "block" {
			target = "blocked"
		}
		rules = append(rules, PanelRoutingRule{
			ID:          idx + 1,
			Remark:      p.Name,
			OutboundTag: target,
			Domains:     p.Domains,
			IPs:         p.IPs,
			Protocols:   p.Protocols,
			Ports:       p.Ports,
			Enable:      1,
			SortOrder:   idx + 1,
		})
	}

	// Xray with Hysteria2->Xray bridge + all 9 presets
	xrSnap := PanelSnapshot{
		TargetCore: "xray",
		Inbounds: []PanelInboundRecord{
			{
				ID: 5, Port: 8443, Protocol: "hysteria2", Core: "hysteria", Enable: 1,
				StreamSettings: map[string]interface{}{"hysteria": map[string]interface{}{"routingViaXray": true, "socksUsername": "su", "socksPassword": "sp"}},
			},
		},
		Outbounds: []PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "blocked", Protocol: "blackhole", Enable: 1},
		},
		RoutingRules: rules,
		Settings:     PanelSettings{DNSPreset: "google"},
	}
	xrJSON, err := CompilePanelServerConfig(xrSnap)
	if err != nil {
		t.Fatalf("CompilePanelServerConfig xray presets failed: %v", err)
	}
	var xrParsed map[string]interface{}
	if err := json.Unmarshal([]byte(xrJSON), &xrParsed); err != nil {
		t.Fatalf("invalid xray preset JSON: %v", err)
	}
	var foundXrayQUIC bool
	for _, item := range xrParsed["routing"].(map[string]interface{})["rules"].([]interface{}) {
		r := item.(map[string]interface{})
		if r["outboundTag"] == "blocked" && r["port"] == "443" && r["network"] == "udp" {
			foundXrayQUIC = true
		}
	}
	if !foundXrayQUIC {
		t.Errorf("expected Xray QUIC preset rule with port='443' and network='udp', got rules=%+v", xrParsed["routing"])
	}
	validateWithRealXrayBinary(t, "All9Presets_Xray", xrJSON)

	// Sing-box with all 9 presets
	sbSnap := PanelSnapshot{
		TargetCore: "singbox",
		Inbounds: []PanelInboundRecord{
			{ID: 1, Port: 12050, Protocol: "mixed", Core: "singbox", Enable: 1},
		},
		Outbounds: []PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "blocked", Protocol: "blackhole", Enable: 1},
		},
		RoutingRules: rules,
		Settings:     PanelSettings{DNSPreset: "google", WorkDir: t.TempDir()},
	}
	sbJSON, err := CompilePanelServerConfig(sbSnap)
	if err != nil {
		t.Fatalf("CompilePanelServerConfig singbox presets failed: %v", err)
	}
	var sbParsed map[string]interface{}
	if err := json.Unmarshal([]byte(sbJSON), &sbParsed); err != nil {
		t.Fatalf("invalid singbox preset JSON: %v", err)
	}
	var foundSBQUIC bool
	for _, item := range sbParsed["route"].(map[string]interface{})["rules"].([]interface{}) {
		r := item.(map[string]interface{})
		if r["action"] == "reject" && r["port"] == float64(443) {
			if nets, ok := r["network"].([]interface{}); ok && len(nets) == 1 && nets[0] == "udp" {
				foundSBQUIC = true
			}
		}
	}
	if !foundSBQUIC {
		t.Errorf("expected Sing-box QUIC preset rule with port=443 and network=['udp'], got route=%+v", sbParsed["route"])
	}
	validateWithRealSingboxBinary(t, "All9Presets_SingBox", sbJSON)
}
