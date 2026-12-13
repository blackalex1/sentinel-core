package mihomo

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
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildClientShare_VLESSRealityAndHTTPUpgrade(t *testing.T) {
	req := ClientShareRequest{
		Host: "example.com",
		Inbound: map[string]any{
			"protocol": "vless",
			"port":     443,
			"remark":   "Rel",
			"settings": `{"clients":[{"email":"alice","flow":"xtls-rprx-vision"}]}`,
			"stream_settings": `{
				"network":"tcp",
				"security":"reality",
				"realitySettings":{"publicKey":"pk123","serverNames":["google.com"],"shortIds":["ab12"],"fingerprint":"chrome","spiderX":"/"}
			}`,
		},
		Client: map[string]any{"email": "alice", "client_uuid_or_pwd": "uuid-1"},
	}
	res, err := BuildClientShare(req)
	if err != nil {
		t.Fatalf("BuildClientShare failed: %v", err)
	}
	if len(res.Links) != 1 || !strings.Contains(res.Links[0], "vless://uuid-1@example.com:443") || !strings.Contains(res.Links[0], "pbk=pk123") {
		t.Fatalf("unexpected VLESS link: %+v", res.Links)
	}
	if res.MihomoProxy["type"] != "vless" || res.MihomoProxy["servername"] != "google.com" {
		t.Fatalf("unexpected Mihomo VLESS proxy: %+v", res.MihomoProxy)
	}
	if !strings.Contains(res.MihomoYAML, "proxies:") || !strings.Contains(res.MihomoYAML, "public-key: pk123") {
		t.Fatalf("unexpected Mihomo YAML:\n%s", res.MihomoYAML)
	}
}

func TestBuildClientShare_Hysteria2CertPinAndYAML(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "cert.pem")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hy2.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)

	rawReq := []byte(`{
		"host": "203.0.113.14",
		"hysteriaCertPath": ` + mustJSON(certPath) + `,
		"inbound": {
			"protocol": "hysteria2",
			"port": 60000,
			"remark": "Germany",
			"settings": "{}",
			"stream_settings": {"hysteria": {"obfsPassword": "obfs_secret_123", "hop": "60000-60999", "sni": "google.com"}}
		},
		"client": {"client_uuid_or_pwd": "Jp56b19rOEhA70Yb", "email": "my_mihomo"}
	}`)
	req, err := DecodeClientShareRequest(rawReq)
	if err != nil {
		t.Fatalf("DecodeClientShareRequest failed: %v", err)
	}
	res, err := BuildClientShare(*req)
	if err != nil {
		t.Fatalf("BuildClientShare failed: %v", err)
	}
	if len(res.Links) != 1 || !strings.Contains(res.Links[0], "pinSHA256=") {
		t.Fatalf("expected pinned cert hash in hy2 link, got %+v", res.Links)
	}
	if res.MihomoProxy["password"] != "my_mihomo:Jp56b19rOEhA70Yb" || res.MihomoProxy["obfs"] != "salamander" {
		t.Fatalf("unexpected Mihomo hy2 proxy: %+v", res.MihomoProxy)
	}
	if res.MihomoProxy["ca-sha256"] == "" || !strings.Contains(res.MihomoYAML, "60000-60999") {
		t.Fatalf("missing ca-sha256 or hop in Mihomo output: %+v\n%s", res.MihomoProxy, res.MihomoYAML)
	}
}

func TestBuildClientShare_SingboxExtrasAndMixedWireGuard(t *testing.T) {
	protocols := []struct {
		proto    string
		settings map[string]any
		wantPref string
	}{
		{"tuic", map[string]any{"congestionControl": "bbr", "tls": map[string]any{"serverName": "t.example.com"}}, "tuic://"},
		{"shadowtls", map[string]any{"version": 3, "handshakeServer": "cdn.example.com"}, "shadowtls://"},
		{"anytls", map[string]any{"tls": map[string]any{"serverName": "a.example.com"}}, "anytls://"},
		{"naive", map[string]any{"quic": true}, "naive+quic://"},
		{"hysteria1", map[string]any{"upMbps": "50", "downMbps": "100"}, "hysteria://"},
		{"mixed", map[string]any{}, "socks5://"},
		{"wireguard", map[string]any{"publicKey": "srvpub", "mtu": 1420}, "wireguard://"},
	}

	for _, tc := range protocols {
		t.Run(tc.proto, func(t *testing.T) {
			res, err := BuildClientShare(ClientShareRequest{
				Host: "2001:db8::1",
				Inbound: map[string]any{
					"protocol": tc.proto,
					"port":     443,
					"remark":   "R",
					"settings": tc.settings,
				},
				Client: map[string]any{"email": "u1", "client_uuid_or_pwd": "secret"},
			})
			if err != nil {
				t.Fatalf("BuildClientShare(%s) failed: %v", tc.proto, err)
			}
			if len(res.Links) != 1 || !strings.HasPrefix(res.Links[0], tc.wantPref) {
				t.Fatalf("expected link prefix %s, got %+v", tc.wantPref, res.Links)
			}
			if tc.proto != "naive" && len(res.MihomoProxy) == 0 {
				t.Fatalf("expected non-empty MihomoProxy for %s", tc.proto)
			}
		})
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
