package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegisterWARPAccountWithClient(t *testing.T) {
	identityB64 := base64.StdEncoding.EncodeToString([]byte{42, 99, 177})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.Header.Get("User-Agent") != "okhttp/3.12.1" {
			t.Fatalf("unexpected User-Agent: %s", r.Header.Get("User-Agent"))
		}
		var req map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode body failed: %v", err)
		}
		if req["key"] == "" || req["type"] != "Android" {
			t.Fatalf("unexpected payload: %+v", req)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"client_identity": identityB64,
			"config": map[string]interface{}{
				"interface": map[string]interface{}{
					"addresses": map[string]string{
						"v4": "172.16.0.10/32",
						"v6": "2606:4700:110::2/128",
					},
				},
				"peers": []map[string]interface{}{
					{
						"public_key": "peerPubKeyBase64==",
						"endpoint":   map[string]string{"host": "162.159.192.1:2408"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	origURL := warpRegistrationURL
	warpRegistrationURL = srv.URL
	t.Cleanup(func() { warpRegistrationURL = origURL })

	acc, err := RegisterWARPAccountWithClient(srv.Client())
	if err != nil {
		t.Fatalf("RegisterWARPAccountWithClient failed: %v", err)
	}
	if acc.PrivateKey == "" || acc.PublicKey == "" {
		t.Fatalf("expected generated keypair")
	}
	if acc.AddressV4 != "172.16.0.10/32" || acc.AddressV6 != "2606:4700:110::2/128" {
		t.Fatalf("unexpected addresses: %+v", acc)
	}
	if acc.PeerPublicKey != "peerPubKeyBase64==" || acc.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("unexpected peer info: %+v", acc)
	}
	if len(acc.Reserved) != 3 || acc.Reserved[0] != 42 || acc.Reserved[1] != 99 || acc.Reserved[2] != 177 {
		t.Fatalf("unexpected reserved bytes: %v", acc.Reserved)
	}
}

func TestCertMatchesDomain(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "wild.pem")

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key gen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "panel.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"*.example.com", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	if !CertMatchesDomain(certPath, "panel.example.com") {
		t.Fatalf("expected CN exact match")
	}
	if !CertMatchesDomain(certPath, "sub.example.com") {
		t.Fatalf("expected wildcard match for single label")
	}
	if CertMatchesDomain(certPath, "deep.sub.example.com") {
		t.Fatalf("expected RFC6125 wildcard NOT to match multi-label subdomain")
	}
	if !CertMatchesDomain(certPath, "127.0.0.1") {
		t.Fatalf("expected IP SAN match")
	}
	if CertMatchesDomain(filepath.Join(tmpDir, "missing.pem"), "localhost") {
		t.Fatalf("expected false for missing cert file")
	}
}
