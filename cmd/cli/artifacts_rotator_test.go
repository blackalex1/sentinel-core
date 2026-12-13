package main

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
	"testing"
	"time"
)

func TestCLI_GeoStatus_CertMatches_And_ValidateRouting(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "test.pem")
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key gen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "panel.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"panel.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("cert create: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("cert write: %v", err)
	}

	os.Args = []string{"sentinel-core", "cert-matches", "--cert", certPath, "--domain", "panel.test"}
	outCert := captureOutput(func() { main() })
	var certRes map[string]bool
	if err := json.Unmarshal([]byte(outCert), &certRes); err != nil || !certRes["matches"] {
		t.Fatalf("expected cert-matches true, got %q (%v)", outCert, err)
	}

	os.Args = []string{"sentinel-core", "geo-status", "--bin-dir", tmpDir}
	outGeo := captureOutput(func() { main() })
	if outGeo == "" || outGeo[0] != '{' {
		t.Fatalf("expected JSON from geo-status, got %q", outGeo)
	}

	os.Args = []string{"sentinel-core", "panel-validate-routing"}
	var validOut map[string]any
	code, outRoute := runWithExitCapture(func() {
		mockStdin(`{"outbound_tag":"direct","domains":["Example.COM","example.com"]}`, func() {
			main()
		})
	})
	if code != 0 {
		t.Fatalf("expected exit 0 from panel-validate-routing, got %d (%s)", code, outRoute)
	}
	if err := json.Unmarshal([]byte(outRoute), &validOut); err != nil || validOut["valid"] != true {
		t.Fatalf("expected valid=true from panel-validate-routing, got %q (%v)", outRoute, err)
	}

	os.Args = []string{"sentinel-core", "rotator"}
	outRot := captureOutput(func() { main() })
	var rotRes map[string]any
	if err := json.Unmarshal([]byte(outRot), &rotRes); err != nil || rotRes["success"] != true {
		t.Fatalf("expected JSON status from rotator, got %q (%v)", outRot, err)
	}
}
