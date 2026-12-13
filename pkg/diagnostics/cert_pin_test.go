package diagnostics

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCertPinSHA256_FromDERAndPEM(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	leaf := srv.Certificate()
	sum := sha256.Sum256(leaf.Raw)
	want := hex.EncodeToString(sum[:])

	gotDER, err := CertPinSHA256FromDER(leaf.Raw)
	if err != nil {
		t.Fatalf("CertPinSHA256FromDER failed: %v", err)
	}
	if gotDER != want {
		t.Fatalf("DER pin mismatch: got %q, want %q", gotDER, want)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	gotPEM, err := CertPinSHA256FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("CertPinSHA256FromPEM failed: %v", err)
	}
	if gotPEM != want {
		t.Fatalf("PEM pin mismatch: got %q, want %q", gotPEM, want)
	}

	if _, err := CertPinSHA256FromDER(nil); err == nil {
		t.Errorf("expected error for empty DER bytes")
	}
	if _, err := CertPinSHA256FromDER([]byte("not-a-cert")); err == nil {
		t.Errorf("expected error for invalid DER bytes")
	}
	if _, err := CertPinSHA256FromPEM([]byte("not-a-pem")); err == nil {
		t.Errorf("expected error for invalid PEM")
	}
}

func TestFetchTLSCertPinSHA256(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	leaf := srv.Certificate()
	sum := sha256.Sum256(leaf.Raw)
	want := hex.EncodeToString(sum[:])
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	wantSPKI := base64.StdEncoding.EncodeToString(spkiSum[:])

	hostPort := strings.TrimPrefix(srv.URL, "https://")
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("SplitHostPort(%q) failed: %v", hostPort, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q) failed: %v", portStr, err)
	}

	res := FetchTLSCertPinSHA256(host, port, "example.com", 2*time.Second)
	if !res.Success {
		t.Fatalf("expected FetchTLSCertPinSHA256 to succeed, got error: %s", res.Error)
	}
	if res.PinSHA256 != want {
		t.Fatalf("pin mismatch: got %q, want %q", res.PinSHA256, want)
	}
	if res.SPKISha256 != wantSPKI {
		t.Fatalf("spkiSha256 mismatch: got %q, want %q", res.SPKISha256, wantSPKI)
	}
	if len(res.PinSHA256) != 64 {
		t.Errorf("expected 64-char hex pin, got %d chars", len(res.PinSHA256))
	}

	if badAddr := FetchTLSCertPinSHA256("", 443, "", time.Second); badAddr.Success {
		t.Errorf("expected failure for empty address")
	}
	if badPort := FetchTLSCertPinSHA256("127.0.0.1", 70000, "", time.Second); badPort.Success {
		t.Errorf("expected failure for invalid port")
	}
}
