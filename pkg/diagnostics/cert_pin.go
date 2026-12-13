package diagnostics

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// CertPinResult represents the outcome of extracting a leaf TLS certificate SHA-256 pin
// and its base64-encoded SubjectPublicKeyInfo (SPKI) SHA-256 hash for Sing-box.
type CertPinResult struct {
	Success    bool   `json:"success"`
	PinSHA256  string `json:"pinSha256,omitempty"`
	SPKISha256 string `json:"spkiSha256,omitempty"`
	Subject    string `json:"subject,omitempty"`
	Error      string `json:"error,omitempty"`
}

// CertPinSHA256FromDER validates an X.509 DER-encoded certificate and returns its
// lowercase 64-character hexadecimal SHA-256 fingerprint, matching Xray's pinnedPeerCertSha256.
func CertPinSHA256FromDER(derBytes []byte) (string, error) {
	if len(derBytes) == 0 {
		return "", errors.New("certificate DER bytes cannot be empty")
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return "", fmt.Errorf("invalid X.509 certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// CertPinSHA256FromPEM parses the first leaf CERTIFICATE block from PEM data and
// returns its lowercase 64-character hexadecimal SHA-256 fingerprint.
func CertPinSHA256FromPEM(pemBytes []byte) (string, error) {
	der, err := firstCertDERFromPEM(pemBytes)
	if err != nil {
		return "", err
	}
	return CertPinSHA256FromDER(der)
}

// CertSPKISha256Base64FromDER computes Sing-box's base64-encoded SHA-256 SubjectPublicKeyInfo hash.
func CertSPKISha256Base64FromDER(derBytes []byte) (string, error) {
	if len(derBytes) == 0 {
		return "", errors.New("certificate DER bytes cannot be empty")
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return "", fmt.Errorf("invalid X.509 certificate: %w", err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// CertSPKISha256Base64FromPEM extracts Sing-box's base64-encoded SPKI SHA-256 pin from a PEM certificate.
func CertSPKISha256Base64FromPEM(pemBytes []byte) (string, error) {
	der, err := firstCertDERFromPEM(pemBytes)
	if err != nil {
		return "", err
	}
	return CertSPKISha256Base64FromDER(der)
}

func firstCertDERFromPEM(pemBytes []byte) ([]byte, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("certificate PEM data cannot be empty")
	}
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes, nil
		}
	}
	return nil, errors.New("no CERTIFICATE block found in PEM data")
}

// FetchTLSCertPinSHA256 dials a TLS endpoint and returns the leaf certificate's
// SHA-256 fingerprint (64 lowercase hex chars) for Xray pinnedPeerCertSha256 / TOFU pinning.
func FetchTLSCertPinSHA256(address string, port int, sni string, timeout time.Duration) CertPinResult {
	addr := strings.TrimSpace(address)
	if addr == "" {
		return CertPinResult{Success: false, Error: "address cannot be empty"}
	}
	if port == 0 {
		port = 443
	} else if port < 1 || port > 65535 {
		return CertPinResult{Success: false, Error: fmt.Sprintf("invalid port %d", port)}
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	serverName := strings.TrimSpace(sni)
	if serverName == "" && net.ParseIP(strings.Trim(addr, "[]")) == nil {
		serverName = addr
	}

	dialTarget := net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", dialTarget, timeout)
	if err != nil {
		return CertPinResult{Success: false, Error: err.Error()}
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return CertPinResult{Success: false, Error: err.Error()}
	}

	// InsecureSkipVerify is intentional: this helper extracts the leaf cert hash for
	// self-signed / custom-CA servers so Xray 26+ can pin via pinnedPeerCertSha256.
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		ServerName:         serverName,
	})
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.Handshake(); err != nil {
		return CertPinResult{Success: false, Error: fmt.Sprintf("tls handshake failed: %v", err)}
	}

	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return CertPinResult{Success: false, Error: "server presented no TLS certificates"}
	}

	pin, err := CertPinSHA256FromDER(certs[0].Raw)
	if err != nil {
		return CertPinResult{Success: false, Error: err.Error()}
	}
	spkiPin, _ := CertSPKISha256Base64FromDER(certs[0].Raw)

	return CertPinResult{
		Success:    true,
		PinSHA256:  pin,
		SPKISha256: spkiPin,
		Subject:    certs[0].Subject.String(),
	}
}
