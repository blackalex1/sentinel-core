package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// CertRequest specifies parameters for generating or inspecting a self-signed TLS certificate.
type CertRequest struct {
	CertPath     string   `json:"certPath"`
	KeyPath      string   `json:"keyPath"`
	ServerDomain string   `json:"serverDomain,omitempty"`
	ServerIP     string   `json:"serverIp,omitempty"`
	SNIs         []string `json:"snis,omitempty"`
	ExpectedSNIs []string `json:"expectedSnis,omitempty"`
	ValidDays    int      `json:"validDays,omitempty"`
	Force        bool     `json:"force,omitempty"`
	KeyType      string   `json:"keyType,omitempty"` // "rsa" (default 2048) or "ecdsa" (P-256)
	Lang         string   `json:"lang,omitempty"`
}

// CertStatus describes X.509 certificate validity, SAN coverage, SHA-256 fingerprint, and reissue diagnostics.
type CertStatus struct {
	Success           bool     `json:"success"`
	Exists            bool     `json:"exists"`
	Valid             bool     `json:"valid"`
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	CommonName        string   `json:"common_name"`
	SANs              []string `json:"sans"`
	KeyMatches        bool     `json:"key_matches"`
	ExpiresAt         string   `json:"expires_at"`
	DaysLeft          int      `json:"days_left"`
	IsExpired         bool     `json:"is_expired"`
	NeedsReissue      bool     `json:"needs_reissue"`
	ReissueReasons    []string `json:"reissue_reasons"`
	Error             string   `json:"error,omitempty"`
}

func certLocale(lang string) i18n.Locale {
	clean := strings.TrimSpace(lang)
	if clean == "" {
		return i18n.GetLocale()
	}
	return i18n.Locale(clean)
}

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func parsePrivateKeyAny(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode private key PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported or invalid private key format")
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	if eq, ok := a.(equalKey); ok {
		return eq.Equal(b)
	}
	aDER, errA := x509.MarshalPKIXPublicKey(a)
	bDER, errB := x509.MarshalPKIXPublicKey(b)
	if errA != nil || errB != nil || len(aDER) != len(bDER) {
		return false
	}
	for i := range aDER {
		if aDER[i] != bDER[i] {
			return false
		}
	}
	return true
}

func sanCoversSNI(sans []string, sni string) bool {
	cleanSNI := strings.ToLower(strings.TrimSpace(sni))
	if cleanSNI == "" {
		return true
	}
	for _, san := range sans {
		cleanSAN := strings.ToLower(strings.TrimSpace(san))
		if cleanSAN == cleanSNI {
			return true
		}
		if strings.HasPrefix(cleanSAN, "*.") {
			suffix := cleanSAN[2:]
			if cleanSNI == suffix || strings.HasSuffix(cleanSNI, "."+suffix) {
				return true
			}
		}
	}
	return false
}

// InspectCertStatus reads certPath/keyPath and validates key matching, expiration, SHA-256 fingerprint, and SAN coverage.
func InspectCertStatus(req CertRequest) *CertStatus {
	loc := certLocale(req.Lang)
	status := &CertStatus{
		Success:        true,
		SANs:           []string{},
		ReissueReasons: []string{},
	}

	if !fileNonEmpty(req.CertPath) || !fileNonEmpty(req.KeyPath) {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_FILES_MISSING"))
		return status
	}
	status.Exists = true

	certPEM, err := os.ReadFile(req.CertPath)
	if err != nil {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_READ_CERT", err))
		return status
	}
	keyPEM, err := os.ReadFile(req.KeyPath)
	if err != nil {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_READ_KEY", err))
		return status
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_INVALID_PEM"))
		return status
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_VALIDATE", err))
		return status
	}

	sum := sha256.Sum256(cert.Raw)
	status.FingerprintSHA256 = hex.EncodeToString(sum[:])
	status.CommonName = cert.Subject.CommonName

	for _, dns := range cert.DNSNames {
		if strings.TrimSpace(dns) != "" {
			status.SANs = append(status.SANs, dns)
		}
	}
	for _, ip := range cert.IPAddresses {
		status.SANs = append(status.SANs, ip.String())
	}

	privKey, err := parsePrivateKeyAny(keyPEM)
	if err != nil {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_VALIDATE", err))
		return status
	}

	status.KeyMatches = publicKeysEqual(cert.PublicKey, privKey.Public())
	if !status.KeyMatches {
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_KEY_MISMATCH"))
	}

	expiresUTC := cert.NotAfter.UTC()
	status.ExpiresAt = expiresUTC.Format("2006-01-02 15:04:05 UTC")
	daysLeft := int(expiresUTC.Sub(time.Now().UTC()) / (24 * time.Hour))
	status.DaysLeft = daysLeft
	if daysLeft <= 0 {
		status.IsExpired = true
		status.NeedsReissue = true
		status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_EXPIRED", status.ExpiresAt))
	}

	expected := req.ExpectedSNIs
	if len(expected) == 0 && len(req.SNIs) > 0 {
		expected = req.SNIs
	}
	for _, sni := range expected {
		clean := strings.TrimSpace(sni)
		if clean == "" {
			continue
		}
		if !sanCoversSNI(status.SANs, clean) {
			status.NeedsReissue = true
			status.ReissueReasons = append(status.ReissueReasons, i18n.T(loc, "CERT_ERR_SNI_MISSING", clean))
		}
	}

	status.Valid = status.KeyMatches && !status.IsExpired && !status.NeedsReissue
	return status
}

// EnsureSelfSignedCert validates existing cert/key unless Force=true, otherwise generates an X.509 certificate
// with RSA-2048 (default) or ECDSA P-256 and SANs covering localhost, 127.0.0.1, serverDomain, serverIp, and SNIs.
func EnsureSelfSignedCert(req CertRequest) (*CertStatus, error) {
	if strings.TrimSpace(req.CertPath) == "" || strings.TrimSpace(req.KeyPath) == "" {
		return nil, fmt.Errorf("certPath and keyPath are required")
	}

	if !req.Force {
		current := InspectCertStatus(req)
		if current.Exists && !current.NeedsReissue {
			return current, nil
		}
	}

	snisMap := map[string]struct{}{}
	for _, s := range req.SNIs {
		clean := strings.TrimSpace(s)
		if clean != "" {
			snisMap[clean] = struct{}{}
		}
	}
	sortedSNIs := make([]string, 0, len(snisMap))
	for s := range snisMap {
		sortedSNIs = append(sortedSNIs, s)
	}
	sort.Strings(sortedSNIs)

	primaryCN := "localhost"
	if len(sortedSNIs) > 0 {
		primaryCN = sortedSNIs[0]
	} else if d := strings.TrimSpace(req.ServerDomain); d != "" {
		primaryCN = d
	}

	dnsSet := map[string]struct{}{"localhost": {}}
	for _, s := range sortedSNIs {
		dnsSet[s] = struct{}{}
		if strings.Contains(s, ".") && !strings.HasPrefix(s, "*.") {
			parts := strings.Split(s, ".")
			if len(parts) >= 2 {
				dnsSet["*."+strings.Join(parts[1:], ".")] = struct{}{}
			}
		}
	}
	if d := strings.TrimSpace(req.ServerDomain); d != "" {
		if ip := net.ParseIP(d); ip == nil {
			dnsSet[d] = struct{}{}
		}
	}

	dnsNames := make([]string, 0, len(dnsSet))
	for name := range dnsSet {
		if net.ParseIP(name) == nil {
			dnsNames = append(dnsNames, name)
		}
	}
	sort.Strings(dnsNames)

	ipAddrs := []net.IP{net.ParseIP("127.0.0.1")}
	for _, rawIP := range []string{req.ServerIP, req.ServerDomain} {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)); ip != nil && !ip.Equal(ipAddrs[0]) {
			ipAddrs = append(ipAddrs, ip)
		}
	}
	for _, s := range sortedSNIs {
		if ip := net.ParseIP(s); ip != nil && !ip.Equal(ipAddrs[0]) {
			ipAddrs = append(ipAddrs, ip)
		}
	}

	var privKey crypto.Signer
	var keyPEM []byte
	var err error
	if strings.EqualFold(strings.TrimSpace(req.KeyType), "ecdsa") {
		ecKey, kErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kErr != nil {
			return nil, fmt.Errorf("failed to generate ECDSA key: %w", kErr)
		}
		privKey = ecKey
		der, mErr := x509.MarshalECPrivateKey(ecKey)
		if mErr != nil {
			return nil, fmt.Errorf("failed to marshal ECDSA key: %w", mErr)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	} else {
		rsaKey, kErr := rsa.GenerateKey(rand.Reader, 2048)
		if kErr != nil {
			return nil, fmt.Errorf("failed to generate RSA key: %w", kErr)
		}
		privKey = rsaKey
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	validDays := req.ValidDays
	if validDays <= 0 {
		validDays = 3650
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: primaryCN,
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, privKey.Public(), privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create X.509 certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	if err := os.MkdirAll(filepath.Dir(req.CertPath), 0o755); err != nil {
		return nil, fmt.Errorf("failed to create certificate directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(req.KeyPath), 0o755); err != nil {
		return nil, fmt.Errorf("failed to create key directory: %w", err)
	}
	if err := os.WriteFile(req.KeyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("failed to write private key: %w", err)
	}
	if err := os.WriteFile(req.CertPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("failed to write certificate: %w", err)
	}

	return InspectCertStatus(req), nil
}
