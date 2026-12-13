package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"strings"
)

// CertMatchesDomain verifies whether certPath PEM certificate covers domain via CN, DNS SAN (single-label wildcard aware), or IP SAN.
func CertMatchesDomain(certPath, domain string) bool {
	cleanPath := strings.TrimSpace(certPath)
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	if cleanPath == "" || cleanDomain == "" {
		return false
	}

	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}

	if strings.ToLower(strings.TrimSpace(cert.Subject.CommonName)) == cleanDomain {
		return true
	}

	if targetIP := net.ParseIP(cleanDomain); targetIP != nil {
		for _, ip := range cert.IPAddresses {
			if ip.Equal(targetIP) {
				return true
			}
		}
	}

	for _, name := range cert.DNSNames {
		nameLower := strings.ToLower(strings.TrimSpace(name))
		if nameLower == cleanDomain {
			return true
		}
		if strings.HasPrefix(nameLower, "*.") {
			suffix := nameLower[1:]
			if strings.HasSuffix(cleanDomain, suffix) && strings.Count(cleanDomain, ".") == strings.Count(nameLower, ".") {
				return true
			}
		}
	}

	return false
}
