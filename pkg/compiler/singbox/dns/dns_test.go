package dns

import "testing"

func TestParseHostPort(t *testing.T) {
	if host, port := ParseHostPort("[2001:4860:4860::8888]:5353", 53); host != "2001:4860:4860::8888" || port != 5353 {
		t.Fatalf("ParseHostPort IPv6 failed: host=%q port=%d", host, port)
	}
	if host, port := ParseHostPort("dns.example.com:8443", 443); host != "dns.example.com" || port != 8443 {
		t.Fatalf("unexpected DNS host/port: host=%q port=%d", host, port)
	}
}
