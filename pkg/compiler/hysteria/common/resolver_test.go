package common

import (
	"reflect"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestBuildResolver_SchemesAndPriority(t *testing.T) {
	// Default nil DNS spec falls back to https://8.8.8.8/dns-query with google SNI.
	def := BuildResolver(nil)
	if def["type"] != "https" {
		t.Fatalf("expected default type=https, got %v", def["type"])
	}
	httpsMap := def["https"].(map[string]interface{})
	if httpsMap["addr"] != "8.8.8.8:443" || httpsMap["sni"] != "dns.google" {
		t.Errorf("unexpected default https config: %+v", httpsMap)
	}

	// DirectServer overrides RemoteServer and Servers.
	spec := &ast.DNSSpec{
		DirectServer: "https://cloudflare-dns.com/dns-query",
		RemoteServer: "tls://dns.quad9.net",
		Servers:      []string{"tcp://8.8.4.4"},
	}
	cf := BuildResolver(spec)
	cfMap := cf["https"].(map[string]interface{})
	if cfMap["addr"] != "1.1.1.1:443" || cfMap["sni"] != "cloudflare-dns.com" {
		t.Errorf("expected DirectServer DoH cloudflare override, got %+v", cfMap)
	}

	// Custom DoH with IPv6 literal and no port gets :443 joined cleanly.
	ipv6DoH := BuildResolver(&ast.DNSSpec{RemoteServer: "https://[2606:4700:4700::1111]/dns-query"})
	if ipv6DoH["https"].(map[string]interface{})["addr"] != "[2606:4700:4700::1111]:443" {
		t.Errorf("unexpected IPv6 DoH addr: %+v", ipv6DoH)
	}

	// DoT domain attaches port 853 and SNI, whereas DoT IP skips SNI.
	dotDomain := BuildResolver(&ast.DNSSpec{RemoteServer: "tls://dns.quad9.net"})
	dotMap := dotDomain["tls"].(map[string]interface{})
	if dotDomain["type"] != "tls" || dotMap["addr"] != "dns.quad9.net:853" || dotMap["sni"] != "dns.quad9.net" {
		t.Errorf("unexpected DoT domain config: %+v", dotDomain)
	}
	dotIP := BuildResolver(&ast.DNSSpec{Servers: []string{"tls://1.1.1.1:853"}})
	dotIPMap := dotIP["tls"].(map[string]interface{})
	if _, hasSNI := dotIPMap["sni"]; hasSNI {
		t.Errorf("did not expect sni for bare DoT IP: %+v", dotIPMap)
	}

	// TCP & UDP schemes attach port 53 when omitted.
	tcpRes := BuildResolver(&ast.DNSSpec{DirectServer: "tcp://8.8.8.8"})
	if tcpRes["type"] != "tcp" || tcpRes["tcp"].(map[string]interface{})["addr"] != "8.8.8.8:53" {
		t.Errorf("unexpected TCP resolver: %+v", tcpRes)
	}
	udpRes := BuildResolver(&ast.DNSSpec{Servers: []string{"9.9.9.9"}})
	if udpRes["type"] != "udp" || udpRes["udp"].(map[string]interface{})["addr"] != "9.9.9.9:53" {
		t.Errorf("unexpected UDP resolver: %+v", udpRes)
	}
}

func TestMapHelpers(t *testing.T) {
	m := map[string]interface{}{
		"empty":   "   ",
		"host":    " example.com ",
		"flagOn":  true,
		"flagBad": "true",
		"nInt":    42,
		"nInt64":  int64(77),
		"nFloat":  19.8,
		"nStr":    " 123 ",
		"nBad":    "abc",
	}

	if got := MapStr(m, "missing", "empty", "host"); got != "example.com" {
		t.Errorf("MapStr expected 'example.com', got %q", got)
	}
	if !MapBool(m, "flagOn") || MapBool(m, "flagBad") || MapBool(m, "missing") {
		t.Errorf("MapBool returned unexpected result")
	}
	if MapInt(m, "nInt") != 42 || MapInt(m, "nInt64") != 77 || MapInt(m, "nFloat") != 19 || MapInt(m, "nStr") != 123 || MapInt(m, "nBad") != 0 {
		t.Errorf("MapInt returned unexpected results")
	}

	bwCases := []struct {
		in   interface{}
		want string
	}{
		{nil, ""},
		{100, "100 mbps"},
		{int64(250), "250 mbps"},
		{50.0, "50 mbps"},
		{"75", "75 mbps"},
		{" 120 gbps ", "120 gbps"},
		{"0", ""},
		{-10, ""},
	}
	for _, tc := range bwCases {
		if got := MapBandwidthStr(tc.in); got != tc.want {
			t.Errorf("MapBandwidthStr(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if got := MapStrSlice([]string{" a ", "", "b"}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("MapStrSlice([]string) = %v", got)
	}
	if got := MapStrSlice([]interface{}{" x ", "  ", 42}); !reflect.DeepEqual(got, []string{"x", "42"}) {
		t.Errorf("MapStrSlice([]interface{}) = %v", got)
	}
}
