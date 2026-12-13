package parser

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestParseAndGenerate_SingboxExtrasRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		uri  string
		want string
	}{
		{
			name: "tuic",
			uri:  "tuic://11111111-1111-1111-1111-111111111111:secret@example.com:8443?congestion_control=bbr&udp_relay_mode=native&sni=example.com&alpn=h3&allow_insecure=1&zero_rtt=1#TUIC-Test",
			want: ast.ProtoTUIC,
		},
		{
			name: "shadowtls",
			uri:  "shadowtls://stls-pass@example.com:443?v=3&sni=cdn.example.com#ShadowTLS-Test",
			want: ast.ProtoShadowTLS,
		},
		{
			name: "anytls",
			uri:  "anytls://any-pass@example.com:8443/?sni=any.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome&insecure=1#AnyTLS-Test",
			want: ast.ProtoAnyTLS,
		},
		{
			name: "naive-https",
			uri:  "naive+https://user1:pass1@example.com:443?sni=naive.example.com#NaiveHTTPS",
			want: ast.ProtoNaive,
		},
		{
			name: "naive-quic",
			uri:  "naive+quic://user1:pass1@[2001:db8::1]:443?sni=naive.example.com#NaiveQUIC",
			want: ast.ProtoNaive,
		},
		{
			name: "hysteria1",
			uri:  "hysteria://example.com:36712?protocol=udp&auth=hy1pass&peer=hy1.example.com&insecure=1&obfs=xplus&obfsParam=xp1&upmbps=50&downmbps=100#Hy1-Test",
			want: ast.ProtoHysteria1,
		},
		{
			name: "socks5",
			uri:  "socks5://alice:secret@1.2.3.4:1080#Socks-Test",
			want: ast.ProtoSocks,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prof, err := ParseURI(tc.uri)
			if err != nil {
				t.Fatalf("ParseURI(%q) failed: %v", tc.uri, err)
			}
			if prof.Protocol != tc.want {
				t.Fatalf("expected protocol %s, got %s", tc.want, prof.Protocol)
			}
			outURI, err := GenerateURI(prof)
			if err != nil {
				t.Fatalf("GenerateURI failed: %v", err)
			}
			prof2, err := ParseURI(outURI)
			if err != nil {
				t.Fatalf("round-trip ParseURI(%q) failed: %v", outURI, err)
			}
			if prof2.Address != prof.Address || prof2.Port != prof.Port || prof2.Protocol != prof.Protocol {
				t.Fatalf("round-trip mismatch: %+v vs %+v", prof, prof2)
			}
		})
	}
}
