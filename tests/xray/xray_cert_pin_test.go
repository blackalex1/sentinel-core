package xray_test

import (
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
)

func TestXray_PinnedPeerCertSha256_AutoExtractionAndValidation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	pemPin, err := diagnostics.CertPinSHA256FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("CertPinSHA256FromPEM failed: %v", err)
	}

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatalf("SplitHostPort failed: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi failed: %v", err)
	}

	netPin := diagnostics.FetchTLSCertPinSHA256(host, port, "panel-sni.example.com", 2*time.Second)
	if !netPin.Success {
		t.Fatalf("FetchTLSCertPinSHA256 failed: %s", netPin.Error)
	}
	if netPin.PinSHA256 != pemPin {
		t.Fatalf("PEM vs TLS pin mismatch: %q vs %q", pemPin, netPin.PinSHA256)
	}

	for _, proto := range []string{ast.ProtoVLESS, ast.ProtoTrojan, ast.ProtoVMess, ast.ProtoHysteria2} {
		t.Run(proto, func(t *testing.T) {
			profile := &ast.ServerProfile{
				Name:                 "pinned-" + proto,
				Protocol:             proto,
				Address:              "203.0.113.50",
				Port:                 443,
				UUID:                 "b9f3857a-ce20-4e1e-b5e0-6f3d141fa2b2",
				Password:             "secret-pass-123",
				Transport:            ast.TransportTCP,
				Security:             ast.SecurityTLS,
				SNI:                  "panel-sni.example.com",
				Fingerprint:          "chrome",
				Insecure:             true,
				PinnedPeerCertSha256: netPin.PinSHA256,
			}
			spec := buildClientTestSpec(profile)
			res, err := builder.BuildClientConfig(spec)
			if err != nil {
				t.Fatalf("BuildClientConfig(%s) failed: %v", proto, err)
			}

			if strings.Contains(res.ConfigJSON, `"allowInsecure"`) {
				t.Fatalf("Xray 26+ config for %s must not contain removed allowInsecure:\n%s", proto, res.ConfigJSON)
			}

			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(res.ConfigJSON), &parsed); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}
			outbounds := parsed["outbounds"].([]interface{})
			primary := outbounds[0].(map[string]interface{})
			stream := primary["streamSettings"].(map[string]interface{})
			tlsSettings := stream["tlsSettings"].(map[string]interface{})
			if gotPin, _ := tlsSettings["pinnedPeerCertSha256"].(string); gotPin != netPin.PinSHA256 {
				t.Fatalf("expected pinnedPeerCertSha256=%q, got %q", netPin.PinSHA256, gotPin)
			}

			runXraySyntaxCheck(t, "PinnedCertSHA256-"+proto, res.ConfigJSON)
		})
	}
}
