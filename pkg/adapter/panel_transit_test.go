package adapter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompileOutboundTransitConfig(t *testing.T) {
	coreName, _, runArgs, cfgJSON, err := CompileOutboundTransitConfig(TransitTestRequest{
		Protocol:       "vless",
		Settings:       map[string]any{"address": "1.2.3.4", "port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
		StreamSettings: map[string]any{"security": "reality", "sni": "example.com", "realitySettings": map[string]any{"publicKey": "pk", "shortId": "ab"}},
		Core:           "xray",
	}, 21080, t.TempDir())
	if err != nil {
		t.Fatalf("CompileOutboundTransitConfig(xray) failed: %v", err)
	}
	if coreName != "Xray" || len(runArgs) != 2 || runArgs[1] != "-config" {
		t.Fatalf("unexpected xray launch metadata: core=%s args=%v", coreName, runArgs)
	}
	var xrCfg map[string]any
	if err := json.Unmarshal([]byte(cfgJSON), &xrCfg); err != nil {
		t.Fatalf("invalid compiled xray json: %v", err)
	}
	inbounds := xrCfg["inbounds"].([]any)
	if inbounds[0].(map[string]any)["protocol"] != "http" {
		t.Fatalf("expected HTTP inbound in transit xray config: %+v", inbounds[0])
	}

	coreNameSB, _, runArgsSB, cfgJSONSB, err := CompileOutboundTransitConfig(TransitTestRequest{
		Protocol:       "hysteria2",
		Settings:       map[string]any{"server": "1.2.3.4", "port": 8443, "password": "pw"},
		StreamSettings: map[string]any{"sni": "hy.example.com"},
		Core:           "sing-box",
	}, 21081, t.TempDir())
	if err != nil {
		t.Fatalf("CompileOutboundTransitConfig(sing-box) failed: %v", err)
	}
	if coreNameSB != "Sing-box" || len(runArgsSB) != 2 || runArgsSB[1] != "-c" {
		t.Fatalf("unexpected sing-box launch metadata: core=%s args=%v", coreNameSB, runArgsSB)
	}
	var sbCfg map[string]any
	if err := json.Unmarshal([]byte(cfgJSONSB), &sbCfg); err != nil {
		t.Fatalf("invalid compiled sing-box json: %v", err)
	}
	sbIn := sbCfg["inbounds"].([]any)
	if sbIn[0].(map[string]any)["type"] != "http" {
		t.Fatalf("expected HTTP inbound in transit sing-box config: %+v", sbIn[0])
	}
}

func TestCompileOutboundTransitConfig_Hysteria2AndLeafCertPins(t *testing.T) {
	hexPin := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	hySettings := map[string]any{"server": "203.0.113.10", "port": 443, "password": "secret"}
	hyStream := map[string]any{
		"security":    "tls",
		"tlsSettings": map[string]any{"serverName": "hy2.test.invalid", "pinnedPeerCertSha256": hexPin},
	}

	// 1. Explicit hysteria2 engine compiles native Hysteria 2 client config when usable binary path exists
	tmpDir := t.TempDir()
	realHyBin := filepath.Join(tmpDir, "hysteria-bin")
	if err := os.WriteFile(realHyBin, make([]byte, 2048), 0o755); err != nil {
		t.Fatalf("write fake hysteria bin: %v", err)
	}
	coreHy, binHy, argsHy, cfgHy, err := CompileOutboundTransitConfig(TransitTestRequest{
		Protocol:        "hysteria2",
		Settings:        hySettings,
		StreamSettings:  hyStream,
		Core:            "hysteria2",
		XrayBinPath:     "/nonexistent/xray",
		SingboxBinPath:  "/nonexistent/sing-box",
		HysteriaBinPath: realHyBin,
	}, 21082, t.TempDir())
	if err != nil {
		t.Fatalf("CompileOutboundTransitConfig(hysteria2) failed: %v", err)
	}
	if coreHy != "Hysteria 2" || binHy != realHyBin || len(argsHy) != 3 || argsHy[0] != "client" || argsHy[2] != "-c" {
		t.Fatalf("unexpected hysteria2 launch metadata: core=%q bin=%q args=%v", coreHy, binHy, argsHy)
	}
	var hyParsed map[string]any
	if err := json.Unmarshal([]byte(cfgHy), &hyParsed); err != nil {
		t.Fatalf("invalid hysteria2 json: %v", err)
	}
	httpIn, _ := hyParsed["http"].(map[string]any)
	tlsObj, _ := hyParsed["tls"].(map[string]any)
	if httpIn["listen"] != "127.0.0.1:21082" || tlsObj["pinSHA256"] != hexPin || tlsObj["insecure"] != true {
		t.Fatalf("unexpected hysteria2 compiled config: http=%+v tls=%+v", httpIn, tlsObj)
	}

	// 1b. BuildCanonicalDBOutboundFromFlat preserves allowInsecure alongside pinnedPeerCertSha256,
	// and IngestPanelOutbound prioritizes allowInsecure over a stale insecure=false alias.
	stPin, ssPin, profPin, err := BuildCanonicalDBOutboundFromFlat("hysteria2", map[string]any{
		"tag":                  "hy2-pin-insec",
		"host":                 "203.0.113.10",
		"port":                 443,
		"password":             "secret",
		"sni":                  "hy2.test.invalid",
		"pinnedPeerCertSha256": hexPin,
		"allowInsecure":        true,
		"insecure":             false,
	}, nil, nil)
	if err != nil {
		t.Fatalf("BuildCanonicalDBOutboundFromFlat failed: %v", err)
	}
	tsPin, _ := ssPin["tlsSettings"].(map[string]any)
	if tsPin["pinnedPeerCertSha256"] != hexPin || tsPin["allowInsecure"] != true || !profPin.Insecure {
		t.Fatalf("expected both pinnedPeerCertSha256 and allowInsecure preserved, st=%+v ss=%+v prof=%+v", stPin, ssPin, profPin)
	}

	// 2. Auto/missing hysteria2 binary with 64-hex leaf cert pin routes to Xray (NOT Sing-box!)
	stubHyBin := filepath.Join(tmpDir, "hysteria-stub.exe")
	if err := os.WriteFile(stubHyBin, []byte("stub"), 0o644); err != nil {
		t.Fatalf("write stub hysteria bin: %v", err)
	}
	coreAuto, _, argsAuto, cfgAuto, err := CompileOutboundTransitConfig(TransitTestRequest{
		Protocol:        "hysteria2",
		Settings:        hySettings,
		StreamSettings:  hyStream,
		Core:            "auto",
		XrayBinPath:     "/nonexistent/xray",
		SingboxBinPath:  "/nonexistent/sing-box",
		HysteriaBinPath: stubHyBin,
	}, 21083, t.TempDir())
	if err != nil {
		t.Fatalf("CompileOutboundTransitConfig(auto with hex pin) failed: %v", err)
	}
	if coreAuto != "Xray" || len(argsAuto) != 2 || argsAuto[1] != "-config" {
		t.Fatalf("expected Xray fallback for hex leaf pin without usable hysteria binary, got %q args=%v", coreAuto, argsAuto)
	}
	if !strings.Contains(cfgAuto, hexPin) {
		t.Fatalf("expected Xray compiled config to preserve pinnedPeerCertSha256 %q, got:\n%s", hexPin, cfgAuto)
	}

	// 3. Explicit Sing-box must NOT inject hex leaf-cert SHA-256 into certificate_public_key_sha256
	coreSB, _, _, cfgSB, err := CompileOutboundTransitConfig(TransitTestRequest{
		Protocol:       "hysteria2",
		Settings:       hySettings,
		StreamSettings: hyStream,
		Core:           "sing-box",
	}, 21084, t.TempDir())
	if err != nil {
		t.Fatalf("CompileOutboundTransitConfig(sing-box hex pin) failed: %v", err)
	}
	if coreSB != "Sing-box" {
		t.Fatalf("expected Sing-box core, got %q", coreSB)
	}
	if strings.Contains(cfgSB, "certificate_public_key_sha256") || strings.Contains(cfgSB, hexPin) {
		t.Fatalf("Sing-box config must not stuff hex leaf-cert hash into certificate_public_key_sha256:\n%s", cfgSB)
	}

	// 4. VLESS TLS with hex leaf-cert pin in auto mode selects Xray
	coreVless, _, _, _, err := CompileOutboundTransitConfig(TransitTestRequest{
		Protocol:       "vless",
		Settings:       map[string]any{"address": "203.0.113.20", "port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
		StreamSettings: hyStream,
		Core:           "auto",
	}, 21085, t.TempDir())
	if err != nil || coreVless != "Xray" {
		t.Fatalf("expected Xray for VLESS TLS with hex leaf pin, got core=%q err=%v", coreVless, err)
	}
}
