package hysteria_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	hyclient "github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/client"
	hyserver "github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/server"
	"github.com/blackalex1/sentinel-core/pkg/parser"
)

// Test Live Syntax & Startup validation using real Hysteria 2 binary
func TestHysteria2_Client_LiveHysteriaBinaryValidation(t *testing.T) {
	hyBin := findCoreBin("hysteria")
	if hyBin == "" {
		t.Skip("hysteria binary not found, skipping live check")
		return
	}

	rawURI := "hy2://SecretKey123@node.example.org:8443?sni=node.example.org&insecure=1&obfs=salamander&obfs-password=mypassword#LiveTestNode"
	profile, err := parser.ParseURI(rawURI)
	if err != nil {
		t.Fatalf("URI parse error: %v", err)
	}

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		LogLevel:   "debug",
		ClientInbound: &ast.ClientInboundSpec{
			Mode:      ast.InboundModeSystemProxy,
			SocksPort: 20818,
			HTTPPort:  20819,
		},
		ServerNode: profile,
	}

	comp := hyclient.NewCompiler()
	cfgJSON, _, err := comp.Compile(spec)
	if err != nil {
		t.Fatalf("failed to compile Hysteria 2 client config: %v", err)
	}

	tmpFile, err := os.CreateTemp("", "hy2-client-live-*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString(cfgJSON)
	tmpFile.Close()

	// Launch with 1 second timeout to verify config decodes without error
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, hyBin, "client", "-c", tmpFile.Name(), "--disable-update-check")
	out, _ := cmd.CombinedOutput()
	outStr := string(out)

	// If config was invalid, Hysteria would report "failed to load config" or "failed to parse config"
	if strings.Contains(outStr, "failed to load config") || strings.Contains(outStr, "failed to parse config") || strings.Contains(outStr, "invalid character") {
		t.Fatalf("Hysteria 2 failed to load client config:\nOutput:\n%s\nConfig:\n%s", outStr, cfgJSON)
	}

	t.Logf("✅ Real Hysteria 2 binary successfully parsed and validated client config")
}

// Test Live Server Config Syntax validation using real Hysteria 2 binary
func TestHysteria2_Server_LiveHysteriaBinaryValidation(t *testing.T) {
	hyBin := findCoreBin("hysteria")
	if hyBin == "" {
		t.Skip("hysteria binary not found, skipping live check")
		return
	}

	certPath, keyPath, cleanup := createTestCertAndKey(t)
	defer cleanup()

	inbound := ast.ServerInboundSpec{
		Protocol:      ast.ProtoHysteria2,
		Port:          38443,
		CertPath:      certPath,
		KeyPath:       keyPath,
		Clients: []ast.ServerInboundClient{
			{Email: "user1", Password: "MyPassword789!"},
		},
		ObfsType:      "salamander",
		ObfsPassword:  "SalamanderSecret123",
	}

	sc := hyserver.NewCompiler()
	serverJSON, err := sc.CompileServer(inbound, 0, "debug")
	if err != nil {
		t.Fatalf("failed to compile Hysteria 2 server config: %v", err)
	}

	tmpFile, err := os.CreateTemp("", "hy2-server-live-*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString(serverJSON)
	tmpFile.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, hyBin, "server", "-c", tmpFile.Name(), "--disable-update-check")
	out, _ := cmd.CombinedOutput()
	outStr := string(out)

	if strings.Contains(outStr, "failed to load config") || strings.Contains(outStr, "failed to parse config") || strings.Contains(outStr, "invalid character") {
		t.Fatalf("Hysteria 2 failed to load server config:\nOutput:\n%s\nConfig:\n%s", outStr, serverJSON)
	}

	t.Logf("✅ Real Hysteria 2 binary successfully parsed and validated server config")
}

// Test Live Handshake with Self-Signed Cert + pinSHA256 (Insecure=false in AST) using real Hysteria 2 binary
func TestHysteria2_Client_LiveSelfSignedPinnedCertHandshake(t *testing.T) {
	hyBin := findCoreBin("hysteria")
	if hyBin == "" {
		t.Skip("hysteria binary not found, skipping live handshake check")
		return
	}

	certPath, keyPath, cleanup := createTestCertAndKey(t)
	defer cleanup()

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read test cert: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("decode test cert PEM failed")
	}
	sum := sha256.Sum256(block.Bytes)
	pinHex := hex.EncodeToString(sum[:])

	// Pick free UDP port for server and TCP ports for trafficStats + client HTTP proxy
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve udp addr: %v", err)
	}
	udpLn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	hyPort := udpLn.LocalAddr().(*net.UDPAddr).Port
	_ = udpLn.Close()

	pickTCPPort := func() int {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("listen tcp: %v", lErr)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	adminPort := pickTCPPort()
	httpPort := pickTCPPort()

	sc := hyserver.NewCompiler()
	serverJSON, err := sc.CompileServer(ast.ServerInboundSpec{
		Protocol:      ast.ProtoHysteria2,
		ListenAddress: "127.0.0.1",
		Port:          hyPort,
		CertPath:      certPath,
		KeyPath:       keyPath,
		Clients: []ast.ServerInboundClient{
			{Email: "user1", Password: "PinTestPassword123"},
		},
	}, 0, "info")
	if err != nil {
		t.Fatalf("CompileServer failed: %v", err)
	}
	// Replace random admin port with free ephemeral port
	var srvMap map[string]interface{}
	if err := json.Unmarshal([]byte(serverJSON), &srvMap); err != nil {
		t.Fatalf("unmarshal server JSON: %v", err)
	}
	srvMap["trafficStats"] = map[string]interface{}{"listen": fmt.Sprintf("127.0.0.1:%d", adminPort)}
	srvBytes, _ := json.MarshalIndent(srvMap, "", "  ")

	srvFile, err := os.CreateTemp("", "hy2-srv-pin-*.json")
	if err != nil {
		t.Fatalf("create server config: %v", err)
	}
	defer os.Remove(srvFile.Name())
	_, _ = srvFile.Write(srvBytes)
	_ = srvFile.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srvCmd := exec.CommandContext(ctx, hyBin, "server", "-c", srvFile.Name(), "--disable-update-check")
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start hysteria server: %v", err)
	}
	defer func() {
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Kill()
		}
		_, _ = srvCmd.Process.Wait()
	}()
	time.Sleep(300 * time.Millisecond)

	// Compile client config with PinnedPeerCertSha256 set and Insecure=false
	comp := hyclient.NewCompiler()
	cliJSON, _, err := comp.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		LogLevel:   "info",
		ClientInbound: &ast.ClientInboundSpec{
			Mode:          ast.InboundModeSystemProxy,
			ListenAddress: "127.0.0.1",
			HTTPPort:      httpPort,
		},
		ServerNode: &ast.ServerProfile{
			Protocol:             ast.ProtoHysteria2,
			Address:              "127.0.0.1",
			Port:                 hyPort,
			Username:             "user1",
			Password:             "PinTestPassword123",
			SNI:                  "mock.sentinel.internal",
			Insecure:             false,
			PinnedPeerCertSha256: pinHex,
		},
	})
	if err != nil {
		t.Fatalf("compile client config: %v", err)
	}

	cliFile, err := os.CreateTemp("", "hy2-cli-pin-*.json")
	if err != nil {
		t.Fatalf("create client config: %v", err)
	}
	defer os.Remove(cliFile.Name())
	_, _ = cliFile.WriteString(cliJSON)
	_ = cliFile.Close()

	cliCmd := exec.CommandContext(ctx, hyBin, "client", "-c", cliFile.Name(), "--disable-update-check")
	outPipe, _ := cliCmd.StdoutPipe()
	cliCmd.Stderr = cliCmd.Stdout
	if err := cliCmd.Start(); err != nil {
		t.Fatalf("start hysteria client: %v", err)
	}
	defer func() {
		if cliCmd.Process != nil {
			_ = cliCmd.Process.Kill()
		}
		_, _ = cliCmd.Process.Wait()
	}()

	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort), 100*time.Millisecond)
		if dErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		buf := make([]byte, 4096)
		n, _ := outPipe.Read(buf)
		t.Fatalf("Hysteria 2 client failed to connect with self-signed cert + pinSHA256:\nOutput:\n%s\nClient config:\n%s", string(buf[:n]), cliJSON)
	}
}
