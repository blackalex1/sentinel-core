package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

var exitFunc = os.Exit

// Version can be set at compile time via -ldflags="-X main.Version=1.0.0"
var Version = "0.0.30-beta"

func applyGlobalCLILocaleFlags(args []string) []string {
	if len(args) <= 1 {
		return args
	}
	rest := make([]string, 0, len(args))
	rest = append(rest, args[0])
	var pendingLang, pendingLocalesDir string
	i := 1
	for i < len(args) {
		tok := args[i]
		if !strings.HasPrefix(tok, "-") {
			rest = append(rest, args[i:]...)
			break
		}
		if tok == "--lang" && i+1 < len(args) {
			pendingLang = args[i+1]
			i += 2
			continue
		}
		if strings.HasPrefix(tok, "--lang=") {
			pendingLang = strings.TrimPrefix(tok, "--lang=")
			i++
			continue
		}
		if tok == "--locales-dir" && i+1 < len(args) {
			pendingLocalesDir = args[i+1]
			i += 2
			continue
		}
		if strings.HasPrefix(tok, "--locales-dir=") {
			pendingLocalesDir = strings.TrimPrefix(tok, "--locales-dir=")
			i++
			continue
		}
		rest = append(rest, args[i:]...)
		break
	}
	if strings.TrimSpace(pendingLocalesDir) != "" {
		_ = i18n.LoadLocalesDir(pendingLocalesDir)
	}
	if strings.TrimSpace(pendingLang) != "" {
		i18n.SetLocale(i18n.Locale(pendingLang))
	}
	return rest
}

func main() {
	os.Args = applyGlobalCLILocaleFlags(os.Args)
	if len(os.Args) < 2 {
		printUsage()
		exitFunc(1)
		return
	}

	command := os.Args[1]

	switch command {
	case "version", "--version", "-v":
		fmt.Printf("Sentinel-Core v%s\n", Version)
		exitFunc(0)
	case "help", "--help", "-h":
		printUsage()
		exitFunc(0)
	case "parse":
		handleParse()
	case "generate":
		handleGenerate()
	case "build":
		handleBuild()
	case "compile-server":
		handleCompileServer()
	case "preset":
		handlePreset()
	case "schema":
		handleSchema()
	case "security":
		handleSecurity()
	case "supervisor":
		handleSupervisor()
	case "keypair":
		handleKeypair()
	case "ping":
		handlePing()
	case "cert-pin":
		handleCertPin()
	case "health":
		handleHealth()
	case "encrypt":
		handleEncrypt()
	case "decrypt":
		handleDecrypt()
	case "vlessenc":
		handleVlessEnc()
	case "wg-keypair":
		handleWireGuardKeypair()
	case "ss-key":
		handleShadowsocksKey()
	case "mldsa65":
		handleMLDSA65Keypair()
	case "ech-keypair":
		handleECHKeypair()
	case "cert-ensure":
		handleCertEnsure()
	case "cert-status":
		handleCertStatus()
	case "cert-matches":
		handleCertMatches()
	case "warp-register":
		handleWarpRegister()
	case "panel-compile":
		handlePanelCompile()
	case "panel-reconcile":
		handlePanelReconcile()
	case "panel-validate-inbound":
		handlePanelValidateInbound()
	case "panel-validate-outbound":
		handlePanelValidateOutbound()
	case "panel-validate-routing":
		handlePanelValidateRouting()
	case "panel-pick-port":
		handlePanelPickPort()
	case "artifacts-list":
		handleArtifactsList()
	case "artifacts-check":
		handleArtifactsCheck()
	case "artifacts-download":
		handleArtifactsDownload()
	case "geo-download":
		handleGeoDownload()
	case "geo-status":
		handleGeoStatus()
	case "rotator":
		handleRotator()
	case "parse-subscription":
		handleParseSubscription()
	case "check-proxies":
		handleCheckProxies()
	case "build-failover":
		handleBuildFailover()
	case "summarize":
		handleSummarize()
	case "build-share":
		handleBuildShare()
	case "geoip":
		handleGeoIPLookup()
	case "ping-icmp":
		handlePingICMP()
	case "inspect-geo":
		handleInspectGeo()
	case "transit-test":
		handleTransitTest()
	default:
		fmt.Printf("Unknown command '%s'\n", command)
		printUsage()
		exitFunc(1)
	}
}

func printUsage() {
	fmt.Printf("Sentinel-Core CLI (Universal Proxy Config Engine) v%s\n", Version)
	fmt.Println("Usage:")
	fmt.Println("  sentinel-core version")
	fmt.Println("  sentinel-core parse --uri <URI>")
	fmt.Println("  sentinel-core build --uri <URI> --core <singbox|xray|hysteria2> [--tun] [--preset ru]")
	fmt.Println("  sentinel-core schema (outputs full configuration capabilities JSON for Panel UI)")
	fmt.Println("  sentinel-core security schema [--lang ru|en] (outputs UI settings schema for Panel tab)")
	fmt.Println("  sentinel-core security default (outputs default security config JSON)")
	fmt.Println("  sentinel-core preset list")
	fmt.Println("  sentinel-core preset show <preset_id>")
	fmt.Println("  sentinel-core health [--socks 10808] [--http 10809]")
	fmt.Println("  sentinel-core cert-pin [--addr <host> --port 443 --sni <sni>] | [--cert-file <path.pem>]")
	fmt.Println("  sentinel-core encrypt --secret <password> --text <plaintext>")
	fmt.Println("  sentinel-core decrypt --secret <password> --payload <ciphertext>")
}

// Suppress unused adapter import if needed
var _ = adapter.IngestDBNode

