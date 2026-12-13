package adapter

import (
	"os"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
	hyclient "github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/client"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
)

// TransitTestRequest describes an end-to-end outbound transit test executed by sentinel-core.
type TransitTestRequest struct {
	Protocol        string   `json:"protocol"`
	Settings        any      `json:"settings"`
	StreamSettings  any      `json:"streamSettings"`
	Core            string   `json:"core,omitempty"`
	XrayBinPath     string   `json:"xrayBinPath,omitempty"`
	SingboxBinPath  string   `json:"singboxBinPath,omitempty"`
	HysteriaBinPath string   `json:"hysteriaBinPath,omitempty"`
	TimeoutMs       int      `json:"timeoutMs,omitempty"`
	WaitMs          int      `json:"waitMs,omitempty"`
	TestURLs        []string `json:"testUrls,omitempty"`
}

func isHexCertPinString(pin string) bool {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ':', '-', ' ', '\t':
			return -1
		default:
			return r
		}
	}, strings.TrimSpace(pin))
	if len(clean) != 64 {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasExplicitSingboxSPKIPin(profile *ast.ServerProfile) bool {
	if profile == nil || profile.Extra == nil {
		return false
	}
	for _, k := range []string{"certificatePublicKeySha256", "certificate_public_key_sha256"} {
		if raw, ok := profile.Extra[k]; ok && raw != nil {
			switch v := raw.(type) {
			case string:
				if strings.TrimSpace(v) != "" && !isHexCertPinString(v) {
					return true
				}
			case []string:
				for _, item := range v {
					if strings.TrimSpace(item) != "" && !isHexCertPinString(item) {
						return true
					}
				}
			case []interface{}:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" && !isHexCertPinString(s) {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasLeafCertHexPin(profile *ast.ServerProfile) bool {
	if profile == nil {
		return false
	}
	if hasExplicitSingboxSPKIPin(profile) {
		return false
	}
	return isHexCertPinString(profile.PinnedPeerCertSha256)
}

func hasUsableBinaryFile(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false
	}
	fi, err := os.Stat(trimmed)
	if err != nil {
		return false
	}
	return !fi.IsDir() && fi.Size() > 1024
}

func canUseHysteriaTransit(req TransitTestRequest) bool {
	if hasUsableBinaryFile(req.HysteriaBinPath) {
		return true
	}
	// Allow unit tests calling CompileOutboundTransitConfig with no binary paths set.
	return strings.TrimSpace(req.HysteriaBinPath) == "" &&
		strings.TrimSpace(req.XrayBinPath) == "" &&
		strings.TrimSpace(req.SingboxBinPath) == ""
}

func selectTransitCore(req TransitTestRequest, profile *ast.ServerProfile) string {
	coreNorm := strings.ToLower(strings.TrimSpace(req.Core))
	protoNorm := strings.ToLower(strings.TrimSpace(req.Protocol))
	hexPin := hasLeafCertHexPin(profile)
	isHy2 := protoNorm == "hysteria2" || protoNorm == "hy2"

	switch coreNorm {
	case "xray", "xray-core":
		return "xray"
	case "singbox", "sing-box":
		return "sing-box"
	case "hysteria", "hysteria2", "hy2":
		if isHy2 {
			if canUseHysteriaTransit(req) {
				return "hysteria2"
			}
			if hexPin {
				return "xray"
			}
			return "sing-box"
		}
	}

	if isHy2 {
		if canUseHysteriaTransit(req) && (hexPin || (profile != nil && (profile.Insecure || profile.FastOpen || profile.Lazy))) {
			return "hysteria2"
		}
		if hexPin {
			return "xray"
		}
	}

	engine := DetectBestEngine(req.Protocol, req.Core)
	if engine == "sing-box" && hexPin && !singboxOnlyProtocols[protoNorm] {
		return "xray"
	}
	return engine
}

// CompileOutboundTransitConfig prepares a temporary HTTP proxy client config for testing an outbound.
func CompileOutboundTransitConfig(req TransitTestRequest, listenPort int, workDir string) (coreName string, binPath string, runArgs []string, configJSON string, err error) {
	profile, err := IngestPanelOutbound(req.Protocol, req.Settings, req.StreamSettings, "test-out")
	if err != nil {
		return coreName, binPath, runArgs, "", err
	}

	targetEngine := selectTransitCore(req, profile)

	coreName = "Xray"
	builderCore := ast.CoreXray
	logLevel := "warning"
	binPath = strings.TrimSpace(req.XrayBinPath)
	if binPath == "" {
		binPath = "xray"
	}
	runArgs = []string{"run", "-config"}

	var routing *ast.RoutingSpec
	routing = &ast.RoutingSpec{
		DefaultAction: ast.ActionProxy,
		Rules: []ast.RoutingRule{
			{Action: ast.ActionProxy, OutboundTag: "test-out"},
		},
	}

	switch targetEngine {
	case "sing-box":
		coreName = "Sing-box"
		builderCore = ast.CoreSingBox
		logLevel = "warn"
		binPath = strings.TrimSpace(req.SingboxBinPath)
		if binPath == "" {
			binPath = "sing-box"
		}
		runArgs = []string{"run", "-c"}
	case "hysteria2":
		coreName = "Hysteria 2"
		builderCore = ast.CoreHysteria2
		logLevel = "info"
		binPath = strings.TrimSpace(req.HysteriaBinPath)
		if binPath == "" {
			binPath = "hysteria"
		}
		runArgs = []string{"client", "--disable-update-check", "-c"}
		routing = nil
	}

	spec := &ast.ConfigSpec{
		TargetCore: builderCore,
		LogLevel:   logLevel,
		WorkDir:    workDir,
		ServerNode: profile,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:          ast.InboundModeSystemProxy,
			ListenAddress: "127.0.0.1",
			HTTPPort:      listenPort,
		},
		Routing: routing,
	}

	if builderCore == ast.CoreHysteria2 {
		cfgJSON, _, compileErr := hyclient.NewCompiler().Compile(spec)
		if compileErr != nil {
			return coreName, binPath, runArgs, "", compileErr
		}
		return coreName, binPath, runArgs, cfgJSON, nil
	}

	res, err := builder.BuildClientConfig(spec)
	if err != nil {
		return coreName, binPath, runArgs, "", err
	}
	return coreName, binPath, runArgs, res.ConfigJSON, nil
}

// TestOutboundTransit compiles an ephemeral client config, spawns the core binary, and runs HTTP 204 health checks.
func TestOutboundTransit(req TransitTestRequest) diagnostics.TransitTestResult {
	freePort, err := diagnostics.PickLoopbackPort()
	if err != nil {
		return diagnostics.TransitTestResult{Success: false, FailureKind: "config_error", Error: err.Error()}
	}
	workDir, err := os.MkdirTemp("", "sentinel_test_")
	if err != nil {
		return diagnostics.TransitTestResult{Success: false, FailureKind: "config_error", Error: err.Error()}
	}

	coreName, binPath, runArgs, cfgJSON, err := CompileOutboundTransitConfig(req, freePort, workDir)
	if err != nil {
		_ = os.RemoveAll(workDir)
		return diagnostics.TransitTestResult{
			Success:     false,
			Core:        coreName,
			FailureKind: "config_error",
			Error:       err.Error(),
		}
	}

	return diagnostics.RunCoreHTTPTransitTest(diagnostics.TransitRunRequest{
		CoreName:   coreName,
		BinaryPath: binPath,
		RunArgs:    runArgs,
		ConfigJSON: cfgJSON,
		WorkDir:    workDir,
		ListenPort: freePort,
		TimeoutMs:  req.TimeoutMs,
		WaitMs:     req.WaitMs,
		TestURLs:   req.TestURLs,
	})
}
