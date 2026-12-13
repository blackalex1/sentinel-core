package builder

import (
	"fmt"
	"github.com/blackalex1/sentinel-core/pkg/ast"
	hyserver "github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/server"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray"
)

// BuildServerConfig compiles a complete node server configuration for Sentinel-Panel.
func BuildServerConfig(targetCore ast.TargetCore, serverInbounds []ast.ServerInboundSpec, routing *ast.RoutingSpec, clashAPI string, logPathAndLevel ...string) (string, error) {
	if targetCore == "" {
		targetCore = ast.CoreSingBox
	}

	logPath := ""
	if len(logPathAndLevel) > 0 {
		logPath = logPathAndLevel[0]
	}

	lvl := ""
	if len(logPathAndLevel) > 1 && logPathAndLevel[1] != "" {
		lvl = logPathAndLevel[1]
	}

	accessLog := ""
	if len(logPathAndLevel) > 2 {
		accessLog = logPathAndLevel[2]
	}

	errorLog := ""
	if len(logPathAndLevel) > 3 {
		errorLog = logPathAndLevel[3]
	}

	spec := &ast.ConfigSpec{
		TargetCore:      targetCore,
		ServerInbounds:  serverInbounds,
		Routing:         routing,
		ClashAPIAddress: clashAPI,
		LogLevel:        lvl,
		LogPath:         logPath,
		AccessLog:       accessLog,
		ErrorLog:        errorLog,
	}

	return BuildServerConfigFromSpec(spec)
}

// BuildServerConfigFromSpec compiles a complete node server configuration from a full ConfigSpec.
func BuildServerConfigFromSpec(spec *ast.ConfigSpec) (string, error) {
	if spec == nil {
		return "", fmt.Errorf("config spec cannot be nil")
	}

	targetCore := spec.TargetCore
	if targetCore == "" {
		targetCore = ast.CoreSingBox
		spec.TargetCore = targetCore
	}

	if targetCore == ast.CoreHysteria2 {
		if len(spec.ServerInbounds) == 0 {
			return "", fmt.Errorf("at least one server inbound required for hysteria2")
		}
		sc := hyserver.NewCompiler()
		// If routing rules exist and are enabled, forward traffic to local Xray SOCKS5 port (20808)
		forwardPort := 0
		if spec.Routing != nil {
			for _, r := range spec.Routing.Rules {
				if r.IsEnabled() {
					forwardPort = 20808
					break
				}
			}
		}
		return sc.CompileServerWithOptions(spec.ServerInbounds[0], forwardPort, spec.DNS, spec.StrictMode, spec.LogLevel)
	}

	if targetCore == ast.CoreXray {
		c := xray.NewCompiler()
		cfgJson, _, err := c.Compile(spec)
		if err != nil {
			return "", fmt.Errorf("failed to build Xray server config: %w", err)
		}
		return cfgJson, nil
	}

	c := singbox.NewCompiler()
	cfgJson, _, err := c.Compile(spec)
	if err != nil {
		return "", fmt.Errorf("failed to build Sing-box server config: %w", err)
	}

	return cfgJson, nil
}
