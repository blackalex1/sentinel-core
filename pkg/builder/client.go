package builder

import (
	"fmt"
	"github.com/blackalex1/sentinel-core/pkg/ast"
	hyclient "github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/client"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox"
	"github.com/blackalex1/sentinel-core/pkg/compiler/wireguard"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray"
	xroutbounds "github.com/blackalex1/sentinel-core/pkg/compiler/xray/outbounds"
	"github.com/blackalex1/sentinel-core/pkg/events"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/matrix"
	"github.com/blackalex1/sentinel-core/pkg/routing"
	"github.com/blackalex1/sentinel-core/pkg/security"
)

// BuildResult contains the compiled JSON config and any warnings emitted during compilation
type BuildResult struct {
	TargetCore  ast.TargetCore               `json:"targetCore"`
	ConfigJSON  string                       `json:"configJson"`
	Warnings    []matrix.NegotiationWarning  `json:"warnings,omitempty"`
}

// BuildClientConfig compiles a complete client configuration for the specified target core.
func BuildClientConfig(spec *ast.ConfigSpec) (*BuildResult, error) {
	if spec == nil {
		return nil, fmt.Errorf("config specification cannot be nil")
	}

	targetCore := spec.TargetCore
	if targetCore == "" {
		targetCore = ast.CoreSingBox
	}

	// If no explicit routing spec provided, use the Sentinel Routing Engine Smart Policy
	if spec.Routing == nil {
		engine := routing.NewEngine()
		spec.Routing = engine.CompilePolicy(routing.DefaultSmartPolicy())
	}

	var jsonConfig string
	var warnings []matrix.NegotiationWarning
	var err error

	// Check if native Hysteria2 is requested but routing table or TUN is required
	if targetCore == ast.CoreHysteria2 {
		hasRouting := false
		if spec.Routing != nil {
			for _, r := range spec.Routing.Rules {
				if r.IsEnabled() {
					hasRouting = true
					break
				}
			}
		}
		hasTun := spec.ClientInbound != nil && (spec.ClientInbound.Mode == ast.InboundModeDesktopTun || spec.ClientInbound.Mode == ast.InboundModeMobileVpn)
		hasServerInbounds := len(spec.ServerInbounds) > 0
		hasChain := len(spec.ChainNodes) >= 2

		if hasRouting || hasTun || hasServerInbounds || hasChain {
			if spec.StrictMode {
				return nil, fmt.Errorf("%s", i18n.TGlobal("HY2_STRICT_REJECT"))
			}
			// Auto-switch to Sing-box which natively supports Hysteria 2 + Full Routing Table + TUN
			targetCore = ast.CoreSingBox
			warnings = append(warnings, matrix.NegotiationWarning{
				Feature: matrix.FeatureRouting,
				Message: i18n.TGlobal("HY2_AUTO_SWITCH_SINGBOX"),
				Action:  "AUTO_SWITCH_TO_SINGBOX",
			})
		}
	} else if targetCore == ast.CoreWireGuard && len(spec.ChainNodes) >= 2 {
		if spec.StrictMode {
			return nil, fmt.Errorf("wireguard core does not support multi-hop ChainNodes in strict mode")
		}
		// Auto-switch to Sing-box which natively supports WireGuard endpoints with detour chains
		targetCore = ast.CoreSingBox
		warnings = append(warnings, matrix.NegotiationWarning{
			Feature: matrix.FeatureRouting,
			Message: "Native WireGuard does not support multi-hop ChainNodes; automatically switched to Sing-box",
			Action:  "AUTO_SWITCH_TO_SINGBOX",
		})
	}

	// Inject active Zero Trust quarantined entities into routing table for cores supporting routing
	// (copy spec & spec.Routing so caller data is never mutated across calls).
	compileSpec := *spec
	if (targetCore == ast.CoreSingBox || targetCore == ast.CoreXray) && spec.Routing != nil {
		routingCopy := *spec.Routing
		rulesCopy := make([]ast.RoutingRule, len(spec.Routing.Rules))
		copy(rulesCopy, spec.Routing.Rules)
		routingCopy.Rules = rulesCopy

		blockedEntities := security.GetDefaultSecurityEngine().GetBlockedEntities()
		if len(blockedEntities) > 0 {
			var procNames []string
			for _, be := range blockedEntities {
				if be.CallerID != "" && be.CallerID != "DefaultEntity" {
					procNames = append(procNames, be.CallerID)
				}
			}
			if len(procNames) > 0 {
				quarantineRule := ast.RoutingRule{
					Action:       ast.ActionBlock,
					ProcessNames: procNames,
				}
				routingCopy.Rules = append([]ast.RoutingRule{quarantineRule}, routingCopy.Rules...)
			}
		}
		compileSpec.Routing = &routingCopy
	}

	var subWarnings []matrix.NegotiationWarning

	switch targetCore {
	case ast.CoreSingBox:
		c := singbox.NewCompiler()
		jsonConfig, subWarnings, err = c.Compile(&compileSpec)
	case ast.CoreXray:
		c := xray.NewCompiler()
		jsonConfig, subWarnings, err = c.Compile(&compileSpec)
	case ast.CoreHysteria2:
		c := hyclient.NewCompiler()
		jsonConfig, subWarnings, err = c.Compile(&compileSpec)
	case ast.CoreWireGuard:
		jsonConfig, err = wireguard.BuildWireGuardConf(compileSpec.ServerNode)
	default:
		return nil, fmt.Errorf("unsupported target core: %s", targetCore)
	}
	warnings = append(warnings, subWarnings...)

	if err != nil {
		// Emit fatal error event to global bus
		events.GetGlobalBus().Publish(events.NewEvent(
			events.CategoryCompileWarning,
			events.SeverityError,
			events.CodeInvalidConfigSyntax,
			fmt.Sprintf("Compilation failed for core '%s': %v", targetCore, err),
			map[string]interface{}{"targetCore": targetCore},
			events.ActionNone,
		))
		return nil, err
	}

	// Emit any negotiation warnings to global bus
	for _, w := range warnings {
		events.GetGlobalBus().Publish(events.NewEvent(
			events.CategoryCompileWarning,
			events.SeverityWarn,
			events.CodeFeatureDowngrade,
			w.Message,
			map[string]interface{}{
				"feature": w.Feature,
				"action":  w.Action,
			},
			events.ActionNone,
		))
	}

	return &BuildResult{
		TargetCore: targetCore,
		ConfigJSON: jsonConfig,
		Warnings:   warnings,
	}, nil
}

// BuildFailoverClientConfig creates a client configuration with SOCKS5/HTTP inbounds and a multi-node failover/urltest outbound group.
func BuildFailoverClientConfig(profiles []*ast.ServerProfile, targetCore ast.TargetCore, socksPort, httpPort int, healthCheckURL string) (*BuildResult, error) {
	if len(profiles) == 0 {
		return nil, fmt.Errorf("at least one server profile is required")
	}

	if targetCore == "" {
		targetCore = ast.CoreSingBox
	}
	if socksPort <= 0 {
		socksPort = 10808
	}
	if httpPort <= 0 {
		httpPort = 10809
	}
	if healthCheckURL == "" {
		healthCheckURL = "https://api.telegram.org"
	}

	primaryNode := profiles[0]
	primaryCopy := *primaryNode
	primaryCopy.Name = "failover-proxy"
	primaryCopy.HealthCheckURL = healthCheckURL
	primaryCopy.HealthCheckInterval = 15
	primaryCopy.FallbackStrategy = "priority"

	if targetCore == ast.CoreXray {
		if len(profiles) > 1 {
			backupTags := make([]string, 0, len(profiles)-1)
			rawOutbounds := make([]map[string]interface{}, 0, len(profiles))
			var primarySettings map[string]interface{}

			for i, prof := range profiles {
				if prof == nil {
					continue
				}
				tag := fmt.Sprintf("failover-backup-%d", i)
				if primarySettings == nil {
					tag = "failover-proxy"
				} else {
					backupTags = append(backupTags, tag)
				}
				ob, obErr := xroutbounds.BuildWithTag(tag, prof)
				if obErr != nil {
					return nil, fmt.Errorf("failed to build Xray failover outbound %d: %w", i, obErr)
				}
				if tag == "failover-proxy" {
					settingsMap, _ := ob["settings"].(map[string]interface{})
					if settingsMap == nil {
						settingsMap = make(map[string]interface{})
					}
					settingsCopy := make(map[string]interface{}, len(settingsMap)+4)
					for k, v := range settingsMap {
						settingsCopy[k] = v
					}
					settingsCopy["health_check_url"] = healthCheckURL
					settingsCopy["health_check_interval"] = 15
					settingsCopy["fallback_strategy"] = "priority"
					ob["settings"] = settingsCopy
					primarySettings = settingsCopy
				}
				rawOutbounds = append(rawOutbounds, ob)
			}
			if primarySettings != nil && len(backupTags) > 0 {
				primarySettings["backup_outbounds"] = backupTags
			}

			spec := &ast.ConfigSpec{
				TargetCore: targetCore,
				LogLevel:   "info",
				ClientInbound: &ast.ClientInboundSpec{
					Mode:          ast.InboundModeSystemProxy,
					SocksPort:     socksPort,
					HTTPPort:      httpPort,
					ListenAddress: "127.0.0.1",
				},
				Routing: &ast.RoutingSpec{
					DefaultAction: ast.ActionProxy,
					Outbounds:     rawOutbounds,
					Rules: []ast.RoutingRule{
						{
							Action:      ast.ActionProxy,
							OutboundTag: "failover-proxy",
						},
					},
				},
			}
			return BuildClientConfig(spec)
		}
	}

	if len(profiles) > 1 {
		primaryCopy.BackupProfiles = profiles[1:]
	}

	spec := &ast.ConfigSpec{
		TargetCore: targetCore,
		LogLevel:   "info",
		ServerNode: &primaryCopy,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:          ast.InboundModeSystemProxy,
			SocksPort:     socksPort,
			HTTPPort:      httpPort,
			ListenAddress: "127.0.0.1",
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{
					Action:      ast.ActionProxy,
					OutboundTag: "failover-proxy",
				},
			},
		},
	}

	return BuildClientConfig(spec)
}

