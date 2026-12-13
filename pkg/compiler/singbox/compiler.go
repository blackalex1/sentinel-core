package singbox

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/dns"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/inbounds"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/outbounds"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/routing"
	"github.com/blackalex1/sentinel-core/pkg/matrix"
)

// Compiler compiles an ast.ConfigSpec into a complete Sing-box JSON configuration.
type Compiler struct {
	negotiator *matrix.Negotiator
}

// NewCompiler creates a new Sing-box compiler.
func NewCompiler() *Compiler {
	return &Compiler{
		negotiator: matrix.NewNegotiator(),
	}
}

// Compile compiles the given specification into a formatted JSON string.
func (c *Compiler) Compile(spec *ast.ConfigSpec) (string, []matrix.NegotiationWarning, error) {
	if spec == nil {
		return "", nil, fmt.Errorf("config spec cannot be nil")
	}

	var allWarnings []matrix.NegotiationWarning

	// 1. Negotiate active server node features
	var primaryOutbounds []map[string]interface{}
	if len(spec.ChainNodes) >= 2 {
		for i, node := range spec.ChainNodes {
			adaptedNode, warnings, err := c.negotiator.Negotiate(
				node,
				ast.CoreSingBox,
				spec.CoreVersion,
				spec.StrictMode,
			)
			if err != nil {
				return "", nil, fmt.Errorf("feature negotiation failed for sing-box chain hop %d: %w", i+1, err)
			}
			allWarnings = append(allWarnings, warnings...)

			tag := fmt.Sprintf("chain-hop-%d", i+1)
			if node.Name != "" {
				tag = fmt.Sprintf("chain-%d-%s", i+1, node.Name)
			}

			hopNode := stripInheritedChainDialer(adaptedNode)
			outboundObj, err := outbounds.BuildWithTag(tag, hopNode)
			if err != nil {
				return "", nil, fmt.Errorf("failed to build chain hop %d outbound: %w", i+1, err)
			}

			if i == 0 {
				delete(outboundObj, "detour")
			} else {
				prevTag := fmt.Sprintf("chain-hop-%d", i)
				if spec.ChainNodes[i-1].Name != "" {
					prevTag = fmt.Sprintf("chain-%d-%s", i, spec.ChainNodes[i-1].Name)
				}
				outboundObj["detour"] = prevTag
			}

			primaryOutbounds = append(primaryOutbounds, outboundObj)
		}
	} else if spec.ServerNode != nil {
		adaptedNode, warnings, err := c.negotiator.Negotiate(
			spec.ServerNode,
			ast.CoreSingBox,
			spec.CoreVersion,
			spec.StrictMode,
		)
		if err != nil {
			return "", nil, fmt.Errorf("feature negotiation failed for sing-box: %w", err)
		}
		allWarnings = append(allWarnings, warnings...)

		hasClashAPI := spec.ClashAPIAddress != ""
		if len(adaptedNode.BackupProfiles) > 0 {
			fallbackOb, compiledNodes, err := outbounds.BuildMultiNodeFallbackWithMode(adaptedNode, adaptedNode.BackupProfiles, hasClashAPI)
			if err != nil {
				return "", nil, err
			}
			primaryOutbounds = append(primaryOutbounds, fallbackOb)
			primaryOutbounds = append(primaryOutbounds, compiledNodes...)
			allWarnings = append(allWarnings, common.CollectFallbackStrategyWarnings(adaptedNode.FallbackStrategy, hasClashAPI)...)
		} else if len(adaptedNode.BackupOutbounds) > 0 {
			fallbackOb, primaryNodeObj, err := outbounds.BuildNodeFallbackWithMode(adaptedNode, hasClashAPI)
			if err != nil {
				return "", nil, err
			}
			primaryOutbounds = append(primaryOutbounds, fallbackOb, primaryNodeObj)
			allWarnings = append(allWarnings, common.CollectFallbackStrategyWarnings(adaptedNode.FallbackStrategy, hasClashAPI)...)
		} else {
			outboundObj, err := outbounds.Build(adaptedNode)
			if err != nil {
				return "", nil, fmt.Errorf("failed to build sing-box primary outbound: %w", err)
			}
			primaryOutbounds = append(primaryOutbounds, outboundObj)
		}
	}

	// 2. Build Inbounds, Server Endpoints & Certificate Providers
	inboundsList, serverEndpoints, certProviders, err := inbounds.BuildFull(spec)
	if err != nil {
		return "", nil, err
	}

	// 3. Build Outbounds (Direct, Conditional Block + Server nodes)
	outboundsList := make([]map[string]interface{}, 0)
	if len(primaryOutbounds) > 0 {
		outboundsList = append(outboundsList, primaryOutbounds...)
	}

	// 4. Build DNS (modern format for Sing-box 1.12+)
	dnsConfig := dns.Build(spec)

	// 5. Build Routing (domain rule sets also resolve against spec.WorkDir)
	routeConfig, httpClients, err := routing.BuildRoute(spec)
	if err != nil {
		return "", nil, err
	}

	needsBlockOutbound := false
	if finalTag, _ := routeConfig["final"].(string); finalTag == "block" {
		needsBlockOutbound = true
	}
	if !needsBlockOutbound {
		if rawRules, ok := routeConfig["rules"].([]map[string]interface{}); ok {
			for _, rr := range rawRules {
				if ob, _ := rr["outbound"].(string); ob == "block" {
					needsBlockOutbound = true
					break
				}
			}
		}
	}

	outboundsList = append(outboundsList, map[string]interface{}{"type": "direct", "tag": "direct"})
	if needsBlockOutbound {
		outboundsList = append(outboundsList, map[string]interface{}{"type": "block", "tag": "block"})
	}

	if spec.Routing != nil && len(spec.Routing.Outbounds) > 0 {
		for _, ob := range spec.Routing.Outbounds {
			tag, _ := ob["tag"].(string)
			if tag == "" || tag == "direct" || tag == "block" {
				continue
			}
			if obType, ok := ob["type"].(string); ok && obType != "" {
				outboundsList = append(outboundsList, ob)
				continue
			}

			hasClashAPI := spec.ClashAPIAddress != ""
			if fallbackOb, primaryCompiled, strategy, hasFallback := outbounds.BuildRawFallbackWithMode(ob, hasClashAPI); hasFallback {
				outboundsList = append(outboundsList, fallbackOb)
				if primaryCompiled != nil {
					outboundsList = append(outboundsList, primaryCompiled)
				}
				allWarnings = append(allWarnings, common.CollectFallbackStrategyWarnings(strategy, hasClashAPI)...)
			} else {
				outboundObj := outbounds.CompileRaw(ob)
				if outboundObj != nil {
					outboundsList = append(outboundsList, outboundObj)
				}
			}
		}
	}

	// 3.1 Extract endpoints (e.g. WireGuard in Sing-box 1.12+)
	endpoints := append([]map[string]interface{}{}, serverEndpoints...)
	var finalOutbounds []map[string]interface{}
	for _, ob := range outboundsList {
		if obType, ok := ob["type"].(string); ok && obType == "wireguard" {
			endpoints = append(endpoints, ob)
		} else {
			finalOutbounds = append(finalOutbounds, ob)
		}
	}
	outboundsList = finalOutbounds

	if spec.StrictMode {
		if err := common.ValidateOutboundsStrict(outboundsList); err != nil {
			return "", nil, err
		}
	}

	// 6. Log Level
	logLevel := strings.ToLower(strings.TrimSpace(spec.LogLevel))
	if logLevel != "trace" && logLevel != "debug" && logLevel != "info" && logLevel != "warn" && logLevel != "error" && logLevel != "fatal" && logLevel != "panic" {
		logLevel = "info"
	}

	logMap := map[string]interface{}{
		"disabled":  false,
		"level":     logLevel,
		"timestamp": true,
	}
	if spec.LogPath != "" {
		logMap["output"] = spec.LogPath
	}

	configObj := map[string]interface{}{
		"log":       logMap,
		"dns":       dnsConfig,
		"inbounds":  inboundsList,
		"outbounds": outboundsList,
		"route":     routeConfig,
	}

	if len(httpClients) > 0 {
		configObj["http_clients"] = httpClients
	}

	if len(certProviders) > 0 {
		configObj["certificate_providers"] = certProviders
	}

	if len(endpoints) > 0 {
		configObj["endpoints"] = endpoints
	}

	// 7. Experimental block (Cache File & Clash API)
	cachePath, err := common.ResolveSingBoxDataPath(spec.WorkDir, "cache.db")
	if err != nil {
		return "", nil, err
	}
	expObj := map[string]interface{}{
		"cache_file": map[string]interface{}{
			"enabled": true,
			"path":    cachePath,
		},
	}
	if spec.ClashAPIAddress != "" {
		expObj["clash_api"] = map[string]interface{}{
			"external_controller": spec.ClashAPIAddress,
		}
	}
	configObj["experimental"] = expObj

	jsonBytes, err := json.MarshalIndent(configObj, "", "  ")
	if err != nil {
		return "", nil, fmt.Errorf("failed to marshal sing-box config to JSON: %w", err)
	}

	return string(jsonBytes), allWarnings, nil
}

// stripInheritedChainDialer clones node without stale Detour/DialerProxy references so ChainNodes explicitly govern hop linking.
func stripInheritedChainDialer(node *ast.ServerProfile) *ast.ServerProfile {
	if node == nil {
		return nil
	}
	cp := *node
	cp.Detour = ""
	cp.DialerProxy = ""
	if len(node.Extra) > 0 {
		extra := make(map[string]interface{}, len(node.Extra))
		for k, v := range node.Extra {
			if k == "detour" || k == "dialerProxy" || k == "dialer_proxy" {
				continue
			}
			extra[k] = v
		}
		cp.Extra = extra
	}
	return &cp
}
