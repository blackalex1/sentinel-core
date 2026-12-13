package outbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildFallbackOutboundGroup(tag string, outbounds []string, probeURL string, probeInterval int, strategy string, clashManaged bool) map[string]interface{} {
	if strings.TrimSpace(probeURL) == "" {
		probeURL = common.DefaultSingboxProbeURL
	}
	if clashManaged && common.IsStrictPriorityStrategy(strategy) && len(outbounds) > 0 {
		return map[string]interface{}{
			"type":                        "selector",
			"tag":                         tag,
			"outbounds":                   outbounds,
			"default":                     outbounds[0],
			"interrupt_exist_connections": false,
		}
	}

	interval := common.NormalizeProbeInterval(probeInterval)
	idleTimeoutSec := 1800
	if interval >= idleTimeoutSec {
		idleTimeoutSec = interval * 2
	}

	return map[string]interface{}{
		"type":                        "urltest",
		"tag":                         tag,
		"outbounds":                   outbounds,
		"url":                         probeURL,
		"interval":                    fmt.Sprintf("%ds", interval),
		"tolerance":                   common.CalculateTolerance(strategy),
		"idle_timeout":                fmt.Sprintf("%ds", idleTimeoutSec),
		"interrupt_exist_connections": false,
	}
}

// BuildFallbackGroup constructs a standalone urltest outbound group using default Clash-unmanaged mode.
func BuildFallbackGroup(tag string, primaryCompiled map[string]interface{}, backups []string, probeURL string, probeInterval int, strategy string) map[string]interface{} {
	return BuildFallbackGroupWithMode(tag, primaryCompiled, backups, probeURL, probeInterval, strategy, false)
}

// BuildFallbackGroupWithMode constructs a selector (for Clash-managed priority) or urltest outbound group.
func BuildFallbackGroupWithMode(tag string, primaryCompiled map[string]interface{}, backups []string, probeURL string, probeInterval int, strategy string, clashManaged bool) map[string]interface{} {
	primaryTag := tag + "-primary"
	outbounds := append([]string{primaryTag}, backups...)
	return buildFallbackOutboundGroup(tag, outbounds, probeURL, probeInterval, strategy, clashManaged)
}

// BuildNodeFallback handles ast.ServerProfile fallback generation in standalone mode.
func BuildNodeFallback(adaptedNode *ast.ServerProfile) (map[string]interface{}, map[string]interface{}, error) {
	return BuildNodeFallbackWithMode(adaptedNode, false)
}

// BuildNodeFallbackWithMode handles ast.ServerProfile fallback generation, emitting a selector for Clash-managed priority.
func BuildNodeFallbackWithMode(adaptedNode *ast.ServerProfile, clashManaged bool) (map[string]interface{}, map[string]interface{}, error) {
	primaryTag := adaptedNode.Name
	if primaryTag == "" {
		primaryTag = "proxy"
	}
	nodeCopy := *adaptedNode
	nodeCopy.Name = primaryTag + "-primary"
	primaryNodeObj, err := Build(&nodeCopy)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build sing-box primary outbound: %w", err)
	}

	probeURL := adaptedNode.HealthCheckURL
	if probeURL == "" {
		probeURL = common.DefaultSingboxProbeURL
	}
	probeInt := common.NormalizeProbeInterval(adaptedNode.HealthCheckInterval)

	groupOb := BuildFallbackGroupWithMode(primaryTag, primaryNodeObj, adaptedNode.BackupOutbounds, probeURL, probeInt, adaptedNode.FallbackStrategy, clashManaged)
	return groupOb, primaryNodeObj, nil
}

// BuildRawFallback handles raw dictionary outbound fallback generation in standalone mode.
func BuildRawFallback(ob map[string]interface{}) (map[string]interface{}, map[string]interface{}, bool) {
	groupOb, primaryCompiled, _, ok := BuildRawFallbackWithMode(ob, false)
	return groupOb, primaryCompiled, ok
}

// BuildRawFallbackWithMode handles raw dictionary outbound fallback generation and returns the resolved strategy.
func BuildRawFallbackWithMode(ob map[string]interface{}, clashManaged bool) (map[string]interface{}, map[string]interface{}, string, bool) {
	tag, _ := ob["tag"].(string)
	if tag == "" {
		return nil, nil, "", false
	}

	sMap := common.ParseMapOrJSON(ob["settings"])
	validBackups, probeURL, probeInt, fallbackStrat := common.ExtractFallbackSettings(sMap, tag)

	if len(validBackups) == 0 {
		return nil, nil, "", false
	}

	primaryTag := tag + "-primary"
	primaryObDict := make(map[string]interface{})
	for k, v := range ob {
		primaryObDict[k] = v
	}
	primaryObDict["tag"] = primaryTag
	primaryCompiled := CompileRaw(primaryObDict)

	groupOb := BuildFallbackGroupWithMode(tag, primaryCompiled, validBackups, probeURL, probeInt, fallbackStrat, clashManaged)
	return groupOb, primaryCompiled, fallbackStrat, true
}

// BuildMultiNodeFallback constructs a multi-node fallback group in standalone mode.
func BuildMultiNodeFallback(adaptedNode *ast.ServerProfile, backupProfiles []*ast.ServerProfile) (map[string]interface{}, []map[string]interface{}, error) {
	return BuildMultiNodeFallbackWithMode(adaptedNode, backupProfiles, false)
}

// BuildMultiNodeFallbackWithMode constructs a multi-node selector/urltest outbound group and compiles all profiles.
func BuildMultiNodeFallbackWithMode(adaptedNode *ast.ServerProfile, backupProfiles []*ast.ServerProfile, clashManaged bool) (map[string]interface{}, []map[string]interface{}, error) {
	groupTag := adaptedNode.Name
	if groupTag == "" {
		groupTag = "proxy"
	}

	primaryTag := fmt.Sprintf("%s-node-1", groupTag)
	primaryCopy := *adaptedNode
	primaryCopy.Name = primaryTag
	primaryOutbound, err := Build(&primaryCopy)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build primary outbound: %w", err)
	}

	compiledNodes := []map[string]interface{}{primaryOutbound}
	outboundTags := []string{primaryTag}

	for i, bp := range backupProfiles {
		if bp == nil {
			continue
		}
		nodeTag := fmt.Sprintf("%s-node-%d", groupTag, i+2)
		bpCopy := *bp
		bpCopy.Name = nodeTag
		ob, err := Build(&bpCopy)
		if err != nil {
			continue
		}
		compiledNodes = append(compiledNodes, ob)
		outboundTags = append(outboundTags, nodeTag)
	}

	for _, bTag := range adaptedNode.BackupOutbounds {
		if bTag != "" && bTag != groupTag {
			outboundTags = append(outboundTags, bTag)
		}
	}

	probeURL := adaptedNode.HealthCheckURL
	if probeURL == "" {
		probeURL = "https://api.telegram.org"
	}
	probeInt := common.NormalizeProbeInterval(adaptedNode.HealthCheckInterval)
	strategy := adaptedNode.FallbackStrategy
	if strategy == "" {
		strategy = "priority"
	}

	groupOb := buildFallbackOutboundGroup(groupTag, outboundTags, probeURL, probeInt, strategy, clashManaged)
	return groupOb, compiledNodes, nil
}
