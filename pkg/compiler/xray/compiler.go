package xray

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/dns"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/inbounds"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/outbounds"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/routing"
	"github.com/blackalex1/sentinel-core/pkg/matrix"
)

// Compiler compiles an ast.ConfigSpec into a complete Xray-core JSON configuration.
type Compiler struct {
	negotiator *matrix.Negotiator
}

// NewCompiler creates a new Xray compiler instance.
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

	hasChain := len(spec.ChainNodes) >= 2
	var preWarnings []matrix.NegotiationWarning
	if !hasChain {
		rawJSON := spec.RawJSONConfig
		if rawJSON == "" && spec.ServerNode != nil {
			rawJSON = spec.ServerNode.RawJSONConfig
		}
		if rawJSON != "" {
			if formatted, handled, err := compileRawConfig(rawJSON, spec); handled {
				return formatted, nil, err
			}
		}
	} else if strings.TrimSpace(spec.RawJSONConfig) != "" {
		if spec.StrictMode {
			return "", nil, fmt.Errorf("RawJSONConfig cannot be combined with multi-hop ChainNodes in strict mode")
		}
		preWarnings = append(preWarnings, matrix.NegotiationWarning{
			Feature: matrix.FeatureRouting,
			Message: "spec.RawJSONConfig was ignored because multi-hop ChainNodes take precedence",
			Action:  "IGNORED_RAW_CONFIG_FOR_CHAIN",
		})
	}

	usedLocalPorts := common.CollectUsedLocalPorts(spec)
	primaryOutbound, chainOutbounds, bridgeInbounds, bridgeRoutingRules, allWarnings, err := c.compilePrimaryOrChainOutbounds(spec, usedLocalPorts)
	if err != nil {
		return "", nil, err
	}
	if len(preWarnings) > 0 {
		allWarnings = append(preWarnings, allWarnings...)
	}

	inboundsList, err := inbounds.Build(spec)
	if err != nil {
		return "", nil, err
	}
	if len(bridgeInbounds) > 0 {
		inboundsList = append(inboundsList, bridgeInbounds...)
	}

	outboundsList := buildInitialOutbounds(primaryOutbound, chainOutbounds)
	observatory, balancers, backupOutboundMap, routingWarnings, err := routing.AppendRoutingOutbounds(spec, &outboundsList)
	if err != nil {
		return "", nil, err
	}
	if len(routingWarnings) > 0 {
		allWarnings = append(allWarnings, routingWarnings...)
	}

	if len(spec.ServerInbounds) > 0 {
		apiPort := 10085
		for usedLocalPorts[apiPort] && apiPort < 65535 {
			apiPort++
		}
		usedLocalPorts[apiPort] = true
		inboundsList = append(inboundsList, map[string]interface{}{
			"tag":      "api",
			"port":     apiPort,
			"listen":   "127.0.0.1",
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{"address": "127.0.0.1"},
		})
	}
	outboundsList = appendDefaultOutbounds(outboundsList, spec)

	routingCfg := routing.Finalize(spec, bridgeRoutingRules, balancers, backupOutboundMap)
	configObj := map[string]interface{}{
		"log":       buildLogConfig(spec),
		"dns":       dns.Build(spec),
		"inbounds":  inboundsList,
		"outbounds": outboundsList,
		"routing":   routingCfg,
	}
	if len(spec.ServerInbounds) > 0 {
		applyServerStatsPolicy(configObj)
	}
	if observatory != nil {
		configObj["observatory"] = observatory
	}

	jsonBytes, err := json.MarshalIndent(configObj, "", "  ")
	if err != nil {
		return "", nil, fmt.Errorf("failed to marshal xray config to JSON: %w", err)
	}
	return string(jsonBytes), allWarnings, nil
}

func compileRawConfig(rawJSON string, spec *ast.ConfigSpec) (string, bool, error) {
	var rawConfig map[string]interface{}
	if err := json.Unmarshal([]byte(rawJSON), &rawConfig); err != nil || len(rawConfig) == 0 {
		return "", false, nil
	}

	builtInbounds, err := inbounds.Build(spec)
	if err != nil {
		return "", false, err
	}
	var finalInbounds []interface{}
	for _, bi := range builtInbounds {
		finalInbounds = append(finalInbounds, bi)
	}
	if existingInbounds, ok := rawConfig["inbounds"].([]interface{}); ok {
		for _, ei := range existingInbounds {
			if eiMap, ok := ei.(map[string]interface{}); ok {
				tag, _ := eiMap["tag"].(string)
				if tag != "tun-in" && tag != "socks-in" {
					finalInbounds = append(finalInbounds, ei)
				}
			}
		}
	}
	rawConfig["inbounds"] = finalInbounds
	ensureRawBalancerFallbacks(rawConfig)
	if spec != nil && common.SupportsXrayFlatOutbounds(spec.CoreVersion) {
		flattenRawOutboundsForV2612(rawConfig)
	}

	if spec.DNS != nil {
		if _, hasDNS := rawConfig["dns"]; !hasDNS {
			rawConfig["dns"] = dns.Build(spec)
		}
	}

	if spec.Routing != nil && (len(spec.Routing.Rules) > 0 || spec.Routing.DefaultAction == ast.ActionDirect || spec.Routing.DefaultAction == ast.ActionBlock) {
		ensureRawDefaultOutbounds(rawConfig, spec)
		routingMap, _ := rawConfig["routing"].(map[string]interface{})
		if routingMap == nil {
			routingMap = map[string]interface{}{
				"domainStrategy": "IPIfNonMatch",
			}
		}
		existingRules, _ := routingMap["rules"].([]interface{})
		compiled := routing.Build(spec)
		if spec.Routing.DomainStrategy != "" {
			if ds, ok := compiled["domainStrategy"].(string); ok && ds != "" {
				routingMap["domainStrategy"] = ds
			}
		} else if _, hasDS := routingMap["domainStrategy"]; !hasDS {
			routingMap["domainStrategy"] = compiled["domainStrategy"]
		}
		if extraRules, ok := compiled["rules"].([]map[string]interface{}); ok && len(extraRules) > 0 {
			remapRawProxyRules(extraRules, rawConfig, routingMap, spec)
			merged := make([]interface{}, 0, len(extraRules)+len(existingRules))
			for _, r := range extraRules {
				merged = append(merged, r)
			}
			merged = append(merged, existingRules...)
			routingMap["rules"] = merged
		}
		rawConfig["routing"] = routingMap
	}

	if spec.LogLevel != "" {
		rawConfig["log"] = map[string]interface{}{"loglevel": spec.LogLevel}
	}

	formatted, err := json.MarshalIndent(rawConfig, "", "  ")
	if err != nil {
		return "", true, fmt.Errorf("failed to format raw xray json config: %w", err)
	}
	return string(formatted), true, nil
}

func ensureRawDefaultOutbounds(rawConfig map[string]interface{}, spec *ast.ConfigSpec) {
	rawObs, _ := rawConfig["outbounds"].([]interface{})
	present := make(map[string]bool, len(rawObs))
	for _, item := range rawObs {
		if ob, ok := item.(map[string]interface{}); ok {
			if tag, _ := ob["tag"].(string); tag != "" {
				present[tag] = true
			}
		}
	}
	defaults := appendDefaultOutbounds(nil, spec)
	for _, defOb := range defaults {
		tag, _ := defOb["tag"].(string)
		if tag != "" && !present[tag] {
			rawObs = append(rawObs, defOb)
			present[tag] = true
		}
	}
	rawConfig["outbounds"] = rawObs
}

func flattenRawOutboundsForV2612(rawConfig map[string]interface{}) {
	rawObs, ok := rawConfig["outbounds"].([]interface{})
	if !ok {
		return
	}
	for _, item := range rawObs {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		proto, _ := ob["protocol"].(string)
		if settings, ok := ob["settings"].(map[string]interface{}); ok && settings != nil {
			ob["settings"] = common.FlattenLegacyXrayOutboundSettings(proto, settings)
		}
	}
}

func resolveRawPrimaryProxyTarget(rawConfig, routingMap map[string]interface{}, spec *ast.ConfigSpec) (outboundTag, balancerTag string) {
	rawObs, _ := rawConfig["outbounds"].([]interface{})
	presentTags := make(map[string]bool, len(rawObs))
	var firstProxyTag string
	for _, item := range rawObs {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := ob["tag"].(string)
		if tag != "" {
			presentTags[tag] = true
		}
		proto := strings.ToLower(strings.TrimSpace(fmt.Sprint(ob["protocol"])))
		tagLower := strings.ToLower(tag)
		if firstProxyTag == "" && tag != "" &&
			proto != "freedom" && proto != "blackhole" && proto != "dns" && proto != "" &&
			tagLower != "direct" && tagLower != "block" && tagLower != "blocked" && tagLower != "dns-out" && tagLower != "api" {
			firstProxyTag = tag
		}
	}

	if spec != nil && spec.ServerNode != nil && spec.ServerNode.Name != "" && presentTags[spec.ServerNode.Name] {
		return spec.ServerNode.Name, ""
	}
	if presentTags["proxy"] {
		return "proxy", ""
	}
	if balancers, ok := routingMap["balancers"].([]interface{}); ok {
		for _, b := range balancers {
			if bMap, ok := b.(map[string]interface{}); ok {
				if bt, _ := bMap["tag"].(string); bt != "" {
					return "", bt
				}
			}
		}
	}
	return firstProxyTag, ""
}

func remapRawProxyRules(extraRules []map[string]interface{}, rawConfig, routingMap map[string]interface{}, spec *ast.ConfigSpec) {
	placeholderTag := "proxy"
	if spec != nil && spec.ServerNode != nil && spec.ServerNode.Name != "" {
		placeholderTag = spec.ServerNode.Name
	}
	targetTag, balancerTag := resolveRawPrimaryProxyTarget(rawConfig, routingMap, spec)
	if targetTag == "" && balancerTag == "" {
		return
	}
	for _, rule := range extraRules {
		obTag, _ := rule["outboundTag"].(string)
		if obTag == placeholderTag || obTag == "proxy" {
			if balancerTag != "" {
				delete(rule, "outboundTag")
				rule["balancerTag"] = balancerTag
			} else if targetTag != "" {
				rule["outboundTag"] = targetTag
			}
		}
	}
}

func ensureRawBalancerFallbacks(rawConfig map[string]interface{}) {
	routingMap, ok := rawConfig["routing"].(map[string]interface{})
	if !ok {
		return
	}
	balancers, ok := routingMap["balancers"].([]interface{})
	if !ok {
		return
	}
	for _, b := range balancers {
		bMap, ok := b.(map[string]interface{})
		if !ok {
			continue
		}
		if fallback, _ := bMap["fallbackTag"].(string); fallback != "" {
			continue
		}
		if selList, ok := bMap["selector"].([]interface{}); ok && len(selList) > 0 {
			if s, ok := selList[0].(string); ok && s != "" {
				bMap["fallbackTag"] = s
			}
		} else if selList, ok := bMap["selectors"].([]interface{}); ok && len(selList) > 0 {
			if s, ok := selList[0].(string); ok && s != "" {
				bMap["fallbackTag"] = s
			}
		}
	}
}

func (c *Compiler) compilePrimaryOrChainOutbounds(spec *ast.ConfigSpec, usedLocalPorts map[int]bool) (
	primaryOutbound map[string]interface{},
	chainOutbounds []map[string]interface{},
	bridgeInbounds []map[string]interface{},
	bridgeRoutingRules []map[string]interface{},
	allWarnings []matrix.NegotiationWarning,
	err error,
) {
	if len(spec.ChainNodes) >= 2 {
		for i, node := range spec.ChainNodes {
			adaptedNode, warnings, err := c.negotiator.Negotiate(node, ast.CoreXray, spec.CoreVersion, spec.StrictMode)
			if err != nil {
				return nil, nil, nil, nil, nil, fmt.Errorf("feature negotiation failed for chain hop %d: %w", i+1, err)
			}
			allWarnings = append(allWarnings, warnings...)

			tag := chainHopTag(i+1, node.Name)
			adaptedNode.Detour = ""
			adaptedNode.DialerProxy = ""

			var outboundObj map[string]interface{}
			if i > 0 && strings.EqualFold(adaptedNode.Protocol, ast.ProtoHysteria2) {
				prevTag := chainHopTag(i, spec.ChainNodes[i-1].Name)
				outboundObj, err = buildChainHysteria2Bridge(tag, prevTag, i+1, adaptedNode, spec.CoreVersion, spec.StrictMode, usedLocalPorts, &bridgeInbounds, &bridgeRoutingRules)
			} else {
				outboundObj, err = outbounds.BuildWithSpec(tag, adaptedNode, spec.CoreVersion, spec.StrictMode)
				if err == nil && i > 0 {
					attachDialerProxy(outboundObj, chainHopTag(i, spec.ChainNodes[i-1].Name))
				}
			}
			if err != nil {
				return nil, nil, nil, nil, nil, fmt.Errorf("failed to build chain hop %d outbound: %w", i+1, err)
			}
			chainOutbounds = append(chainOutbounds, outboundObj)
		}
		return nil, chainOutbounds, bridgeInbounds, bridgeRoutingRules, allWarnings, nil
	}

	if spec.ServerNode != nil {
		adaptedNode, warnings, err := c.negotiator.Negotiate(spec.ServerNode, ast.CoreXray, spec.CoreVersion, spec.StrictMode)
		if err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("feature negotiation failed for xray: %w", err)
		}
		allWarnings = append(allWarnings, warnings...)

		primaryTag := "proxy"
		if adaptedNode.Name != "" {
			primaryTag = adaptedNode.Name
		}
		primaryOutbound, err = outbounds.BuildWithSpec(primaryTag, adaptedNode, spec.CoreVersion, spec.StrictMode)
		if err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("failed to build xray primary outbound: %w", err)
		}
	}
	return primaryOutbound, nil, nil, nil, allWarnings, nil
}

func chainHopTag(hopNum int, name string) string {
	if name != "" {
		return fmt.Sprintf("chain-%d-%s", hopNum, name)
	}
	return fmt.Sprintf("chain-hop-%d", hopNum)
}

func buildChainHysteria2Bridge(
	tag, prevTag string,
	hopNum int,
	adaptedNode *ast.ServerProfile,
	coreVersion string,
	strictMode bool,
	usedLocalPorts map[int]bool,
	bridgeInbounds, bridgeRoutingRules *[]map[string]interface{},
) (map[string]interface{}, error) {
	nodeCopy := *adaptedNode
	nodeCopy.Detour = ""
	nodeCopy.DialerProxy = ""
	if !common.IsLoopbackHost(nodeCopy.Address) {
		origAddr := nodeCopy.Address
		origPort := common.ResolveHysteriaTargetPort(nodeCopy.Port, nodeCopy.PortHopping)
		if !strictMode && strings.TrimSpace(nodeCopy.SNI) == "" && strings.TrimSpace(nodeCopy.PinnedPeerCertSha256) == "" {
			nodeCopy.SNI = origAddr
		}
		bridgePort := common.AllocateFreeLocalUDPPort(usedLocalPorts)
		bridgeTag := fmt.Sprintf("hy2-udp-bridge-%d", hopNum)
		nodeCopy.Address = "127.0.0.1"
		nodeCopy.Port = bridgePort
		nodeCopy.PortHopping = ""

		*bridgeInbounds = append(*bridgeInbounds, map[string]interface{}{
			"tag":      bridgeTag,
			"port":     bridgePort,
			"listen":   "127.0.0.1",
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"address": origAddr,
				"port":    origPort,
				"network": "udp",
			},
		})
		*bridgeRoutingRules = append(*bridgeRoutingRules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{bridgeTag},
			"outboundTag": prevTag,
		})
	}
	return outbounds.BuildWithSpec(tag, &nodeCopy, coreVersion, strictMode)
}

func attachDialerProxy(outboundObj map[string]interface{}, prevTag string) {
	streamSettings, ok := outboundObj["streamSettings"].(map[string]interface{})
	if !ok || streamSettings == nil {
		streamSettings = make(map[string]interface{})
		outboundObj["streamSettings"] = streamSettings
	}
	sockopt, ok := streamSettings["sockopt"].(map[string]interface{})
	if !ok || sockopt == nil {
		sockopt = make(map[string]interface{})
		streamSettings["sockopt"] = sockopt
	}
	sockopt["dialerProxy"] = prevTag
}

func buildInitialOutbounds(primaryOutbound map[string]interface{}, chainOutbounds []map[string]interface{}) []map[string]interface{} {
	list := make([]map[string]interface{}, 0)
	if len(chainOutbounds) > 0 {
		// Put exit node (last hop) first so it becomes the default outbound for unmatched traffic
		list = append(list, chainOutbounds[len(chainOutbounds)-1])
		list = append(list, chainOutbounds[:len(chainOutbounds)-1]...)
	} else if primaryOutbound != nil {
		list = append(list, primaryOutbound)
	}
	return list
}

func appendDefaultOutbounds(outboundsList []map[string]interface{}, spec *ast.ConfigSpec) []map[string]interface{} {
	hasServerInbounds := spec != nil && len(spec.ServerInbounds) > 0
	present := make(map[string]bool, len(outboundsList))
	for _, ob := range outboundsList {
		if t, _ := ob["tag"].(string); t != "" {
			present[t] = true
		}
	}
	if !present["dns-out"] {
		outboundsList = append(outboundsList, map[string]interface{}{"protocol": "dns", "tag": "dns-out"})
	}
	if !present["direct"] {
		directOut := map[string]interface{}{"protocol": "freedom", "tag": "direct"}
		if spec != nil && spec.ClientInbound != nil {
			if st := strings.TrimSpace(spec.ClientInbound.DirectSendThrough); st != "" {
				directOut["sendThrough"] = st
			}
			if ifName := strings.TrimSpace(spec.ClientInbound.DirectInterface); ifName != "" {
				directOut["streamSettings"] = map[string]interface{}{
					"sockopt": map[string]interface{}{
						"interface": ifName,
					},
				}
			}
		}
		outboundsList = append(outboundsList, directOut)
	}
	if !present["block"] {
		outboundsList = append(outboundsList, map[string]interface{}{"protocol": "blackhole", "tag": "block"})
	}
	if !present["blocked"] {
		outboundsList = append(outboundsList, map[string]interface{}{"protocol": "blackhole", "tag": "blocked"})
	}
	if hasServerInbounds && !present["api"] {
		outboundsList = append(outboundsList, map[string]interface{}{"protocol": "blackhole", "tag": "api"})
	}
	return outboundsList
}

func buildLogConfig(spec *ast.ConfigSpec) map[string]interface{} {
	logLevel := strings.ToLower(strings.TrimSpace(spec.LogLevel))
	if logLevel == "warn" {
		logLevel = "warning"
	}
	if logLevel != "debug" && logLevel != "info" && logLevel != "warning" && logLevel != "error" && logLevel != "none" {
		logLevel = "warning"
	}

	logMap := map[string]interface{}{"loglevel": logLevel}
	if spec.AccessLog != "" {
		if spec.AccessLog == "console" || spec.AccessLog == "stdout" {
			logMap["access"] = ""
		} else {
			logMap["access"] = spec.AccessLog
		}
	} else if spec.LogPath != "" {
		logMap["access"] = spec.LogPath
	} else if logLevel == "warning" || logLevel == "error" || logLevel == "none" {
		logMap["access"] = "none"
	}

	if spec.ErrorLog != "" {
		if spec.ErrorLog == "console" || spec.ErrorLog == "stderr" {
			logMap["error"] = ""
		} else {
			logMap["error"] = spec.ErrorLog
		}
	} else if spec.LogPath != "" {
		logMap["error"] = spec.LogPath
	}
	if spec.DNSLog {
		logMap["dnsLog"] = true
	}
	return logMap
}

func applyServerStatsPolicy(configObj map[string]interface{}) {
	configObj["api"] = map[string]interface{}{
		"tag":      "api",
		"services": []string{"HandlerService", "LoggerService", "StatsService"},
	}
	configObj["stats"] = map[string]interface{}{}
	configObj["policy"] = map[string]interface{}{
		"system": map[string]interface{}{
			"statsInboundUplink":    true,
			"statsInboundDownlink":  true,
			"statsOutboundUplink":   true,
			"statsOutboundDownlink": true,
		},
		"levels": map[string]interface{}{
			"0": map[string]interface{}{
				"statsUserUplink":   true,
				"statsUserDownlink": true,
			},
		},
	}
}
