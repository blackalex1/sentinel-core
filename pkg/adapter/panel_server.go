package adapter

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
)

func normalizeHysteriaLogLevel(raw string) string {
	lvl := strings.ToLower(strings.TrimSpace(raw))
	switch lvl {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error":
		return "error"
	default:
		return "debug"
	}
}

func normalizeCoreLogLevel(raw string) string {
	lvl := strings.ToLower(strings.TrimSpace(raw))
	switch lvl {
	case "trace", "debug", "info", "warn", "warning", "error":
		return lvl
	default:
		return "info"
	}
}

func compileHysteriaSnapshot(snap PanelSnapshot) (string, error) {
	var selected *PanelInboundRecord
	for i := range snap.Inbounds {
		ib := &snap.Inbounds[i]
		if isEnabledFlag(ib.Enable, true) && strings.ToLower(strings.TrimSpace(ib.Protocol)) == "hysteria2" {
			selected = ib
			break
		}
	}
	if selected == nil && len(snap.Inbounds) > 0 {
		selected = &snap.Inbounds[0]
	}
	if selected == nil {
		return "", fmt.Errorf("no enabled hysteria2 inbound found")
	}
	hyInbound := toHysteriaInboundSpec(*selected, snap.Settings, snap.OverrideAdminPort)
	dnsSpec := snap.OverrideDNSSpec
	if dnsSpec == nil {
		f := false
		dnsSpec = ResolveDNSSpec(ResolveDNSRequest{
			Settings:             snap.Settings,
			DefaultDirectServer:  "https://8.8.8.8/dns-query",
			SanitizeDirectDoH:    &f,
			CustomFallbackRemote: "https://dns.google/dns-query",
		})
	}
	return builder.BuildServerConfigFromSpec(&ast.ConfigSpec{
		TargetCore:     ast.CoreHysteria2,
		StrictMode:     snap.StrictMode,
		ServerInbounds: []ast.ServerInboundSpec{hyInbound},
		DNS:            dnsSpec,
		LogLevel:       normalizeHysteriaLogLevel(snap.Settings.HysteriaLogLevel),
	})
}

// CompilePanelServerConfig compiles full server configuration for xray, sing-box, or hysteria2 directly from a PanelSnapshot.
func CompilePanelServerConfig(snap PanelSnapshot) (string, error) {
	coreNorm := strings.ToLower(strings.TrimSpace(snap.TargetCore))
	if coreNorm == "singbox" || coreNorm == "sing-box" {
		coreNorm = string(ast.CoreSingBox)
	} else if coreNorm == "hysteria" || coreNorm == "hysteria2" || coreNorm == "hy2" {
		coreNorm = string(ast.CoreHysteria2)
	} else if coreNorm == "" {
		coreNorm = string(ast.CoreXray)
	}

	if coreNorm == string(ast.CoreHysteria2) {
		return compileHysteriaSnapshot(snap)
	}

	hysteriaOutTags := map[string]bool{}
	for _, ob := range snap.Outbounds {
		lp := strings.ToLower(strings.TrimSpace(ob.Protocol))
		if (lp == "hysteria" || lp == "hysteria2") && ob.Tag != "" {
			hysteriaOutTags[ob.Tag] = true
		}
	}

	standardInboundTags, serverInbounds, hyBridgeTagMap := compileSnapshotInbounds(snap, coreNorm)
	finalRules, sortedOutbounds, hasCustomObs := compileSnapshotRoutingAndOutbounds(snap, coreNorm, standardInboundTags, hysteriaOutTags, hyBridgeTagMap)

	dnsSpec := snap.OverrideDNSSpec
	if dnsSpec == nil {
		dnsSpec = ResolveDNSSpec(ResolveDNSRequest{Settings: snap.Settings})
	}
	if hasCustomObs {
		dnsSpec.FinalServer = "dns-remote"
	} else {
		dnsSpec.FinalServer = "dns-direct"
	}

	clashAPI := ""
	workDir := ""
	lvlRaw := snap.Settings.XrayLogLevel
	if coreNorm == string(ast.CoreSingBox) {
		clashAPI = "127.0.0.1:9090"
		workDir = snap.Settings.WorkDir
		lvlRaw = snap.Settings.SingboxLogLevel
	}

	return builder.BuildServerConfigFromSpec(&ast.ConfigSpec{
		TargetCore:      ast.TargetCore(coreNorm),
		StrictMode:      snap.StrictMode,
		ServerInbounds:  serverInbounds,
		Routing:         &ast.RoutingSpec{Rules: finalRules, Outbounds: sortedOutbounds},
		DNS:             dnsSpec,
		ClashAPIAddress: clashAPI,
		LogLevel:        normalizeCoreLogLevel(lvlRaw),
		AccessLog:       snap.Settings.XrayAccessLog,
		ErrorLog:        snap.Settings.XrayErrorLog,
		WorkDir:         workDir,
	})
}
