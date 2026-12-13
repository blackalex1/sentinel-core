package adapter

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// PanelSettings contains normalized panel-level settings read from SQLite by the host orchestrator.
type PanelSettings struct {
	DNSPreset             string `json:"dnsPreset,omitempty"`
	DNSRemoteServer       string `json:"dnsRemoteServer,omitempty"`
	DNSDirectServer       string `json:"dnsDirectServer,omitempty"`
	DNSStrategy           string `json:"dnsStrategy,omitempty"`
	DNSCustomServers      string `json:"dnsCustomServers,omitempty"`
	PanelPort             int    `json:"panelPort,omitempty"`
	UseHTTPS              bool   `json:"useHttps,omitempty"`
	HysteriaInternalSecret string `json:"hysteriaInternalSecret,omitempty"`
	HysteriaCertPath      string `json:"hysteriaCertPath,omitempty"`
	HysteriaKeyPath       string `json:"hysteriaKeyPath,omitempty"`
	DecoyType             string `json:"decoyType,omitempty"`
	DecoyValue            string `json:"decoyValue,omitempty"`
	XrayLogLevel          string `json:"xrayLogLevel,omitempty"`
	SingboxLogLevel       string `json:"singboxLogLevel,omitempty"`
	HysteriaLogLevel      string `json:"hysteriaLogLevel,omitempty"`
	XrayAccessLog         string `json:"xrayAccessLog,omitempty"`
	XrayErrorLog          string `json:"xrayErrorLog,omitempty"`
	WorkDir               string `json:"workDir,omitempty"`
}

// ResolveDNSRequest controls DNS preset expansion and direct DoH sanitization.
type ResolveDNSRequest struct {
	Settings             PanelSettings `json:"settings"`
	DefaultDirectServer  string        `json:"defaultDirectServer,omitempty"`
	SanitizeDirectDoH    *bool         `json:"sanitizeDirectDoh,omitempty"`
	CustomFallbackRemote string        `json:"customFallbackRemote,omitempty"`
}

type dnsPresetEntry struct {
	remote  string
	direct  string
	extraIP string
}

var dnsPresets = map[string]dnsPresetEntry{
	"cloudflare": {"https://1.1.1.1/dns-query", "8.8.8.8", "1.1.1.1"},
	"google":     {"https://dns.google/dns-query", "8.8.8.8", "8.8.8.8"},
	"adguard":    {"https://dns.adguard-dns.com/dns-query", "8.8.8.8", "94.140.14.14"},
	"yandex":     {"https://77.88.8.8/dns-query", "77.88.8.8", "77.88.8.8"},
}

var singboxOnlyProtocols = map[string]bool{
	"hysteria":  true,
	"hysteria1": true,
	"hysteria2": true,
	"wireguard": true,
	"tuic":      true,
	"shadowtls": true,
	"anytls":    true,
	"mixed":     true,
	"naive":     true,
	"direct":    true,
	"redirect":  true,
	"tproxy":    true,
	"tun":       true,
}

var inboundSingboxOnlyProtocols = map[string]bool{
	"tuic":      true,
	"shadowtls": true,
	"anytls":    true,
	"mixed":     true,
	"naive":     true,
	"direct":    true,
	"redirect":  true,
	"tproxy":    true,
	"hysteria1": true,
}

// DetectBestEngine chooses the optimal outbound proxy engine ("sing-box" or "xray").
func DetectBestEngine(protocol, explicitCore string) string {
	coreNorm := strings.ToLower(strings.TrimSpace(explicitCore))
	if coreNorm == "singbox" || coreNorm == "sing-box" {
		return "sing-box"
	}
	if coreNorm == "xray" || coreNorm == "xray-core" {
		return "xray"
	}
	protoNorm := strings.ToLower(strings.TrimSpace(protocol))
	if singboxOnlyProtocols[protoNorm] {
		return "sing-box"
	}
	return "xray"
}

// DetectInboundCore resolves default server core ("hysteria", "singbox", or "xray") for an inbound protocol.
func DetectInboundCore(protocol, explicitCore string) string {
	coreNorm := strings.ToLower(strings.TrimSpace(explicitCore))
	switch coreNorm {
	case "hysteria", "hysteria2", "hy2":
		return "hysteria"
	case "singbox", "sing-box":
		return "singbox"
	case "xray", "xray-core":
		return "xray"
	}
	protoNorm := strings.ToLower(strings.TrimSpace(protocol))
	if protoNorm == "hysteria2" {
		return "hysteria"
	}
	if inboundSingboxOnlyProtocols[protoNorm] {
		return "singbox"
	}
	return "xray"
}

// ResolveDNSSpec expands DNS presets and strategy settings identically to the panel DNS resolver.
func ResolveDNSSpec(req ResolveDNSRequest) *ast.DNSSpec {
	s := req.Settings
	defaultDirect := strings.TrimSpace(req.DefaultDirectServer)
	if defaultDirect == "" {
		defaultDirect = "8.8.8.8"
	}
	sanitizeDirectDoH := true
	if req.SanitizeDirectDoH != nil {
		sanitizeDirectDoH = *req.SanitizeDirectDoH
	}
	customFallbackRemote := strings.TrimSpace(req.CustomFallbackRemote)
	if customFallbackRemote == "" {
		customFallbackRemote = "https://1.1.1.1/dns-query"
	}

	presetName := strings.ToLower(strings.TrimSpace(s.DNSPreset))
	if _, ok := dnsPresets[presetName]; !ok && presetName != "custom" {
		presetName = "google"
	}

	dnsRemote := strings.TrimSpace(s.DNSRemoteServer)
	if dnsRemote == "false" {
		dnsRemote = ""
	}
	dnsDirect := strings.TrimSpace(s.DNSDirectServer)
	if dnsDirect == "false" {
		dnsDirect = ""
	}

	dnsStrategy := strings.TrimSpace(s.DNSStrategy)
	switch dnsStrategy {
	case "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only":
	default:
		dnsStrategy = "ipv4_only"
	}

	if sanitizeDirectDoH {
		switch dnsDirect {
		case "https://8.8.8.8/dns-query", "https://8.8.8.8", "https://dns.google/dns-query":
			dnsDirect = defaultDirect
		}
	}

	var remote, direct string
	var servers []string

	if presetCfg, ok := dnsPresets[presetName]; ok {
		remote = dnsRemote
		if remote == "" {
			remote = presetCfg.remote
		}
		fallbackDirect := presetCfg.direct
		if !sanitizeDirectDoH {
			fallbackDirect = defaultDirect
		}
		if presetName == "yandex" && !sanitizeDirectDoH {
			fallbackDirect = "https://77.88.8.8/dns-query"
		}
		direct = dnsDirect
		if direct == "" {
			direct = fallbackDirect
		}
		servers = []string{remote, direct, presetCfg.extraIP}
	} else {
		remote = dnsRemote
		if remote == "" {
			remote = customFallbackRemote
		}
		direct = dnsDirect
		if direct == "" {
			direct = defaultDirect
		}
		rawCustom := strings.ReplaceAll(s.DNSCustomServers, "\n", ",")
		for _, part := range strings.Split(rawCustom, ",") {
			if tr := strings.TrimSpace(part); tr != "" {
				servers = append(servers, tr)
			}
		}
		if len(servers) == 0 {
			servers = []string{remote, direct}
		}
	}

	if direct == "" {
		direct = fmt.Sprintf("%s", defaultDirect)
	}

	return &ast.DNSSpec{
		RemoteServer: remote,
		DirectServer: direct,
		Strategy:     dnsStrategy,
		Servers:      servers,
	}
}
