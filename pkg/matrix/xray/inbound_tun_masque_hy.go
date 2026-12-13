package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	xrfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/xray"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func GetTunInboundCapability(lang string) types.ProtocolCapability {
	_ = i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:          ast.ProtoTun,
		DisplayName:       "TUN Interface",
		Description:       "Server L3 TUN virtual network interface",
		DefaultPort:       0,
		SupportedEngines:  []string{"xray-core", "sing-box"},
		SupportedSecurity: []string{"none"},
		Features:          []string{"tun_interface"},
		Tabs:              []string{"basic", "protocol", "sniffing", "advanced"},
		TabDefinitions:    xrfields.BuildTunTabDefinitions(lang),
	}
}

func GetMasqueInboundCapability(lang string) types.ProtocolCapability {
	_ = i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:            ast.ProtoMasque,
		DisplayName:         "MASQUE",
		Description:         "HTTP/3 MASQUE CONNECT-UDP/CONNECT-IP tunnel inbound",
		DefaultPort:         8443,
		DefaultTransport:    "masque",
		DefaultSecurity:     "tls",
		SupportedEngines:    []string{"xray-core"},
		SupportedTransports: []string{"masque"},
		EngineTransports:    map[string][]string{"xray-core": {"masque"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"xray-core": {"tls"}},
		Tabs:                []string{"basic", "protocol", "stream", "security", "sniffing", "advanced"},
		TabDefinitions:      xrfields.BuildMasqueTabDefinitions(lang),
	}
}

func GetXrayHysteriaInboundCapability(lang string) types.ProtocolCapability {
	_ = i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:            "hysteria",
		DisplayName:         "Hysteria 2 (Xray Native)",
		Description:         "Native Xray v26 Hysteria 2 QUIC inbound",
		DefaultPort:         8443,
		DefaultTransport:    "hysteria",
		DefaultSecurity:     "tls",
		SupportedEngines:    []string{"xray-core"},
		SupportedTransports: []string{"hysteria"},
		EngineTransports:    map[string][]string{"xray-core": {"hysteria"}},
		SupportedSecurity:   []string{"tls"},
		EngineSecurity:      map[string][]string{"xray-core": {"tls"}},
		Tabs:                []string{"basic", "protocol", "stream", "security", "sniffing", "advanced"},
		TabDefinitions:      xrfields.BuildHysteriaTabDefinitions(lang),
	}
}
