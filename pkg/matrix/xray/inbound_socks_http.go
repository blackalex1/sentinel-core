package xray

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	xrfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/xray"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func GetSocksInboundCapability(lang string) types.ProtocolCapability {
	_ = i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:            ast.ProtoSocks,
		DisplayName:         "SOCKS5",
		Description:         "SOCKS5 inbound proxy server",
		DefaultPort:         1080,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "none",
		SupportedEngines:    []string{"xray-core", "sing-box"},
		SupportedTransports: []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp", "mkcp"},
		EngineTransports: map[string][]string{
			"xray-core": {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "mkcp"},
			"sing-box":  {"tcp"},
		},
		SupportedSecurity: []string{"none", "tls"},
		EngineSecurity: map[string][]string{
			"xray-core": {"none", "tls"},
			"sing-box":  {"none"},
		},
		Tabs:           []string{"basic", "protocol", "stream", "security", "sniffing", "advanced"},
		TabDefinitions: xrfields.BuildSocksTabDefinitions(lang),
	}
}

func GetHTTPInboundCapability(lang string) types.ProtocolCapability {
	_ = i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:            ast.ProtoHTTP,
		DisplayName:         "HTTP Proxy",
		Description:         "HTTP/HTTPS inbound proxy server",
		DefaultPort:         8080,
		DefaultTransport:    "tcp",
		DefaultSecurity:     "none",
		SupportedEngines:    []string{"xray-core", "sing-box"},
		SupportedTransports: []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp"},
		EngineTransports: map[string][]string{
			"xray-core": {"tcp", "ws", "grpc", "httpupgrade", "xhttp"},
			"sing-box":  {"tcp"},
		},
		SupportedSecurity: []string{"none", "tls"},
		EngineSecurity: map[string][]string{
			"xray-core": {"none", "tls"},
			"sing-box":  {"none", "tls"},
		},
		Tabs:           []string{"basic", "protocol", "stream", "security", "sniffing", "advanced"},
		TabDefinitions: xrfields.BuildHTTPTabDefinitions(lang),
	}
}

func GetDokodemoInboundCapability(lang string) types.ProtocolCapability {
	_ = i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:          ast.ProtoDokodemo,
		DisplayName:       "Dokodemo-door (Tunnel)",
		Description:       "Port forwarding / transparent proxy inbound",
		DefaultPort:       10080,
		SupportedEngines:  []string{"xray-core"},
		SupportedSecurity: []string{"none"},
		Tabs:              []string{"basic", "protocol", "sniffing", "advanced"},
		TabDefinitions:    xrfields.BuildDokodemoTabDefinitions(lang),
	}
}
