package hysteria

import (
	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	hyfields "github.com/blackalex1/sentinel-core/pkg/matrix/fields/hysteria"
	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func GetHysteria2Capability(lang string) types.ProtocolCapability {
	loc := i18n.Locale(lang)
	return types.ProtocolCapability{
		Protocol:            ast.ProtoHysteria2,
		DisplayName:         "Hysteria 2",
		Description:         i18n.T(loc, "PROTO_HYSTERIA2_DESC"),
		DefaultPort:         443,
		DefaultTransport:    "quic",
		DefaultSecurity:     "tls",
		SupportedEngines:    []string{"hysteria2", "sing-box"},
		SupportedTransports: []string{"quic"},
		SupportedSecurity:   []string{"tls"},
		EngineTransports: map[string][]string{
			"hysteria2": {"quic"},
			"sing-box":  {"quic"},
		},
		EngineSecurity: map[string][]string{
			"hysteria2": {"tls"},
			"sing-box":  {"tls"},
		},
		Features:       []string{"port_hopping", "salamander_obfs", "gecko_obfs", "bandwidth_up_down", "webhook_auth", "ech", "acme", "native_acl"},
		Tabs:           []string{"basic", "stream", "sniffing", "advanced"},
		TabDefinitions: hyfields.BuildHysteria2TabDefinitions(lang),
	}
}
