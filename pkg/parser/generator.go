package parser

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func formatHostPort(host string, port int) string {
	cleanHost := strings.Trim(host, "[]")
	if strings.Contains(cleanHost, ":") {
		return fmt.Sprintf("[%s]:%d", cleanHost, port)
	}
	return fmt.Sprintf("%s:%d", cleanHost, port)
}

// GenerateURI converts a ServerProfile into a canonical, RFC/Standard-compliant proxy link.
func GenerateURI(p *ast.ServerProfile) (string, error) {
	if p == nil {
		return "", fmt.Errorf("profile cannot be nil")
	}

	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	switch proto {
	case ast.ProtoVLESS:
		return generateVLESS(p)
	case ast.ProtoHysteria2, "hysteria":
		return generateHysteria2(p)
	case ast.ProtoHysteria1:
		return generateHysteria1(p)
	case ast.ProtoAnyTLS:
		return generateAnyTLS(p)
	case ast.ProtoNaive:
		return generateNaive(p)
	case ast.ProtoMixed:
		return generateSocks(p)
	case ast.ProtoTrojan:
		return generateTrojan(p)
	case ast.ProtoShadowsocks:
		return generateShadowsocks(p)
	case ast.ProtoVMess:
		return generateVMess(p)
	case ast.ProtoTUIC:
		return generateTUIC(p)
	case ast.ProtoShadowTLS:
		return generateShadowTLS(p)
	case ast.ProtoWireGuard, "wg":
		return generateWireGuard(p)
	case ast.ProtoSocks, "socks5":
		return generateSocks(p)
	case ast.ProtoHTTP, "https":
		return generateHTTP(p)
	default:
		return "", fmt.Errorf("unsupported protocol for URI generation: %s", proto)
	}
}
