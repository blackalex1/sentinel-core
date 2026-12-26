package outbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// Build converts an ast.ServerProfile into an Xray JSON outbound structure.
func Build(node *ast.ServerProfile) (map[string]interface{}, error) {
	tag := "proxy"
	if node != nil && node.Name != "" {
		tag = node.Name
	}
	return BuildWithTag(tag, node)
}

// BuildWithTag converts an ast.ServerProfile into an Xray JSON outbound structure with an explicit tag.
func BuildWithTag(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	return BuildWithCoreVersion(tag, node, "")
}

// BuildWithCoreVersion builds an Xray outbound tailored to coreVersion.
func BuildWithCoreVersion(tag string, node *ast.ServerProfile, coreVersion string) (map[string]interface{}, error) {
	return BuildWithSpec(tag, node, coreVersion, false)
}

// BuildWithSpec compiles an ast.ServerProfile into an Xray outbound with coreVersion and strictSNI flags.
func BuildWithSpec(tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	if node == nil {
		return nil, fmt.Errorf("node profile cannot be nil")
	}

	if tag == "" {
		tag = "proxy"
		if node.Name != "" {
			tag = node.Name
		}
	}

	proto := strings.ToLower(strings.TrimSpace(node.Protocol))
	var (
		out map[string]interface{}
		err error
	)

	switch proto {
	case ast.ProtoVLESS:
		out, err = buildVLESSOutboundWithStrict(tag, node, coreVersion, strictSNI)
	case ast.ProtoVMess:
		out, err = buildVMessOutboundWithStrict(tag, node, coreVersion, strictSNI)
	case ast.ProtoTrojan:
		out, err = buildTrojanOutboundWithStrict(tag, node, coreVersion, strictSNI)
	case ast.ProtoShadowsocks, "ss":
		out, err = buildShadowsocksOutboundWithCoreVersion(tag, node, coreVersion)
	case ast.ProtoWireGuard, "wg":
		out, err = buildWireGuardOutbound(tag, node)
	case ast.ProtoHysteria2, "hysteria":
		out, err = buildHysteria2OutboundWithStrict(tag, node, coreVersion, strictSNI)
	case ast.ProtoSocks, "socks5":
		out, err = buildSocksOutboundWithStrict(tag, node, coreVersion, strictSNI)
	case ast.ProtoHTTP, "https":
		out, err = buildHttpOutboundWithStrict(tag, node, coreVersion, strictSNI)
	case ast.ProtoMasque:
		out, err = buildMasqueOutbound(tag, node, strictSNI)
	case ast.ProtoLoopback:
		out, err = buildLoopbackOutbound(tag, node)
	case ast.ProtoDNS:
		out, err = buildDNSOutbound(tag, node)
	case ast.ProtoDirect, "freedom":
		out, err = buildFreedomOutbound(tag, node)
	case ast.ProtoBlock, "blackhole":
		out, err = buildBlackholeOutbound(tag, node)
	default:
		return nil, fmt.Errorf("unsupported protocol for xray-core outbound: %s", proto)
	}
	if err != nil {
		return nil, err
	}
	applyCommonOptions(out, node)
	return out, nil
}
