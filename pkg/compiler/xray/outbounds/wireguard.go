package outbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

// buildWireGuardOutbound compiles an ast.ServerProfile into an Xray WireGuard outbound object.
func buildWireGuardOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	endpoint := fmt.Sprintf("%s:%d", node.Address, node.Port)
	if strings.Contains(node.Address, ":") && !strings.HasPrefix(node.Address, "[") {
		endpoint = fmt.Sprintf("[%s]:%d", strings.Trim(node.Address, "[]"), node.Port)
	}
	peers := []map[string]interface{}{
		{
			"publicKey": node.PeerPublicKey,
			"endpoint":  endpoint,
		},
	}
	if node.PreSharedKey != "" {
		peers[0]["preSharedKey"] = node.PreSharedKey
	}

	settings := map[string]interface{}{
		"secretKey": node.PrivateKey,
		"address":   node.LocalAddress,
		"peers":     peers,
	}
	if node.MTU > 0 {
		settings["mtu"] = node.MTU
	}
	if len(node.ReservedBytes) > 0 {
		settings["reserved"] = node.ReservedBytes
	}

	out := map[string]interface{}{
		"protocol": "wireguard",
		"tag":      tag,
		"settings": settings,
	}
	if len(node.FinalMask) > 0 {
		out["streamSettings"] = map[string]interface{}{
			"finalmask": common.CloneMap(node.FinalMask),
		}
	}
	return out, nil
}
