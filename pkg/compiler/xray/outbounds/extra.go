package outbounds

import (
	"fmt"
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func buildFreedomOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	settings := map[string]interface{}{}
	if node.DomainStrategy != "" {
		settings["domainStrategy"] = node.DomainStrategy
	}
	if node.Redirect != "" {
		settings["redirect"] = node.Redirect
	}
	if node.UserLevel > 0 {
		settings["userLevel"] = node.UserLevel
	}
	out := map[string]interface{}{
		"protocol": "freedom",
		"tag":      tag,
	}
	if len(settings) > 0 {
		out["settings"] = settings
	}
	return out, nil
}

func buildBlackholeOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	out := map[string]interface{}{
		"protocol": "blackhole",
		"tag":      tag,
	}
	if node.Extra != nil {
		if respType, ok := node.Extra["responseType"].(string); ok && respType != "" {
			out["settings"] = map[string]interface{}{
				"response": map[string]interface{}{"type": respType},
			}
		}
	}
	return out, nil
}

func buildLoopbackOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	inTag := strings.TrimSpace(node.InboundTag)
	if inTag == "" && node.Extra != nil {
		inTag, _ = node.Extra["inboundTag"].(string)
	}
	if inTag == "" {
		return nil, fmt.Errorf("outbound %q (loopback): inboundTag is required", tag)
	}
	return map[string]interface{}{
		"protocol": "loopback",
		"tag":      tag,
		"settings": map[string]interface{}{
			"inboundTag": inTag,
		},
	}, nil
}

func buildDNSOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	settings := map[string]interface{}{}
	if strings.TrimSpace(node.Address) != "" {
		settings["address"] = node.Address
	}
	if node.Port > 0 {
		settings["port"] = node.Port
	}
	if node.Extra != nil {
		if v, ok := node.Extra["nonIPQuery"].(string); ok && v != "" {
			settings["nonIPQuery"] = v
		}
	}
	out := map[string]interface{}{
		"protocol": "dns",
		"tag":      tag,
	}
	if len(settings) > 0 {
		out["settings"] = settings
	}
	return out, nil
}

func buildMasqueOutbound(tag string, node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	if strings.TrimSpace(node.Address) == "" {
		return nil, fmt.Errorf("outbound %q (masque): address is required", tag)
	}
	if node.Port <= 0 {
		return nil, fmt.Errorf("outbound %q (masque): port is required", tag)
	}
	if strictSNI && strings.TrimSpace(node.SNI) == "" {
		return nil, fmt.Errorf("outbound %q (masque): SNI (serverName) is required", tag)
	}

	settings := map[string]interface{}{
		"address": node.Address,
		"port":    node.Port,
	}
	if sk := common.FirstNonEmpty(node.SecretKey, node.PrivateKey); sk != "" {
		settings["secretKey"] = sk
	}
	if pk := common.FirstNonEmpty(node.PublicKey, node.PeerPublicKey); pk != "" {
		settings["publicKey"] = pk
	}
	if node.Endpoint != "" {
		settings["endpoint"] = node.Endpoint
	} else if len(node.LocalAddress) > 0 {
		settings["localAddress"] = node.LocalAddress
	}
	if node.MTU > 0 {
		settings["mtu"] = node.MTU
	}

	specCopy := *node
	specCopy.Transport = "masque"
	if specCopy.Security == "" {
		specCopy.Security = ast.SecurityTLS
	}
	if specCopy.SNI == "" && !strictSNI && net.ParseIP(strings.Trim(node.Address, "[]")) == nil {
		specCopy.SNI = node.Address
	}
	streamSettings, err := BuildStreamSettingsWithErr(&specCopy, strictSNI)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"protocol":       "masque",
		"tag":            tag,
		"settings":       settings,
		"streamSettings": streamSettings,
	}, nil
}
