package outbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

// buildHysteria2OutboundWithStrict compiles an ast.ServerProfile into an Xray Hysteria 2 outbound.
func buildHysteria2OutboundWithStrict(tag string, node *ast.ServerProfile, coreVersion string, strictSNI bool) (map[string]interface{}, error) {
	includeUdpHop := common.SupportsXrayUdpHop(coreVersion)
	auth := node.Password
	if auth == "" {
		auth = node.UUID
	}
	if auth == "" {
		auth = node.Username
	}
	if node.Username != "" && node.Password != "" && !strings.Contains(node.Password, ":") {
		auth = node.Username + ":" + node.Password
	}

	tlsSettings := map[string]interface{}{}
	sni := strings.TrimSpace(node.SNI)
	if strictSNI && sni == "" && strings.TrimSpace(node.PinnedPeerCertSha256) == "" {
		return nil, fmt.Errorf("outbound %q (hysteria2): SNI (serverName) is required", tag)
	}
	if sni == "" && !strictSNI && strings.TrimSpace(node.PinnedPeerCertSha256) == "" {
		sni = node.Address
	}
	if sni != "" {
		tlsSettings["serverName"] = sni
	}
	if node.PinnedPeerCertSha256 != "" {
		tlsSettings["pinnedPeerCertSha256"] = node.PinnedPeerCertSha256
	}
	if len(node.ALPN) > 0 {
		tlsSettings["alpn"] = node.ALPN
	}
	fp := node.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	tlsSettings["fingerprint"] = fp
	if node.ECHConfigList != "" {
		tlsSettings["echConfigList"] = node.ECHConfigList
	}
	if len(node.Curves) > 0 {
		tlsSettings["curves"] = node.Curves
	}

	port := common.ResolveHysteriaTargetPort(node.Port, node.PortHopping)

	hysteriaSettings := map[string]interface{}{
		"version": 2,
		"auth":    auth,
	}

	streamSettings := map[string]interface{}{
		"network":          "hysteria",
		"security":         "tls",
		"tlsSettings":      tlsSettings,
		"hysteriaSettings": hysteriaSettings,
	}

	var udpMasks []map[string]interface{}
	if node.ObfsPassword != "" && (node.ObfsType == "" || strings.EqualFold(node.ObfsType, "salamander")) {
		udpMasks = append(udpMasks, map[string]interface{}{
			"type": "salamander",
			"settings": map[string]interface{}{
				"password": node.ObfsPassword,
			},
		})
	}
	// Emit udphop only when the target Xray version supports it (26.10+), and never on loopback bridge sockets.
	if includeUdpHop && node.PortHopping != "" && !common.IsLoopbackHost(node.Address) {
		udpMasks = append(udpMasks, map[string]interface{}{
			"type": "udphop",
			"settings": map[string]interface{}{
				"mode":     "intervalremote",
				"ports":    node.PortHopping,
				"interval": 30,
			},
		})
	}

	finalMask := map[string]interface{}{}
	if len(node.FinalMask) > 0 {
		finalMask = common.CloneMap(node.FinalMask)
	}
	if len(udpMasks) > 0 {
		finalMask["udp"] = udpMasks
	}
	brutalUp := common.FormatBrutalBandwidth(common.FirstNonEmpty(node.QuicBrutalUp, node.BandwidthUp))
	brutalDown := common.FormatBrutalBandwidth(common.FirstNonEmpty(node.QuicBrutalDown, node.BandwidthDown))
	if brutalUp != "" || brutalDown != "" {
		qp := map[string]interface{}{}
		if brutalUp != "" {
			qp["brutalUp"] = brutalUp
		}
		if brutalDown != "" {
			qp["brutalDown"] = brutalDown
		}
		finalMask["quicParams"] = qp
	}
	if len(finalMask) > 0 {
		streamSettings["finalmask"] = finalMask
	}

	outbound := map[string]interface{}{
		"tag":      tag,
		"protocol": "hysteria",
		"settings": map[string]interface{}{
			"version": 2,
			"address": node.Address,
			"port":    port,
		},
		"streamSettings": streamSettings,
	}

	return outbound, nil
}
