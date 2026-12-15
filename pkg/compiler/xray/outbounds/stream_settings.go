package outbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

// BuildStreamSettingsWithErr constructs the Xray streamSettings object (transport, TLS, Reality, FinalMask).
func BuildStreamSettingsWithErr(node *ast.ServerProfile, strictSNI bool) (map[string]interface{}, error) {
	network := strings.ToLower(strings.TrimSpace(node.Transport))
	if network == "" {
		if strings.EqualFold(node.Protocol, ast.ProtoMasque) {
			network = "masque"
		} else {
			network = "tcp"
		}
	}
	if network == "h2" || network == "http" {
		network = "xhttp"
	} else if network == "kcp" {
		network = "mkcp"
	}

	stream := map[string]interface{}{
		"network": network,
	}

	// Security: none, tls, reality
	security := strings.ToLower(strings.TrimSpace(node.Security))
	if security == "" {
		if node.PublicKey != "" {
			security = "reality"
		} else if node.SNI != "" || node.Insecure || node.PinnedPeerCertSha256 != "" || node.ECHConfigList != "" {
			security = "tls"
		} else {
			security = "none"
		}
	}
	stream["security"] = security

	if strictSNI && (security == "reality" || security == "tls") && strings.TrimSpace(node.SNI) == "" {
		return nil, fmt.Errorf("outbound %q (%s): SNI (serverName) is required", node.Name, strings.ToUpper(security))
	}

	fp := node.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	switch fp {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "qq", "360", "random", "randomized":
		// valid for xray
	default:
		fp = "chrome"
	}

	if security == "reality" {
		realitySettings := map[string]interface{}{
			"show":        false,
			"fingerprint": fp,
			"serverName":  node.SNI,
			"publicKey":   node.PublicKey,
			"shortId":     node.ShortID,
			"spiderX":     node.SpiderX,
		}
		if node.Mldsa65Verify != "" {
			realitySettings["mldsa65Verify"] = node.Mldsa65Verify
		}
		if node.PostQuantum {
			realitySettings["curves"] = crypto.DefaultPostQuantumCurves()
		}
		stream["realitySettings"] = realitySettings
	} else if security == "tls" {
		tlsSettings := map[string]interface{}{
			"fingerprint": fp,
			"serverName":  node.SNI,
		}
		if len(node.ALPN) > 0 {
			tlsSettings["alpn"] = node.ALPN
		}
		if node.PinnedPeerCertSha256 != "" {
			tlsSettings["pinnedPeerCertSha256"] = node.PinnedPeerCertSha256
		}
		if len(node.Curves) > 0 {
			tlsSettings["curves"] = node.Curves
		} else if node.PostQuantum {
			tlsSettings["curves"] = crypto.DefaultPostQuantumCurves()
		}
		if node.DisableSystemRoot {
			tlsSettings["disableSystemRoot"] = true
		}
		if node.ECHConfigList != "" {
			tlsSettings["echConfigList"] = node.ECHConfigList
		}
		if node.MinVersion != "" {
			tlsSettings["minVersion"] = node.MinVersion
		}
		if node.MaxVersion != "" {
			tlsSettings["maxVersion"] = node.MaxVersion
		}
		if node.CipherSuites != "" {
			tlsSettings["cipherSuites"] = node.CipherSuites
		}
		stream["tlsSettings"] = tlsSettings
	}

	switch network {
	case "tcp", "raw":
		if node.HeaderType == "http" || node.AcceptProxyProtocol {
			tcpSet := map[string]interface{}{}
			if node.AcceptProxyProtocol {
				tcpSet["acceptProxyProtocol"] = true
			}
			if node.HeaderType == "http" {
				tcpReq := map[string]interface{}{
					"version": "1.1",
					"method":  "GET",
					"path":    []string{common.FirstNonEmpty(node.Path, "/")},
				}
				hdrs := map[string]interface{}{}
				for k, v := range node.Headers {
					hdrs[k] = []string{v}
				}
				if node.Host != "" {
					hdrs["Host"] = []string{node.Host}
				}
				if len(hdrs) > 0 {
					tcpReq["headers"] = hdrs
				}
				tcpSet["header"] = map[string]interface{}{
					"type":    "http",
					"request": tcpReq,
				}
			}
			stream["tcpSettings"] = tcpSet
		}
	case "grpc":
		serviceName := node.ServiceName
		if serviceName == "" {
			serviceName = node.Path
		}
		grpcSettings := map[string]interface{}{
			"serviceName": serviceName,
		}
		if node.MultiMode {
			grpcSettings["multiMode"] = true
		}
		if node.Authority != "" {
			grpcSettings["authority"] = node.Authority
		} else if node.Host != "" {
			grpcSettings["authority"] = node.Host
		}
		if node.GRPCIdleTimeout > 0 {
			grpcSettings["idle_timeout"] = node.GRPCIdleTimeout
		}
		if node.GRPCHealthCheckTimeout > 0 {
			grpcSettings["health_check_timeout"] = node.GRPCHealthCheckTimeout
		}
		if node.GRPCPermitWithoutStream {
			grpcSettings["permit_without_stream"] = true
		}
		if node.GRPCInitialWindowsSize > 0 {
			grpcSettings["initial_windows_size"] = node.GRPCInitialWindowsSize
		}
		stream["grpcSettings"] = grpcSettings
	case "ws":
		wsSettings := map[string]interface{}{
			"path": node.Path,
		}
		wsHeaders := make(map[string]string)
		for k, v := range node.Headers {
			wsHeaders[k] = v
		}
		if node.Host != "" {
			wsHeaders["Host"] = node.Host
		}
		if len(wsHeaders) > 0 {
			wsSettings["headers"] = wsHeaders
		}
		if node.AcceptProxyProtocol {
			wsSettings["acceptProxyProtocol"] = true
		}
		stream["wsSettings"] = wsSettings
	case "httpupgrade":
		huSettings := map[string]interface{}{
			"path": common.FirstNonEmpty(node.Path, "/"),
		}
		if node.Host != "" {
			huSettings["host"] = node.Host
		}
		if len(node.Headers) > 0 {
			huSettings["headers"] = node.Headers
		}
		if node.AcceptProxyProtocol {
			huSettings["acceptProxyProtocol"] = true
		}
		stream["httpupgradeSettings"] = huSettings
	case "xhttp", "splithttp":
		mode := node.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		xhttpSettings := map[string]interface{}{
			"mode": mode,
		}
		if node.Path != "" {
			xhttpSettings["path"] = node.Path
		}
		if node.Host != "" {
			xhttpSettings["host"] = node.Host
		}
		if node.Extra != nil {
			if extraObj, ok := node.Extra["xhttpExtra"].(map[string]interface{}); ok && len(extraObj) > 0 {
				xhttpSettings["extra"] = extraObj
			}
		}
		stream["xhttpSettings"] = xhttpSettings
	case "mkcp":
		kcpSettings := map[string]interface{}{}
		hdrType := common.FirstNonEmpty(node.HeaderType, "none")
		kcpSettings["header"] = map[string]interface{}{"type": hdrType}
		if node.Seed != "" {
			kcpSettings["seed"] = node.Seed
		}
		if node.MKCPMTU > 0 {
			kcpSettings["mtu"] = node.MKCPMTU
		}
		if node.MKCPTTI > 0 {
			kcpSettings["tti"] = node.MKCPTTI
		}
		if node.MKCPUplinkCapacity > 0 {
			kcpSettings["uplinkCapacity"] = node.MKCPUplinkCapacity
		}
		if node.MKCPDownlinkCapacity > 0 {
			kcpSettings["downlinkCapacity"] = node.MKCPDownlinkCapacity
		}
		if node.MKCPReadBufferSize > 0 {
			kcpSettings["readBufferSize"] = node.MKCPReadBufferSize
		}
		if node.MKCPWriteBufferSize > 0 {
			kcpSettings["writeBufferSize"] = node.MKCPWriteBufferSize
		}
		if node.MKCPCongestion {
			kcpSettings["congestion"] = true
		}
		stream["kcpSettings"] = kcpSettings
	}

	if len(node.FinalMask) > 0 {
		stream["finalmask"] = common.CloneMap(node.FinalMask)
	}

	return stream, nil
}

// applyCommonOptions injects optional Xray sendThrough, mux, and streamSettings.sockopt fields.
func applyCommonOptions(out map[string]interface{}, node *ast.ServerProfile) {
	if out == nil || node == nil {
		return
	}

	if st := strings.TrimSpace(node.SendThrough); st != "" {
		out["sendThrough"] = st
	}

	if node.Mux || node.MuxConcurrency > 0 || node.XUDPConcurrency > 0 || node.XUDPProxyUDP443 != "" {
		muxCfg := map[string]interface{}{
			"enabled": node.Mux,
		}
		if node.MuxConcurrency > 0 {
			muxCfg["concurrency"] = node.MuxConcurrency
		} else if node.Mux {
			muxCfg["concurrency"] = 8
		}
		if node.XUDPConcurrency > 0 {
			muxCfg["xudpConcurrency"] = node.XUDPConcurrency
		}
		if node.XUDPProxyUDP443 != "" {
			muxCfg["xudpProxyUDP443"] = node.XUDPProxyUDP443
		}
		out["mux"] = muxCfg
	}

	sockopt := map[string]interface{}{}
	if node.SockoptMark > 0 {
		sockopt["mark"] = node.SockoptMark
	}
	if node.TCPFastOpen != nil {
		if b, ok := node.TCPFastOpen.(bool); ok && b {
			sockopt["tcpFastOpen"] = true
		} else if n, ok := node.TCPFastOpen.(int); ok && n > 0 {
			sockopt["tcpFastOpen"] = n
		}
	}
	dp := strings.TrimSpace(node.DialerProxy)
	if dp == "" {
		dp = strings.TrimSpace(node.Detour)
	}
	if dp != "" {
		sockopt["dialerProxy"] = dp
	}
	if node.InterfaceName != "" {
		sockopt["interface"] = node.InterfaceName
	}
	if node.DomainStrategy != "" {
		sockopt["domainStrategy"] = node.DomainStrategy
	}
	if node.TCPMptcp {
		sockopt["tcpMptcp"] = true
	}

	if len(sockopt) > 0 {
		stream, _ := out["streamSettings"].(map[string]interface{})
		if stream == nil {
			stream = map[string]interface{}{"network": "tcp", "security": "none"}
			out["streamSettings"] = stream
		}
		stream["sockopt"] = sockopt
	}
}
