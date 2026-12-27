package client

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/common"
	"github.com/blackalex1/sentinel-core/pkg/matrix"
)

// Compiler compiles an ast.ConfigSpec into a complete native Hysteria 2 JSON/YAML client config.
type Compiler struct {
	negotiator *matrix.Negotiator
}

// NewCompiler creates a new Hysteria2 client compiler instance.
func NewCompiler() *Compiler {
	return &Compiler{
		negotiator: matrix.NewNegotiator(),
	}
}

// Compile compiles the given specification into a formatted JSON string for Hysteria 2.
func (c *Compiler) Compile(spec *ast.ConfigSpec) (string, []matrix.NegotiationWarning, error) {
	if spec == nil || spec.ServerNode == nil {
		return "", nil, fmt.Errorf("config spec and server node cannot be nil")
	}

	node := spec.ServerNode
	adaptedNode, warnings, err := c.negotiator.Negotiate(
		node,
		ast.CoreHysteria2,
		spec.CoreVersion,
		spec.StrictMode,
	)
	if err != nil {
		return "", nil, fmt.Errorf("feature negotiation failed for hysteria2: %w", err)
	}

	cleanAddr := strings.Trim(adaptedNode.Address, "[]")
	if strings.Contains(cleanAddr, ":") {
		cleanAddr = "[" + cleanAddr + "]"
	}
	serverAddr := fmt.Sprintf("%s:%d", cleanAddr, adaptedNode.Port)
	if adaptedNode.PortHopping != "" {
		serverAddr = fmt.Sprintf("%s:%s", cleanAddr, adaptedNode.PortHopping)
	}

	authPass := adaptedNode.Password
	if adaptedNode.Username != "" && adaptedNode.Password != "" {
		authPass = adaptedNode.Username + ":" + adaptedNode.Password
	} else if adaptedNode.Password == "" && adaptedNode.Username != "" {
		authPass = adaptedNode.Username
	}

	configObj := map[string]interface{}{
		"server": serverAddr,
		"auth":   authPass,
	}

	// Bandwidth
	bandwidthMap := make(map[string]interface{})
	if adaptedNode.BandwidthUp != "" {
		bandwidthMap["up"] = adaptedNode.BandwidthUp
	}
	if adaptedNode.BandwidthDown != "" {
		bandwidthMap["down"] = adaptedNode.BandwidthDown
	}
	if len(bandwidthMap) > 0 {
		configObj["bandwidth"] = bandwidthMap
	}

	// TLS Settings
	pinSHA256 := strings.TrimSpace(adaptedNode.PinnedPeerCertSha256)
	tlsMap := map[string]interface{}{
		// Hysteria 2 still checks the system CA trust store unless tls.insecure is true;
		// when pinSHA256 is set (e.g. self-signed certs), insecure must be enabled so
		// Hysteria 2 skips CA verification while enforcing the pinned certificate hash.
		"insecure": adaptedNode.Insecure || pinSHA256 != "",
	}
	if adaptedNode.SNI != "" {
		tlsMap["sni"] = adaptedNode.SNI
	} else if spec.StrictMode && pinSHA256 == "" {
		return "", nil, fmt.Errorf("hysteria2 outbound requires SNI (or pinSHA256 when connecting by IP)")
	}
	if pinSHA256 != "" {
		tlsMap["pinSHA256"] = pinSHA256
	}
	if adaptedNode.ECHConfigList != "" {
		tlsMap["ech"] = adaptedNode.ECHConfigList
	}
	configObj["tls"] = tlsMap

	// Obfuscation (Salamander / Gecko)
	if adaptedNode.ObfsPassword != "" && !strings.EqualFold(adaptedNode.ObfsType, "none") {
		obfsType := "salamander"
		if adaptedNode.ObfsType != "" {
			obfsType = adaptedNode.ObfsType
		}
		if strings.EqualFold(obfsType, "gecko") && len(adaptedNode.ObfsPassword) < 4 {
			return "", nil, fmt.Errorf("hysteria2 obfs.gecko requires PSK of at least 4 bytes")
		}
		configObj["obfs"] = map[string]interface{}{
			"type": obfsType,
			obfsType: map[string]interface{}{
				"password": adaptedNode.ObfsPassword,
			},
		}
	}

	if hopInt := strings.TrimSpace(adaptedNode.HopInterval); hopInt != "" {
		configObj["transport"] = map[string]interface{}{
			"type": "udp",
			"udp": map[string]interface{}{
				"hopInterval": hopInt,
			},
		}
	}

	if adaptedNode.FastOpen {
		configObj["fastOpen"] = true
	}
	if adaptedNode.Lazy {
		configObj["lazy"] = true
	}

	quicClient := buildClientQUICConfig(adaptedNode)
	if len(quicClient) > 0 {
		configObj["quic"] = quicClient
	}

	// Resolver (Encrypted DoH)
	configObj["resolver"] = common.BuildResolver(spec.DNS)

	// Inbounds (SOCKS5 / HTTP)
	if spec.ClientInbound != nil {
		cb := spec.ClientInbound
		listenHost := cb.ListenAddress
		if listenHost == "" {
			listenHost = "127.0.0.1"
		}
		if cb.SocksPort > 0 {
			socksCfg := map[string]interface{}{
				"listen": net.JoinHostPort(strings.Trim(listenHost, "[]"), fmt.Sprintf("%d", cb.SocksPort)),
			}
			if cb.AuthEnabled && cb.AuthUsername != "" {
				socksCfg["username"] = cb.AuthUsername
				socksCfg["password"] = cb.AuthPassword
			}
			configObj["socks5"] = socksCfg
		}
		if cb.HTTPPort > 0 {
			httpCfg := map[string]interface{}{
				"listen": net.JoinHostPort(strings.Trim(listenHost, "[]"), fmt.Sprintf("%d", cb.HTTPPort)),
			}
			if cb.AuthEnabled && cb.AuthUsername != "" {
				httpCfg["username"] = cb.AuthUsername
				httpCfg["password"] = cb.AuthPassword
			}
			configObj["http"] = httpCfg
		}
	} else {
		configObj["socks5"] = map[string]interface{}{
			"listen": "127.0.0.1:10808",
		}
	}

	jsonBytes, err := json.MarshalIndent(configObj, "", "  ")
	if err != nil {
		return "", nil, fmt.Errorf("failed to marshal hysteria config: %w", err)
	}

	return string(jsonBytes), warnings, nil
}

func buildClientQUICConfig(node *ast.ServerProfile) map[string]interface{} {
	q := map[string]interface{}{}
	if node.QUICInitStreamReceiveWindow > 0 {
		q["initStreamReceiveWindow"] = node.QUICInitStreamReceiveWindow
	}
	if node.QUICMaxStreamReceiveWindow > 0 {
		q["maxStreamReceiveWindow"] = node.QUICMaxStreamReceiveWindow
	}
	if node.QUICInitConnReceiveWindow > 0 {
		q["initConnReceiveWindow"] = node.QUICInitConnReceiveWindow
	}
	if node.QUICMaxConnReceiveWindow > 0 {
		q["maxConnReceiveWindow"] = node.QUICMaxConnReceiveWindow
	}
	if strings.TrimSpace(node.QUICMaxIdleTimeout) != "" {
		q["maxIdleTimeout"] = strings.TrimSpace(node.QUICMaxIdleTimeout)
	}
	if strings.TrimSpace(node.QUICKeepAlivePeriod) != "" {
		q["keepAlivePeriod"] = strings.TrimSpace(node.QUICKeepAlivePeriod)
	}
	if node.DisablePathMTUDiscovery {
		q["disablePathMTUDiscovery"] = true
	}
	return q
}
