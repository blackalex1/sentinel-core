package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/common"
)

// Compiler compiles ServerInboundSpec into official Hysteria 2 server configuration.
type Compiler struct{}

// NewCompiler creates a new Hysteria 2 server compiler.
func NewCompiler() *Compiler {
	return &Compiler{}
}

// CompileServer builds official Hysteria 2 server config (with Webhook Auth and local Xray routing forward).
func (sc *Compiler) CompileServer(inbound ast.ServerInboundSpec, forwardToXraySocksPort int, logLevel ...string) (string, error) {
	return sc.CompileServerWithDNS(inbound, forwardToXraySocksPort, nil, logLevel...)
}

// CompileServerWithDNS builds official Hysteria 2 server config with custom DNS resolver.
func (sc *Compiler) CompileServerWithDNS(inbound ast.ServerInboundSpec, forwardToXraySocksPort int, dns *ast.DNSSpec, logLevel ...string) (string, error) {
	return sc.CompileServerWithOptions(inbound, forwardToXraySocksPort, dns, false, logLevel...)
}

// CompileServerWithOptions compiles official Hysteria 2 server config with optional strict validation.
func (sc *Compiler) CompileServerWithOptions(inbound ast.ServerInboundSpec, forwardToXraySocksPort int, dns *ast.DNSSpec, strictMode bool, logLevel ...string) (string, error) {
	hyStream := extractHysteriaStreamMap(inbound.StreamSettings)
	hydrateInboundFromHysteriaMap(&inbound, hyStream)

	if inbound.Port <= 0 || inbound.Port > 65535 {
		return "", fmt.Errorf("hysteria2 inbound port %d is out of range (1-65535)", inbound.Port)
	}

	listenAddr := buildListenAddress(inbound.ListenAddress, inbound.Port, inbound.PortHop)

	adminPort := inbound.AdminPort
	if adminPort <= 0 {
		adminPort = 10100 + (inbound.Port % 1000)
	}

	lvl := "info"
	if len(logLevel) > 0 && logLevel[0] != "" {
		lvl = logLevel[0]
	}

	trafficStats := map[string]interface{}{
		"listen": fmt.Sprintf("127.0.0.1:%d", adminPort),
	}
	if strings.TrimSpace(inbound.TrafficStatsSecret) != "" {
		trafficStats["secret"] = strings.TrimSpace(inbound.TrafficStatsSecret)
	}

	configObj := map[string]interface{}{
		"listen":       listenAddr,
		"trafficStats": trafficStats,
		"quic":         buildServerQUICConfig(inbound.QUIC),
		"log": map[string]interface{}{
			"level": lvl,
		},
		"resolver": common.BuildResolver(dns),
	}

	if err := applyServerTLSAndACME(configObj, &inbound, strictMode); err != nil {
		return "", err
	}

	if strings.TrimSpace(inbound.ECHKeyPath) != "" {
		configObj["ech"] = map[string]interface{}{
			"keyPath": strings.TrimSpace(inbound.ECHKeyPath),
		}
	}

	applyServerAuth(configObj, &inbound)

	if err := applyServerObfs(configObj, &inbound); err != nil {
		return "", err
	}

	if inbound.IgnoreClientBandwidth {
		configObj["ignoreClientBandwidth"] = true
	}

	bandwidthMap := make(map[string]interface{})
	if inbound.BandwidthUp != "" {
		bandwidthMap["up"] = inbound.BandwidthUp
	}
	if inbound.BandwidthDown != "" {
		bandwidthMap["down"] = inbound.BandwidthDown
	}
	if len(bandwidthMap) > 0 {
		configObj["bandwidth"] = bandwidthMap
	}

	if inbound.DisableUDP {
		configObj["disableUDP"] = true
	}
	if strings.TrimSpace(inbound.UDPIdleTimeout) != "" {
		configObj["udpIdleTimeout"] = strings.TrimSpace(inbound.UDPIdleTimeout)
	}
	if inbound.SpeedTest {
		configObj["speedTest"] = true
	}

	if err := applyServerMasquerade(configObj, &inbound, hyStream, strictMode); err != nil {
		return "", err
	}

	if inbound.HysteriaSniff != nil && inbound.HysteriaSniff.Enable {
		sniffObj := map[string]interface{}{
			"enable": true,
		}
		if strings.TrimSpace(inbound.HysteriaSniff.Timeout) != "" {
			sniffObj["timeout"] = strings.TrimSpace(inbound.HysteriaSniff.Timeout)
		}
		if inbound.HysteriaSniff.RewriteDomain {
			sniffObj["rewriteDomain"] = true
		}
		configObj["sniff"] = sniffObj
	}

	if aclObj := buildServerACLConfig(inbound.HysteriaACL); len(aclObj) > 0 {
		configObj["acl"] = aclObj
	}

	if promListen := strings.TrimSpace(inbound.PrometheusListen); promListen != "" {
		promObj := map[string]interface{}{
			"listen": promListen,
		}
		if promPath := strings.TrimSpace(inbound.PrometheusPath); promPath != "" {
			promObj["path"] = promPath
		}
		configObj["prometheus"] = promObj
	}

	// Outbound: Forward decrypted traffic into local Xray for full routing + any custom native Hysteria outbounds.
	socksPort := forwardToXraySocksPort
	if inbound.SocksPort > 0 {
		socksPort = inbound.SocksPort
	}
	var outbounds []map[string]interface{}
	if socksPort > 0 {
		socksMap := map[string]interface{}{
			"addr": fmt.Sprintf("127.0.0.1:%d", socksPort),
		}
		if inbound.SocksUsername != "" {
			socksMap["username"] = inbound.SocksUsername
		}
		if inbound.SocksPassword != "" {
			socksMap["password"] = inbound.SocksPassword
		}
		outbounds = append(outbounds, map[string]interface{}{
			"name":   "xray-routing",
			"type":   "socks5",
			"socks5": socksMap,
		})
	}
	for _, customOb := range inbound.HysteriaOutbounds {
		if len(customOb) > 0 {
			outbounds = append(outbounds, customOb)
		}
	}
	if len(outbounds) > 0 {
		configObj["outbounds"] = outbounds
	}

	jsonBytes, err := json.MarshalIndent(configObj, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal hysteria2 server config: %w", err)
	}

	return string(jsonBytes), nil
}

func buildListenAddress(listenAddress string, port int, portHop string) string {
	hostPrefix := ""
	trimmedAddr := strings.Trim(strings.TrimSpace(listenAddress), "[]")
	if trimmedAddr != "" && trimmedAddr != "0.0.0.0" && trimmedAddr != "::" {
		if strings.Contains(trimmedAddr, ":") {
			hostPrefix = "[" + trimmedAddr + "]"
		} else {
			hostPrefix = trimmedAddr
		}
	}

	hop := strings.TrimPrefix(strings.TrimSpace(portHop), ":")
	if hop != "" && (strings.Contains(hop, "-") || strings.Contains(hop, ",")) {
		if port > 0 && !portCoveredInHopSpec(port, hop) {
			return fmt.Sprintf("%s:%d,%s", hostPrefix, port, hop)
		}
		return fmt.Sprintf("%s:%s", hostPrefix, hop)
	}
	return fmt.Sprintf("%s:%d", hostPrefix, port)
}

func portCoveredInHopSpec(port int, hopSpec string) bool {
	for _, token := range strings.Split(hopSpec, ",") {
		part := strings.TrimSpace(token)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			startP, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			endP, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && port >= startP && port <= endP {
				return true
			}
		} else if p, err := strconv.Atoi(part); err == nil && p == port {
			return true
		}
	}
	return false
}

func buildServerQUICConfig(spec *ast.HysteriaQUICSpec) map[string]interface{} {
	initStream := uint64(8388608)
	maxStream := uint64(8388608)
	quic := map[string]interface{}{}
	if spec != nil {
		if spec.InitStreamReceiveWindow > 0 {
			initStream = spec.InitStreamReceiveWindow
		}
		if spec.MaxStreamReceiveWindow > 0 {
			maxStream = spec.MaxStreamReceiveWindow
		}
		if spec.InitConnReceiveWindow > 0 {
			quic["initConnReceiveWindow"] = spec.InitConnReceiveWindow
		}
		if spec.MaxConnReceiveWindow > 0 {
			quic["maxConnReceiveWindow"] = spec.MaxConnReceiveWindow
		}
		if strings.TrimSpace(spec.MaxIdleTimeout) != "" {
			quic["maxIdleTimeout"] = strings.TrimSpace(spec.MaxIdleTimeout)
		}
		if spec.MaxIncomingStreams > 0 {
			quic["maxIncomingStreams"] = spec.MaxIncomingStreams
		}
		if spec.DisablePathMTUDiscovery {
			quic["disablePathMTUDiscovery"] = true
		}
	}
	quic["initStreamReceiveWindow"] = initStream
	quic["maxStreamReceiveWindow"] = maxStream
	return quic
}
