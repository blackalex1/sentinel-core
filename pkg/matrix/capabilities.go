package matrix

import (
	"strconv"
	"strings"
	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// Feature identifiers
type Feature string

const (
	FeaturePostQuantumTLS Feature = "post_quantum_tls" // X25519Kyber768 / ML-KEM
	FeaturePinnedCertSHA256 Feature = "pinned_peer_cert_sha256"
	FeatureReality        Feature = "reality"
	FeatureFlowVision     Feature = "flow_vision" // xtls-rprx-vision
	FeatureTUIC           Feature = "tuic_v5"
	FeatureShadowTLS      Feature = "shadowtls"
	FeatureHysteria2      Feature = "hysteria2"
	FeatureSalamander     Feature = "salamander_obfs"
	FeatureGeckoObfs      Feature = "gecko_obfs"
	FeatureECH            Feature = "ech"
	FeatureACME           Feature = "acme"
	FeaturePortHopping    Feature = "port_hopping"
	FeatureRuleSet        Feature = "rule_set_srs" // Sing-box 1.12+ binary rule sets
	FeatureXHTTP          Feature = "xhttp_splithttp"
	FeatureHTTPUpgrade    Feature = "http_upgrade"
	FeatureMux            Feature = "multiplex"
	FeatureClashAPI       Feature = "clash_api"
	FeatureRouting        Feature = "routing_rules"    // Complex domain/IP/Geo routing
	FeatureChainedInbound Feature = "chained_inbounds" // Multi-inbound to multi-outbound routing
	FeatureTun            Feature = "tun_interface"    // Native TUN / Wintun support
)

// CoreCapabilities defines supported features for a specific core and version range
type CoreCapabilities struct {
	Core            ast.TargetCore
	MinVersion      string
	MaxVersion      string
	SupportedProtos map[string]bool
	SupportedFeatures map[Feature]bool
}

// GetCapabilities returns the capability profile for a given target core and version
func GetCapabilities(core ast.TargetCore, version string) *CoreCapabilities {
	coreStr := strings.ToLower(string(core))

	switch coreStr {
	case "xray", "xray-core":
		return &CoreCapabilities{
			Core: ast.CoreXray,
			SupportedProtos: map[string]bool{
				ast.ProtoVLESS:       true,
				ast.ProtoVMess:       true,
				ast.ProtoTrojan:      true,
				ast.ProtoShadowsocks: true,
				ast.ProtoWireGuard:   true,
				ast.ProtoHysteria2:   true, // Supported via local loopback chain or native hysteria
				"hysteria":           true,
				ast.ProtoSocks:       true,
				"socks5":             true,
				ast.ProtoHTTP:        true,
				"https":              true,
				ast.ProtoDirect:      true,
				"freedom":            true,
				ast.ProtoBlock:       true,
				"blackhole":          true,
				ast.ProtoDokodemo:    true,
				"tunnel":             true,
				ast.ProtoTun:         true,
				ast.ProtoLoopback:    true,
				ast.ProtoMasque:      true,
				ast.ProtoDNS:         true,
			},
			SupportedFeatures: map[Feature]bool{
				FeaturePostQuantumTLS:   true, // Xray supports X25519MLKEM768 / PQ TLS
				FeaturePinnedCertSHA256: true, // Xray 26+ leaf cert SHA-256 pinning
				FeatureECH:              true, // Xray 26+ TLS ECH
				FeatureReality:          true,
				FeatureFlowVision:       true,
				FeatureSalamander:       true, // Xray 26+ Hysteria 2 finalmask.udp salamander
				FeaturePortHopping:      true, // Xray 26.10+ udphop or start-port fallback
				FeatureXHTTP:            true,
				FeatureHTTPUpgrade:      true,
				FeatureMux:              true,
				FeatureRouting:          true,
				FeatureChainedInbound:   true,
				FeatureTun:              true,
			},
		}

	case "singbox", "sing-box":
		isV112OrNewer := isVersionGe(version, "1.12.0")
		return &CoreCapabilities{
			Core: ast.CoreSingBox,
			SupportedProtos: map[string]bool{
				ast.ProtoVLESS:       true,
				ast.ProtoVMess:       true,
				ast.ProtoTrojan:      true,
				ast.ProtoShadowsocks: true,
				"ss":                 true,
				ast.ProtoShadowTLS:   true,
				ast.ProtoHysteria2:   true,
				"hysteria":           true,
				ast.ProtoHysteria1:   true,
				ast.ProtoTUIC:        true,
				ast.ProtoAnyTLS:      true,
				ast.ProtoNaive:       true,
				ast.ProtoWireGuard:   true,
				"wg":                 true,
				"warp":               true,
				ast.ProtoSocks:       true,
				"socks5":             true,
				ast.ProtoHTTP:        true,
				"https":              true,
				ast.ProtoMixed:       true,
				ast.ProtoRedirect:    true,
				ast.ProtoTProxy:      true,
				ast.ProtoTun:         true,
				ast.ProtoDirect:      true,
				"freedom":            true,
				ast.ProtoBlock:       true,
				"blackhole":          true,
			},
			SupportedFeatures: map[Feature]bool{
				FeaturePostQuantumTLS:   false, // Standard Sing-box does not yet enable Kyber curves by default
				FeaturePinnedCertSHA256: true,  // Sing-box OutboundTLS certificate_public_key_sha256
				FeatureReality:          true,
				FeatureFlowVision:       true,
				FeatureTUIC:             true,
				FeatureShadowTLS:        true,
				FeatureHysteria2:        true,
				FeatureSalamander:       true,
				FeatureGeckoObfs:        true,
				FeatureECH:              true,
				FeatureACME:             true,
				FeaturePortHopping:      true,
				FeatureHTTPUpgrade:      true,
				FeatureRuleSet:        isV112OrNewer,
				FeatureMux:            true,
				FeatureClashAPI:       true,
				FeatureRouting:        true,
				FeatureChainedInbound: true,
				FeatureTun:            true,
			},
		}

	case "hysteria", "hysteria2", "hy2":
		return &CoreCapabilities{
			Core: ast.CoreHysteria2,
			SupportedProtos: map[string]bool{
				ast.ProtoHysteria2: true,
				ast.ProtoDirect:    true,
				ast.ProtoBlock:     true,
			},
			SupportedFeatures: map[Feature]bool{
				FeatureHysteria2:        true,
				FeaturePinnedCertSHA256: true,
				FeatureSalamander:       true,
				FeatureGeckoObfs:        true,
				FeatureECH:              true,
				FeatureACME:             true,
				FeaturePortHopping:      true,
				FeatureRouting:          false, // Native Hysteria 2 client does not support routing table
				FeatureChainedInbound:   false, // Native Hysteria 2 client does not support chained inbounds
				FeatureTun:              false,
			},
		}

	case "wireguard", "wg":
		return &CoreCapabilities{
			Core: ast.CoreWireGuard,
			SupportedProtos: map[string]bool{
				ast.ProtoWireGuard: true,
			},
			SupportedFeatures: map[Feature]bool{},
		}

	default:
		return &CoreCapabilities{
			Core:              core,
			SupportedProtos:   map[string]bool{},
			SupportedFeatures: map[Feature]bool{},
		}
	}
}

// IsProtocolSupported checks if a protocol is supported by the target core
func (c *CoreCapabilities) IsProtocolSupported(proto string) bool {
	return c.SupportedProtos[strings.ToLower(proto)]
}

// IsFeatureSupported checks if a specific feature flag is supported
func (c *CoreCapabilities) IsFeatureSupported(feat Feature) bool {
	return c.SupportedFeatures[feat]
}

func parseVersionParts(v string) []int {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	if idx := strings.IndexAny(clean, "-+"); idx != -1 {
		clean = clean[:idx]
	}
	rawParts := strings.Split(clean, ".")
	parts := make([]int, 0, len(rawParts))
	for _, p := range rawParts {
		n, err := strconv.Atoi(p)
		if err != nil {
			n = 0
		}
		parts = append(parts, n)
	}
	return parts
}

func isVersionGe(actual, target string) bool {
	if actual == "" {
		return true // Default assume latest version if unspecified
	}
	aParts := parseVersionParts(actual)
	tParts := parseVersionParts(target)
	maxLen := len(aParts)
	if len(tParts) > maxLen {
		maxLen = len(tParts)
	}
	for i := 0; i < maxLen; i++ {
		av := 0
		if i < len(aParts) {
			av = aParts[i]
		}
		tv := 0
		if i < len(tParts) {
			tv = tParts[i]
		}
		if av != tv {
			return av > tv
		}
	}
	return true
}
