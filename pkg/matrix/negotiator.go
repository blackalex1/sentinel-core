package matrix

import (
	"errors"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// NegotiationWarning represents an automatic adaptation or feature downgrade
type NegotiationWarning struct {
	Feature   Feature `json:"feature"`
	Message   string  `json:"message"`
	Action    string  `json:"action"`
}

// Negotiator resolves protocol and feature differences between server profiles and target proxy cores.
type Negotiator struct{}

// NewNegotiator creates a new Negotiator instance.
func NewNegotiator() *Negotiator {
	return &Negotiator{}
}

// AutoNegotiate is a convenience function that executes negotiation using a default Negotiator.
func AutoNegotiate(
	node *ast.ServerProfile,
	targetCore ast.TargetCore,
	version string,
	strictMode bool,
) (*ast.ServerProfile, []NegotiationWarning, error) {
	return NewNegotiator().Negotiate(node, targetCore, version, strictMode)
}

// Negotiate checks compatibility and performs graceful feature adaptation or strict failure.
func (n *Negotiator) Negotiate(
	node *ast.ServerProfile,
	targetCore ast.TargetCore,
	version string,
	strictMode bool,
) (*ast.ServerProfile, []NegotiationWarning, error) {
	if node == nil {
		return nil, nil, errors.New(i18n.TGlobal("ERR_SERVER_NODE_NIL"))
	}

	caps := GetCapabilities(targetCore, version)
	var warnings []NegotiationWarning

	// 1. Check Protocol Support
	if !caps.IsProtocolSupported(node.Protocol) {
		return nil, nil, errors.New(i18n.TGlobal("ERR_UNSUPPORTED_PROTOCOL_SUGGEST", targetCore, node.Protocol))
	}

	// Make a shallow copy of the node for adaptations
	adaptedNode := *node

	// 2. Negotiate Post-Quantum Cryptography & VLESS Encryption (ML-KEM / Kyber768 / vlessenc)
	if node.PostQuantum || (node.Encryption != "" && node.Encryption != "none") {
		if !caps.IsFeatureSupported(FeaturePostQuantumTLS) {
			if strictMode {
				return nil, nil, errors.New(i18n.TGlobal("ERR_PQ_STRICT_MODE", node.Name, targetCore, version))
			}
			// Graceful fallback: disable PQ flag and strip VLESS encryption for non-supporting cores
			adaptedNode.PostQuantum = false
			adaptedNode.Encryption = ""
			warnings = append(warnings, NegotiationWarning{
				Feature: FeaturePostQuantumTLS,
				Message: i18n.TGlobal("PQ_DOWNGRADED_SINGBOX", targetCore),
				Action:  "DOWNGRADED_TO_STANDARD_X25519",
			})
		}
	}

	// 3. Negotiate Reality Security
	if node.Security == ast.SecurityReality {
		if !caps.IsFeatureSupported(FeatureReality) {
			return nil, nil, errors.New(i18n.TGlobal("ERR_REALITY_UNSUPPORTED", targetCore, node.Protocol))
		}
		if targetCore == ast.CoreXray {
			// Xray only supports Reality over TCP/RAW, gRPC, and XHTTP
			t := strings.ToLower(node.Transport)
			if t == "ws" || t == "websocket" || t == "httpupgrade" || t == "h2" || t == "http" || t == "mkcp" || t == "kcp" || t == "hysteria" || t == "masque" {
				if strictMode {
					return nil, nil, errors.New(i18n.TGlobal("NEG_REALITY_STRICT_TRANSPORT"))
				}
				adaptedNode.Transport = "tcp"
				warnings = append(warnings, NegotiationWarning{
					Feature: FeatureReality,
					Message: i18n.TGlobal("NEG_REALITY_TRANSPORT_ADAPTED", t),
					Action:  "ADAPTED_TRANSPORT_TO_RAW_FOR_XRAY_REALITY",
				})
			}
		}
	}

	// 4. Negotiate XTLS Vision Flow
	if node.Flow != "" {
		if !caps.IsFeatureSupported(FeatureFlowVision) {
			if strictMode {
				return nil, nil, errors.New(i18n.TGlobal("ERR_FLOW_VISION_STRICT", targetCore, node.Flow))
			}
			adaptedNode.Flow = ""
			warnings = append(warnings, NegotiationWarning{
				Feature: FeatureFlowVision,
				Message: i18n.TGlobal("FLOW_VISION_STRIPPED", node.Flow, targetCore),
				Action:  "STRIPPED_UNSUPPORTED_FLOW",
			})
		}
	}

	// 5. Negotiate XHTTP transport (not supported in Sing-box; supported in Xray)
	if strings.EqualFold(adaptedNode.Transport, ast.TransportXHTTP) && !caps.IsFeatureSupported(FeatureXHTTP) {
		if strictMode {
			return nil, nil, errors.New(i18n.TGlobal("NEG_XHTTP_STRICT", string(targetCore)))
		}
		adaptedNode.Transport = ast.TransportTCP
		warnings = append(warnings, NegotiationWarning{
			Feature: FeatureXHTTP,
			Message: i18n.TGlobal("NEG_XHTTP_ADAPTED", string(targetCore)),
			Action:  "ADAPTED_XHTTP_TO_TCP",
		})
	}

	// Negotiate deprecated H2 HTTP transport for Xray-core -> XHTTP stream-one
	if targetCore == ast.CoreXray {
		t := strings.ToLower(adaptedNode.Transport)
		if t == "h2" || t == "http" {
			if strictMode {
				return nil, nil, errors.New(i18n.TGlobal("NEG_H2_STRICT"))
			}
			adaptedNode.Transport = ast.TransportXHTTP
			if adaptedNode.XHTTPMode == "" {
				adaptedNode.XHTTPMode = "stream-one"
			}
			warnings = append(warnings, NegotiationWarning{
				Feature: FeatureReality,
				Message: i18n.TGlobal("NEG_H2_MIGRATED_XHTTP"),
				Action:  "MIGRATED_H2_TO_XHTTP_STREAM_ONE",
			})
		}

		// Xray 26+ removed allowInsecure; warn when TLS / Hysteria2 specifies Insecure without PinnedPeerCertSha256,
		// and validate that PinnedPeerCertSha256 is hexadecimal (Xray rejects base64 pins via encoding/hex).
		isTLSTarget := strings.EqualFold(adaptedNode.Security, ast.SecurityTLS) || strings.EqualFold(adaptedNode.Protocol, ast.ProtoHysteria2)
		pin := strings.TrimSpace(adaptedNode.PinnedPeerCertSha256)
		if isTLSTarget && pin != "" && !isHexString(pin) {
			if strictMode {
				return nil, nil, errors.New("xray pinnedPeerCertSha256 must be a hex-encoded SHA-256 fingerprint (not base64)")
			}
			warnings = append(warnings, NegotiationWarning{
				Feature: FeaturePinnedCertSHA256,
				Message: "xray pinnedPeerCertSha256 expects hex-encoded certificate SHA-256 (non-hex input may fail Xray startup)",
				Action:  "XRAY_PIN_SHA256_NOT_HEX",
			})
		}
		if isTLSTarget && adaptedNode.Insecure && pin == "" {
			warnings = append(warnings, NegotiationWarning{
				Feature: FeaturePinnedCertSHA256,
				Message: i18n.TGlobal("NEG_XRAY_ALLOW_INSECURE_PIN"),
				Action:  "XRAY_ALLOW_INSECURE_REQUIRES_PIN_SHA256",
			})
		}
	}

	// 6. Negotiate HTTPUpgrade transport (Xray & Sing-box only; unsupported on Hysteria2 / WireGuard)
	if strings.EqualFold(adaptedNode.Transport, ast.TransportHTTPUpgrade) && !caps.IsFeatureSupported(FeatureHTTPUpgrade) {
		if strictMode {
			return nil, nil, errors.New(i18n.TGlobal("NEG_HTTPUPGRADE_STRICT", string(targetCore)))
		}
		fallbackTransport := ast.TransportTCP
		if targetCore == ast.CoreHysteria2 {
			fallbackTransport = ast.TransportQUIC
		}
		adaptedNode.Transport = fallbackTransport
		warnings = append(warnings, NegotiationWarning{
			Feature: FeatureHTTPUpgrade,
			Message: i18n.TGlobal("NEG_HTTPUPGRADE_ADAPTED", string(targetCore), fallbackTransport),
			Action:  "ADAPTED_HTTPUPGRADE",
		})
	}

	// 7. Negotiate Multiplex (Mux) support
	if adaptedNode.Mux && !caps.IsFeatureSupported(FeatureMux) {
		if strictMode {
			return nil, nil, errors.New(i18n.TGlobal("NEG_MUX_STRICT", string(targetCore)))
		}
		adaptedNode.Mux = false
		warnings = append(warnings, NegotiationWarning{
			Feature: FeatureMux,
			Message: i18n.TGlobal("NEG_MUX_DISABLED", string(targetCore)),
			Action:  "DISABLED_UNSUPPORTED_MUX",
		})
	}

	// 8. Negotiate Hysteria 2 obfuscation support (Gecko vs Salamander)
	if strings.EqualFold(adaptedNode.ObfsType, "gecko") {
		if !caps.IsFeatureSupported(FeatureGeckoObfs) {
			if strictMode {
				return nil, nil, errors.New(i18n.TGlobal("NEG_GECKO_STRICT", string(targetCore)))
			}
			adaptedNode.ObfsType = ""
			adaptedNode.ObfsPassword = ""
			warnings = append(warnings, NegotiationWarning{
				Feature: FeatureGeckoObfs,
				Message: i18n.TGlobal("NEG_GECKO_STRIPPED", string(targetCore)),
				Action:  "STRIPPED_UNSUPPORTED_GECKO",
			})
		}
	} else {
		hasSalamander := strings.EqualFold(adaptedNode.ObfsType, "salamander") ||
			(strings.EqualFold(adaptedNode.Protocol, ast.ProtoHysteria2) && adaptedNode.ObfsPassword != "")
		if hasSalamander && !caps.IsFeatureSupported(FeatureSalamander) {
			if strictMode {
				return nil, nil, errors.New(i18n.TGlobal("NEG_SALAMANDER_STRICT", string(targetCore)))
			}
			adaptedNode.ObfsType = ""
			adaptedNode.ObfsPassword = ""
			warnings = append(warnings, NegotiationWarning{
				Feature: FeatureSalamander,
				Message: i18n.TGlobal("NEG_SALAMANDER_STRIPPED", string(targetCore)),
				Action:  "STRIPPED_UNSUPPORTED_SALAMANDER",
			})
		}
	}

	// 9. Negotiate Port Hopping support
	if strings.TrimSpace(adaptedNode.PortHopping) != "" {
		if !caps.IsFeatureSupported(FeaturePortHopping) {
			if strictMode {
				return nil, nil, errors.New(i18n.TGlobal("NEG_PORTHOP_STRICT", string(targetCore)))
			}
			adaptedNode.PortHopping = ""
			warnings = append(warnings, NegotiationWarning{
				Feature: FeaturePortHopping,
				Message: i18n.TGlobal("NEG_PORTHOP_STRIPPED", string(targetCore)),
				Action:  "STRIPPED_UNSUPPORTED_PORT_HOPPING",
			})
		} else if targetCore == ast.CoreXray && version != "" && !isVersionGe(version, "26.10.0") {
			warnings = append(warnings, NegotiationWarning{
				Feature: FeaturePortHopping,
				Message: i18n.TGlobal("NEG_XRAY_PORTHOP_FALLBACK"),
				Action:  "XRAY_PORT_HOPPING_SINGLE_PORT_FALLBACK",
			})
		}
	}

	return &adaptedNode, warnings, nil
}

// isHexString checks whether s contains only hexadecimal characters (ignoring surrounding whitespace).
func isHexString(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		isUpperHex := c >= 'A' && c <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			return false
		}
	}
	return true
}
