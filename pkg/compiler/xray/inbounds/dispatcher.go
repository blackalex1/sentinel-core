package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/platform/android"
	"github.com/blackalex1/sentinel-core/pkg/platform/desktop"
)

// Build creates inbounds for Xray-core via modular per-protocol builders.
func Build(spec *ast.ConfigSpec) ([]map[string]interface{}, error) {
	inbounds := make([]map[string]interface{}, 0)

	// 1. Client Inbounds
	if spec.ClientInbound != nil {
		cb := spec.ClientInbound
		listenAddr := cb.ListenAddress
		if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}

		// SOCKS Inbound
		if cb.SocksPort > 0 {
			sniffing := map[string]interface{}{
				"enabled": false,
			}
			if !cb.SniffingDisabled && !cb.AuthEnabled {
				sniffing = map[string]interface{}{
					"enabled":      true,
					"destOverride": []string{"http", "tls", "quic"},
					"routeOnly":    true,
				}
			}

			socksIn := map[string]interface{}{
				"tag":      "socks-in",
				"port":     cb.SocksPort,
				"listen":   listenAddr,
				"protocol": "socks",
				"settings": map[string]interface{}{
					"udp":  true,
					"auth": "noauth",
				},
				"sniffing": sniffing,
			}

			if cb.AuthEnabled && cb.AuthUsername != "" {
				socksIn["settings"] = map[string]interface{}{
					"udp":  true,
					"auth": "password",
					"accounts": []map[string]interface{}{
						{
							"user": cb.AuthUsername,
							"pass": cb.AuthPassword,
						},
					},
				}
			}

			inbounds = append(inbounds, socksIn)
		}

		// HTTP Inbound
		if cb.HTTPPort > 0 {
			httpSettings := map[string]interface{}{
				"allowTransparent": false,
			}
			if cb.AuthEnabled && cb.AuthUsername != "" {
				httpSettings["accounts"] = []map[string]interface{}{
					{
						"user": cb.AuthUsername,
						"pass": cb.AuthPassword,
					},
				}
			}
			inbounds = append(inbounds, map[string]interface{}{
				"tag":      "http-in",
				"port":     cb.HTTPPort,
				"listen":   listenAddr,
				"protocol": "http",
				"settings": httpSettings,
				"sniffing": map[string]interface{}{
					"enabled":      true,
					"destOverride": []string{"http", "tls", "quic"},
				},
			})
		}

		// TUN Inbound (Strictly delegated to corresponding platform package)
		if cb.Mode == ast.InboundModeMobileVpn {
			inbounds = append(inbounds, android.BuildXrayAndroidTunInbound(cb))
		} else if cb.Mode == ast.InboundModeDesktopTun {
			inbounds = append(inbounds, desktop.BuildXrayDesktopTunInbound(cb))
		}

		// LAN / Hotspot Sharing Inbounds (HTTP & SOCKS)
		if cb.LanSharingEnabled {
			lanAddr := cb.LanListenAddress
			if lanAddr == "" {
				lanAddr = "0.0.0.0"
			}

			if cb.LanHTTPPort > 0 {
				httpSettings := map[string]interface{}{
					"allowTransparent": false,
				}
				if cb.LanAuthEnabled && cb.LanUsername != "" {
					httpSettings["accounts"] = []map[string]interface{}{
						{
							"user": cb.LanUsername,
							"pass": cb.LanPassword,
						},
					}
				}
				inbounds = append(inbounds, map[string]interface{}{
					"tag":      "lan-http-in",
					"port":     cb.LanHTTPPort,
					"listen":   lanAddr,
					"protocol": "http",
					"settings": httpSettings,
					"sniffing": map[string]interface{}{
						"enabled":      true,
						"destOverride": []string{"http", "tls", "quic"},
					},
				})
			}

			if cb.LanSocksPort > 0 {
				socksSettings := map[string]interface{}{
					"udp":  true,
					"auth": "noauth",
				}
				if cb.LanAuthEnabled && cb.LanUsername != "" {
					socksSettings["auth"] = "password"
					socksSettings["accounts"] = []map[string]interface{}{
						{
							"user": cb.LanUsername,
							"pass": cb.LanPassword,
						},
					}
				}
				inbounds = append(inbounds, map[string]interface{}{
					"tag":      "lan-socks-in",
					"port":     cb.LanSocksPort,
					"listen":   lanAddr,
					"protocol": "socks",
					"settings": socksSettings,
					"sniffing": map[string]interface{}{
						"enabled":      true,
						"destOverride": []string{"http", "tls", "quic"},
					},
				})
			}
		}
	}

	// 2. Server Inbounds (Modular per-protocol builders)
	strict := spec.StrictMode
	for _, sb := range spec.ServerInbounds {
		proto := strings.ToLower(sb.Protocol)
		var serverIn map[string]interface{}
		var err error

		switch proto {
		case "vless", "":
			serverIn, err = buildVLESSInbound(&sb, strict)
		case "shadowsocks":
			serverIn, err = buildShadowsocksInbound(&sb, strict)
		case "trojan":
			serverIn, err = buildTrojanInbound(&sb, strict)
		case "vmess":
			serverIn, err = buildVMessInbound(&sb, strict)
		case "wireguard", "wg":
			serverIn, err = buildWireGuardInbound(&sb)
		case "socks":
			serverIn, err = buildSOCKSInbound(&sb, strict)
		case "http":
			serverIn, err = buildHTTPInbound(&sb, strict)
		case "dokodemo-door", "tunnel":
			serverIn, err = buildDokodemoInbound(&sb)
		case "tun":
			serverIn, err = buildTunInbound(&sb)
		case "masque":
			serverIn, err = buildMasqueInbound(&sb, strict)
		case "hysteria2", "hysteria":
			serverIn, err = buildHysteria2Inbound(&sb, strict)
		default:
			return nil, fmt.Errorf("unsupported xray inbound protocol: %s", sb.Protocol)
		}
		if err != nil {
			return nil, err
		}

		if serverIn != nil {
			inbounds = append(inbounds, serverIn)
		}
	}

	if len(inbounds) == 0 {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":      "socks-in",
			"port":     10808,
			"listen":   "127.0.0.1",
			"protocol": "socks",
			"settings": map[string]interface{}{
				"udp":  true,
				"auth": "noauth",
			},
			"sniffing": map[string]interface{}{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
			},
		})
	}

	return inbounds, nil
}
