package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/platform/android"
	"github.com/blackalex1/sentinel-core/pkg/platform/desktop"
)

// Build generates inbounds based on spec.
func Build(spec *ast.ConfigSpec) []map[string]interface{} {
	inbounds, _, _, _ := BuildFull(spec)
	return inbounds
}

// BuildFull compiles Sing-box 1.14+ inbounds, WireGuard server endpoints, and ACME certificate_providers.
func BuildFull(spec *ast.ConfigSpec) ([]map[string]interface{}, []map[string]interface{}, []map[string]interface{}, error) {
	inbounds := make([]map[string]interface{}, 0)
	var endpoints []map[string]interface{}
	var certProviders []map[string]interface{}
	seenProviderTags := make(map[string]bool)

	addProvider := func(prov map[string]interface{}) {
		if prov == nil {
			return
		}
		tag, _ := prov["tag"].(string)
		if tag != "" {
			if seenProviderTags[tag] {
				return
			}
			seenProviderTags[tag] = true
		}
		certProviders = append(certProviders, prov)
	}

	// 1. Client Inbounds (TUN / SOCKS / HTTP)
	if spec.ClientInbound != nil {
		cb := spec.ClientInbound
		listenAddr := cb.ListenAddress
		if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}

		// SOCKS5 Inbound
		if cb.SocksPort > 0 {
			socksIn := map[string]interface{}{
				"type":        "socks",
				"tag":         "socks-in",
				"listen":      listenAddr,
				"listen_port": cb.SocksPort,
			}
			if cb.AuthEnabled && cb.AuthUsername != "" {
				socksIn["users"] = []map[string]interface{}{
					{
						"username": cb.AuthUsername,
						"password": cb.AuthPassword,
					},
				}
			}
			inbounds = append(inbounds, socksIn)
		}

		// HTTP Inbound
		if cb.HTTPPort > 0 {
			httpIn := map[string]interface{}{
				"type":        "http",
				"tag":         "http-in",
				"listen":      listenAddr,
				"listen_port": cb.HTTPPort,
			}
			if cb.AuthEnabled && cb.AuthUsername != "" {
				httpIn["users"] = []map[string]interface{}{
					{
						"username": cb.AuthUsername,
						"password": cb.AuthPassword,
					},
				}
			}
			inbounds = append(inbounds, httpIn)
		}

		// TUN Inbound (Strictly delegated to corresponding platform package)
		if cb.Mode == ast.InboundModeMobileVpn {
			inbounds = append(inbounds, android.BuildSingBoxAndroidTunInbound(cb))
		} else if cb.Mode == ast.InboundModeDesktopTun {
			inbounds = append(inbounds, desktop.BuildSingBoxDesktopTunInbound(cb))
		}

		// LAN / Hotspot Sharing Inbounds (HTTP & SOCKS)
		if cb.LanSharingEnabled {
			lanAddr := cb.LanListenAddress
			if lanAddr == "" {
				lanAddr = "0.0.0.0"
			}

			if cb.LanHTTPPort > 0 {
				httpIn := map[string]interface{}{
					"type":        "http",
					"tag":         "lan-http-in",
					"listen":      lanAddr,
					"listen_port": cb.LanHTTPPort,
				}
				if cb.LanAuthEnabled && cb.LanUsername != "" {
					httpIn["users"] = []map[string]interface{}{
						{
							"username": cb.LanUsername,
							"password": cb.LanPassword,
						},
					}
				}
				inbounds = append(inbounds, httpIn)
			}

			if cb.LanSocksPort > 0 {
				socksIn := map[string]interface{}{
					"type":        "socks",
					"tag":         "lan-socks-in",
					"listen":      lanAddr,
					"listen_port": cb.LanSocksPort,
				}
				if cb.LanAuthEnabled && cb.LanUsername != "" {
					socksIn["users"] = []map[string]interface{}{
						{
							"username": cb.LanUsername,
							"password": cb.LanPassword,
						},
					}
				}
				inbounds = append(inbounds, socksIn)
			}
		}
	}

	// 2. Server Inbounds (Modular per-protocol builders)
	strict := spec.StrictMode
	for _, sb := range spec.ServerInbounds {
		protoLower := strings.ToLower(strings.TrimSpace(sb.Protocol))
		var serverIn map[string]interface{}
		var acmeProv map[string]interface{}
		var err error

		switch protoLower {
		case ast.ProtoShadowsocks, "ss":
			serverIn = buildShadowsocksInbound(&sb)
		case ast.ProtoVLESS:
			serverIn, acmeProv, err = buildVLESSInboundStrict(&sb, strict)
		case ast.ProtoVMess:
			serverIn, acmeProv, err = buildVMessInboundStrict(&sb, strict)
		case ast.ProtoHysteria2, "hysteria":
			serverIn, acmeProv, err = buildHysteria2InboundStrict(&sb, strict)
		case ast.ProtoHysteria1:
			serverIn, acmeProv, err = buildHysteria1Inbound(&sb, strict)
		case ast.ProtoTrojan:
			serverIn, acmeProv, err = buildTrojanInboundStrict(&sb, strict)
		case ast.ProtoTUIC:
			serverIn, acmeProv, err = buildTUICInboundStrict(&sb, strict)
		case ast.ProtoShadowTLS:
			serverIn, err = buildShadowTLSInbound(&sb, strict)
		case ast.ProtoAnyTLS:
			serverIn, acmeProv, err = buildAnyTLSInbound(&sb, strict)
		case ast.ProtoNaive:
			serverIn, acmeProv, err = buildNaiveInbound(&sb, strict)
		case ast.ProtoHTTP:
			serverIn, acmeProv, err = buildHTTPOrMixedInbound("http", &sb, strict)
		case ast.ProtoSocks, "socks5":
			serverIn = buildSocksInbound(&sb)
		case ast.ProtoMixed:
			serverIn, acmeProv, err = buildHTTPOrMixedInbound("mixed", &sb, strict)
		case ast.ProtoDirect:
			serverIn = buildDirectInbound(&sb)
		case ast.ProtoRedirect:
			serverIn = buildRedirectInbound(&sb)
		case ast.ProtoTProxy:
			serverIn = buildTProxyInbound(&sb)
		case ast.ProtoTun:
			serverIn = buildServerTunInbound(&sb)
		case ast.ProtoWireGuard, "wg":
			endpoints = append(endpoints, buildWireGuardEndpointFromInbound(&sb))
		default:
			if strict {
				return nil, nil, nil, fmt.Errorf("unsupported sing-box inbound protocol: %s", sb.Protocol)
			}
			serverIn = map[string]interface{}{
				"type":        sb.Protocol,
				"tag":         sb.Tag,
				"listen":      inboundListenAddr(&sb),
				"listen_port": sb.Port,
			}
			tlsMap, prov, tlsErr := buildTLSFull(&sb, false, false)
			if tlsErr != nil {
				return nil, nil, nil, tlsErr
			}
			if tlsMap != nil {
				serverIn["tls"] = tlsMap
			}
			acmeProv = prov
			applyCommonOptions(serverIn, &sb)
		}

		if err != nil {
			return nil, nil, nil, err
		}
		if acmeProv != nil {
			addProvider(acmeProv)
		}
		if serverIn != nil {
			inbounds = append(inbounds, serverIn)
		}
	}

	if len(inbounds) == 0 && len(endpoints) == 0 {
		// Fallback default inbound
		inbounds = append(inbounds, map[string]interface{}{
			"type":        "socks",
			"tag":         "socks-in",
			"listen":      "127.0.0.1",
			"listen_port": 10808,
		})
	}

	return inbounds, endpoints, certProviders, nil
}
