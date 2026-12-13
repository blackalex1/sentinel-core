package hysteria_test

import (
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/client"
	"github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/server"
)

func TestHysteria_RegressionFixes(t *testing.T) {
	sc := server.NewCompiler()

	// Password starting with http:// should not trigger webhook auth mode
	cfgPass, err := sc.CompileServer(ast.ServerInboundSpec{
		Port: 443,
		Clients: []ast.ServerInboundClient{
			{Password: "http://my-ordinary-password"},
		},
	}, 0)
	if err != nil {
		t.Fatalf("CompileServer failed: %v", err)
	}
	if !strings.Contains(cfgPass, `"type": "userpass"`) {
		t.Errorf("expected userpass auth mode even when password starts with http://, got:\n%s", cfgPass)
	}

	// Client ListenAddress and auth on socks5/http
	c := client.NewCompiler()
	cfgClient, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		ServerNode: &ast.ServerProfile{
			Protocol: ast.ProtoHysteria2,
			Address:  "hy2.example.com",
			Port:     443,
			Password: "secret",
		},
		ClientInbound: &ast.ClientInboundSpec{
			ListenAddress: "0.0.0.0",
			SocksPort:     10808,
			HTTPPort:      10809,
			AuthEnabled:   true,
			AuthUsername:  "u1",
			AuthPassword:  "p1",
		},
	})
	if err != nil {
		t.Fatalf("Client compile failed: %v", err)
	}
	if !strings.Contains(cfgClient, `"listen": "0.0.0.0:10808"`) ||
		!strings.Contains(cfgClient, `"listen": "0.0.0.0:10809"`) ||
		!strings.Contains(cfgClient, `"username": "u1"`) {
		t.Errorf("expected custom listen address and credentials in Hysteria2 client config:\n%s", cfgClient)
	}
}

func TestHysteriaV214_DecoupledObfsAndMasqueradeAndFeatures(t *testing.T) {
	sc := server.NewCompiler()

	// 1. Simultaneous gecko obfs + string masquerade + custom statusCode + headers + ECH + QUIC + ACL + Sniff + Prometheus
	spec := ast.ServerInboundSpec{
		Tag:                   "hy2-v214",
		Protocol:              ast.ProtoHysteria2,
		ListenAddress:         "0.0.0.0",
		Port:                  443,
		PortHop:               "20000-30000",
		CertMode:              "custom",
		CertPath:              "/etc/ssl/fullchain.pem",
		KeyPath:               "/etc/ssl/privkey.pem",
		SNI:                   "hy2.example.org",
		SNIGuard:              "strict",
		ClientCA:              "/etc/ssl/client-ca.pem",
		ECHKeyPath:            "/etc/hysteria/ech.pem",
		ObfsType:              "gecko",
		ObfsPassword:          "gecko-psk-secret",
		IgnoreClientBandwidth: true,
		DisableUDP:            true,
		UDPIdleTimeout:        "45s",
		SpeedTest:             true,
		TrafficStatsSecret:    "stats-secret-99",
		PrometheusListen:      "127.0.0.1:9100",
		PrometheusPath:        "/metrics",
		MasqType:              "string",
		MasqStatusCode:        403,
		MasqValue:             "Custom Blocked Page",
		MasqHeaders:           map[string]string{"X-Powered-By": "nginx"},
		MasqListenHTTP:        ":80",
		MasqListenHTTPS:       ":8443",
		MasqForceHTTPS:        true,
		QUIC: &ast.HysteriaQUICSpec{
			InitStreamReceiveWindow: 4194304,
			MaxStreamReceiveWindow:  8388608,
			InitConnReceiveWindow:   10485760,
			MaxConnReceiveWindow:    20971520,
			MaxIdleTimeout:          "25s",
			MaxIncomingStreams:      2048,
			DisablePathMTUDiscovery: true,
		},
		HysteriaSniff: &ast.HysteriaSniffSpec{
			Enable:        true,
			Timeout:       "3s",
			RewriteDomain: true,
		},
		HysteriaACL: &ast.HysteriaACLSpec{
			Inline: []string{"reject(geosite:category-ads)", "direct(geoip:private)"},
		},
	}

	cfg, err := sc.CompileServerWithOptions(spec, 20001, &ast.DNSSpec{DirectServer: "tls://1.1.1.1:853"}, true, "info")
	if err != nil {
		t.Fatalf("expected valid v2.14 config, got error: %v", err)
	}

	for _, want := range []string{
		`"listen": ":443,20000-30000"`,
		`"ignoreClientBandwidth": true`,
		`"type": "gecko"`,
		`"gecko":`,
		`"password": "gecko-psk-secret"`,
		`"type": "string"`,
		`"statusCode": 403`,
		`"content": "Custom Blocked Page"`,
		`"X-Powered-By": "nginx"`,
		`"listenHTTP": ":80"`,
		`"listenHTTPS": ":8443"`,
		`"forceHTTPS": true`,
		`"sniGuard": "strict"`,
		`"clientCA": "/etc/ssl/client-ca.pem"`,
		`"keyPath": "/etc/hysteria/ech.pem"`,
		`"disableUDP": true`,
		`"udpIdleTimeout": "45s"`,
		`"speedTest": true`,
		`"secret": "stats-secret-99"`,
		`"maxIncomingStreams": 2048`,
		`"disablePathMTUDiscovery": true`,
		`"rewriteDomain": true`,
		`"reject(geosite:category-ads)"`,
		`"type": "tls"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("expected snippet %q in server config:\n%s", want, cfg)
		}
	}

	// 2. ACME mode validation: requires domains; rejects empty domains; omits tls.cert/key
	if _, err := sc.CompileServerWithOptions(ast.ServerInboundSpec{
		Port:     443,
		CertMode: "acme",
	}, 0, nil, true); err == nil {
		t.Error("expected error when certMode=acme without domains")
	}

	acmeCfg, err := sc.CompileServerWithOptions(ast.ServerInboundSpec{
		Port:     443,
		CertMode: "acme",
		ACME: &ast.HysteriaACMESpec{
			Domains: []string{"hy.example.com"},
			Email:   "ops@example.com",
			CA:      "letsencrypt",
			Type:    "http",
			AltPort: 8080,
		},
	}, 0, nil, true)
	if err != nil {
		t.Fatalf("unexpected acme compile error: %v", err)
	}
	if !strings.Contains(acmeCfg, `"hy.example.com"`) || strings.Contains(acmeCfg, `"cert":`) {
		t.Errorf("expected ACME without static tls.cert, got:\n%s", acmeCfg)
	}

	// 3. Gecko PSK shorter than 4 bytes must fail loudly
	if _, err := sc.CompileServerWithOptions(ast.ServerInboundSpec{
		Port:         443,
		CertPath:     "/a.crt",
		KeyPath:      "/a.key",
		ObfsType:     "gecko",
		ObfsPassword: "abc",
	}, 0, nil, true); err == nil {
		t.Error("expected error when gecko PSK < 4 bytes")
	}

	// 4. StreamSettings.hysteria hydration & Client gecko + ech + hopInterval + fastOpen + lazy
	c := client.NewCompiler()
	cliCfg, _, err := c.Compile(&ast.ConfigSpec{
		TargetCore: ast.CoreHysteria2,
		StrictMode: true,
		ServerNode: &ast.ServerProfile{
			Protocol:      ast.ProtoHysteria2,
			Address:       "hy2.example.org",
			Port:          443,
			PortHopping:   "20000-30000",
			HopInterval:   "25s",
			Password:      "secret123",
			SNI:           "hy2.example.org",
			ECHConfigList: "AD7+DQA=",
			ObfsType:      "gecko",
			ObfsPassword:  "gecko-psk-secret",
			FastOpen:      true,
			Lazy:          true,
		},
	})
	if err != nil {
		t.Fatalf("client compile v2.14 failed: %v", err)
	}
	for _, want := range []string{`"ech": "AD7+DQA="`, `"hopInterval": "25s"`, `"fastOpen": true`, `"lazy": true`, `"gecko":`} {
		if !strings.Contains(cliCfg, want) {
			t.Errorf("expected snippet %q in client config:\n%s", want, cliCfg)
		}
	}
}
