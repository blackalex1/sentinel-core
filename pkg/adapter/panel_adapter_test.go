package adapter

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestResolveDNSSpec(t *testing.T) {
	spec := ResolveDNSSpec(ResolveDNSRequest{
		Settings: PanelSettings{
			DNSPreset:       "cloudflare",
			DNSStrategy:     "prefer_ipv4",
			DNSDirectServer: "https://8.8.8.8/dns-query",
		},
	})
	if spec.RemoteServer != "https://1.1.1.1/dns-query" {
		t.Fatalf("unexpected remote server: %s", spec.RemoteServer)
	}
	if spec.DirectServer != "8.8.8.8" {
		t.Fatalf("expected sanitized direct server 8.8.8.8, got: %s", spec.DirectServer)
	}
	if spec.Strategy != "prefer_ipv4" {
		t.Fatalf("unexpected strategy: %s", spec.Strategy)
	}
}

func TestIngestNormalizeAndCompilePanelOutbound(t *testing.T) {
	st, ss, prof, err := BuildCanonicalDBOutboundFromFlat("vless", map[string]interface{}{
		"host":          "edge.example.org",
		"port":          443,
		"uuid":          "11111111-1111-1111-1111-111111111111",
		"flow":          "xtls-rprx-vision",
		"network":       "tcp",
		"security":      "reality",
		"sni":           "yahoo.com",
		"publicKey":     "pbk-test",
		"shortId":       "1a2b",
		"mldsa65Verify": "verify-pqv-123",
	}, nil, nil)
	if err != nil {
		t.Fatalf("BuildCanonicalDBOutboundFromFlat failed: %v", err)
	}
	if prof.Mldsa65Verify != "verify-pqv-123" || prof.PublicKey != "pbk-test" {
		t.Fatalf("unexpected profile: %+v", prof)
	}
	ob, err := CompilePanelOutbound("xray", "vless", st, ss, "vless-rel")
	if err != nil {
		t.Fatalf("CompilePanelOutbound failed: %v", err)
	}
	if ob["tag"] != "vless-rel" {
		t.Fatalf("unexpected tag: %+v", ob)
	}
}

func TestCompilePanelServerConfig_AllCoresAndSync(t *testing.T) {
	// 1. Xray with Hysteria routingViaXray bridge + VLESS REALITY
	snapXray := PanelSnapshot{
		TargetCore: "xray",
		Inbounds: []PanelInboundRecord{
			{
				ID:            1,
				Port:          443,
				Protocol:      "vless",
				Core:          "xray",
				Enable:        1,
				Settings:      map[string]interface{}{"decryption": "none"},
				StreamSettings: map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": map[string]interface{}{"dest": "yahoo.com:443", "serverNames": []string{"yahoo.com"}, "privateKey": "priv", "publicKey": "pub", "shortIds": []string{"ab"}}},
				Clients:       []PanelClientRecord{{Email: "u1@test", ClientUUIDOrPwd: "11111111-1111-1111-1111-111111111111", Enable: 1}},
			},
			{
				ID:             2,
				Port:           8443,
				Protocol:       "hysteria2",
				Core:           "hysteria",
				Enable:         1,
				StreamSettings: map[string]interface{}{"hysteria": map[string]interface{}{"routingViaXray": true, "socksUsername": "su", "socksPassword": "sp"}},
			},
		},
		Outbounds: []PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "proxy-1", Protocol: "vless", Enable: 1, Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": "2.2.2.2", "port": 443, "users": []interface{}{map[string]interface{}{"id": "uuid-2", "encryption": "none"}}}}, "backup_outbounds": []string{"proxy-2"}}, StreamSettings: map[string]interface{}{"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "a.test"}}},
			{Tag: "proxy-2", Protocol: "vless", Enable: 1, Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": "3.3.3.3", "port": 443, "users": []interface{}{map[string]interface{}{"id": "uuid-3", "encryption": "none"}}}}}, StreamSettings: map[string]interface{}{"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "b.test"}}},
		},
		RoutingRules: []PanelRoutingRule{
			{OutboundTag: "proxy-1", InboundTags: []string{"inbound-2-socks"}, Domains: []string{"domain:sub.example.com", "domain:example.com"}, Users: []string{"should_clear"}, Enable: 1},
		},
		Settings: PanelSettings{DNSPreset: "google"},
	}

	xrJSON, err := CompilePanelServerConfig(snapXray)
	if err != nil {
		t.Fatalf("CompilePanelServerConfig xray failed: %v", err)
	}
	if !strings.Contains(xrJSON, "inbound-2-socks") || !strings.Contains(xrJSON, "proxy-2") {
		t.Fatalf("expected hysteria socks bridge and backup outbound closure in xray config:\n%s", xrJSON)
	}

	// 2. SyncCustomXrayHysteriaBridges
	customRaw := `{"inbounds":[{"tag":"user-in","port":1080,"protocol":"socks"}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	synced, changed, err := SyncCustomXrayHysteriaBridges(customRaw, snapXray.Inbounds)
	if err != nil || !changed || !strings.Contains(synced, "inbound-2-socks") {
		t.Fatalf("expected bridge injection, changed=%v err=%v out=%s", changed, err, synced)
	}

	// 3. SingBox failover group extraction
	failResp, err := ExtractSingBoxFailoverGroups(FailoverExtractRequest{
		Outbounds:          snapXray.Outbounds,
		CompiledConfigJSON: `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9099","secret":"sec-1"}}}`,
	})
	if err != nil || failResp.ClashAddr != "127.0.0.1:9099" || failResp.ClashSecret != "sec-1" || len(failResp.Groups) != 1 {
		t.Fatalf("unexpected failover extract result: %+v err=%v", failResp, err)
	}

	// 4. Hysteria2 compilation
	snapHy := PanelSnapshot{
		TargetCore: "hysteria2",
		Inbounds:   []PanelInboundRecord{snapXray.Inbounds[1]},
		Settings:   PanelSettings{HysteriaCertPath: "/tmp/h.crt", HysteriaKeyPath: "/tmp/h.key", HysteriaInternalSecret: "sec", PanelPort: 2053, DecoyType: "drop"},
	}
	hyJSON, err := CompilePanelServerConfig(snapHy)
	if err != nil || !strings.Contains(hyJSON, "127.0.0.1:20002") {
		t.Fatalf("expected hysteria2 config with socks outbound, err=%v out=%s", err, hyJSON)
	}
	var hyParsed map[string]interface{}
	if err := json.Unmarshal([]byte(hyJSON), &hyParsed); err != nil {
		t.Fatalf("invalid hysteria JSON: %v", err)
	}
}

func TestValidateInboundAndOutbound(t *testing.T) {
	ports := ParseHopPorts("30000-30002,30005")
	if len(ports) != 4 || ports[0] != 30000 || ports[3] != 30005 {
		t.Fatalf("unexpected hop ports: %v", ports)
	}

	// Port collision against existing inbound
	resCol := ValidateInbound(ValidateInboundRequest{
		Port:     443,
		Protocol: "vless",
		ExistingInbounds: []PanelInboundRecord{
			{ID: 1, Port: 443, Remark: "Main", Protocol: "vless"},
		},
		Lang: "en",
	})
	if resCol.Valid || !strings.Contains(resCol.Error, "already used") {
		t.Fatalf("expected port collision failure, got: %+v", resCol)
	}

	// Strict dry-run validation rejects missing SNI on REALITY
	resSem := ValidateInbound(ValidateInboundRequest{
		Port:          45123,
		Protocol:      "vless",
		Core:          "xray",
		StreamSettings: map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": map[string]interface{}{"dest": "yahoo.com:443"}},
		SkipPortCheck: true,
		Lang:          "en",
	})
	if resSem.Valid || !strings.Contains(resSem.Error, "SNI") {
		t.Fatalf("expected SNI error on REALITY inbound, got: %+v", resSem)
	}

	// Outbound strict form check
	resOut := ValidateOutbound(ValidateOutboundRequest{
		Remark:     "R1",
		Tag:        "t1",
		Protocol:   "vless",
		FlatValues: map[string]interface{}{"host": "1.2.3.4", "port": 443, "uuid": "u1", "security": "tls"},
		StrictForm: true,
		Lang:       "en",
	})
	if resOut.Valid || !strings.Contains(resOut.Error, "SNI") {
		t.Fatalf("expected SNI error on TLS outbound, got: %+v", resOut)
	}

	freeP, err := PickFreePort(PickFreePortRequest{PanelPort: 2053, ExcludePorts: []int{20000, 20001}})
	if err != nil || freeP < 20000 || freeP > 65535 || freeP == 20000 || freeP == 20001 {
		t.Fatalf("PickFreePort failed: port=%d err=%v", freeP, err)
	}
}

func TestPanelServerCascadeDetourAndDialerProxyClosure(t *testing.T) {
	// Test both Sing-box and Xray retain transitive entry/mid outbounds referenced only via detour / sockopt.dialerProxy
	for _, core := range []string{"singbox", "xray"} {
		snap := PanelSnapshot{
			TargetCore: core,
			Inbounds: []PanelInboundRecord{
				{ID: 1, Port: 14001, Protocol: "socks", Core: core, Enable: 1},
			},
			Outbounds: []PanelOutboundRecord{
				{
					Tag: "ob-entry", Protocol: "trojan", Enable: 1,
					Settings:       map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "198.51.100.1", "port": 443, "password": "pw1"}}},
					StreamSettings: map[string]interface{}{"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "entry.example.com"}},
				},
				{
					Tag: "ob-mid", Protocol: "vless", Enable: 1,
					Settings: map[string]interface{}{
						"vnext": []interface{}{map[string]interface{}{"address": "198.51.100.2", "port": 443, "users": []interface{}{map[string]interface{}{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none"}}}},
					},
					StreamSettings: map[string]interface{}{
						"network": "tcp", "security": "tls",
						"tlsSettings": map[string]interface{}{"serverName": "mid.example.com"},
						"sockopt":     map[string]interface{}{"dialerProxy": "ob-entry"},
					},
				},
				{
					Tag: "ob-exit", Protocol: "vless", Enable: 1,
					Settings: map[string]interface{}{
						"vnext":  []interface{}{map[string]interface{}{"address": "203.0.113.2", "port": 443, "users": []interface{}{map[string]interface{}{"id": "22222222-2222-4222-8222-222222222222", "encryption": "none"}}}},
						"detour": "ob-mid",
					},
					StreamSettings: map[string]interface{}{
						"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "exit.example.com"},
					},
				},
			},
			RoutingRules: []PanelRoutingRule{
				{OutboundTag: "ob-exit", Domains: []string{"domain:example.com"}, Enable: 1},
			},
			Settings: PanelSettings{DNSPreset: "google"},
		}
		outJSON, err := CompilePanelServerConfig(snap)
		if err != nil {
			t.Fatalf("CompilePanelServerConfig(%s) failed: %v", core, err)
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(outJSON), &parsed); err != nil {
			t.Fatalf("invalid compiled JSON for %s: %v", core, err)
		}
		outboundsRaw, _ := parsed["outbounds"].([]interface{})
		byTag := map[string]map[string]interface{}{}
		for _, item := range outboundsRaw {
			if m, ok := item.(map[string]interface{}); ok {
				if tag, _ := m["tag"].(string); tag != "" {
					byTag[tag] = m
				}
			}
		}
		for _, wantTag := range []string{"ob-entry", "ob-mid", "ob-exit"} {
			if _, ok := byTag[wantTag]; !ok {
				t.Fatalf("%s server config pruned dependency outbound %q:\n%s", core, wantTag, outJSON)
			}
		}
		if core == "xray" {
			so, _ := byTag["ob-exit"]["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
			if so["dialerProxy"] != "ob-mid" {
				t.Fatalf("expected xray ob-exit sockopt.dialerProxy=ob-mid, got %+v", byTag["ob-exit"])
			}
			if _, hasRawDetour := byTag["ob-exit"]["settings"].(map[string]interface{})["detour"]; hasRawDetour {
				t.Fatalf("expected raw detour cleaned from xray settings, got %+v", byTag["ob-exit"]["settings"])
			}
		} else {
			if byTag["ob-exit"]["detour"] != "ob-mid" || byTag["ob-mid"]["detour"] != "ob-entry" {
				t.Fatalf("expected singbox cascade ob-exit->ob-mid->ob-entry, got exit=%v mid=%v", byTag["ob-exit"]["detour"], byTag["ob-mid"]["detour"])
			}
		}
	}

	// BuildCanonicalDBOutboundFromFlat retains dialerProxy and writes canonical sockopt
	st, ss, prof, err := BuildCanonicalDBOutboundFromFlat("vless", map[string]interface{}{
		"tag":         "ob-rel",
		"host":        "203.0.113.2",
		"port":        443,
		"uuid":        "11111111-1111-4111-8111-111111111111",
		"dialerProxy": "ob-entry",
	}, nil, nil)
	if err != nil {
		t.Fatalf("BuildCanonicalDBOutboundFromFlat failed: %v", err)
	}
	if prof.DialerProxy != "ob-entry" || prof.Detour != "ob-entry" {
		t.Fatalf("expected DialerProxy and Detour preserved on canonical profile, got %+v", prof)
	}
	so, _ := ss["sockopt"].(map[string]interface{})
	if so["dialerProxy"] != "ob-entry" || st["dialerProxy"] != "ob-entry" {
		t.Fatalf("expected canonical sockopt & settings dialerProxy, got st=%+v ss=%+v", st, ss)
	}
}

func TestManualHysteria2Outbound_IsolatedFullReconcileParityAndRealityCleanup(t *testing.T) {
	// Simulate manual HY2 panel form payload with residual VLESS REALITY fields from prior modal state / engine switch.
	flat := map[string]interface{}{
		"tag":           "hy2-manual",
		"host":          "hy2.manual.example.com",
		"port":          443,
		"password":      "hy2-secret",
		"portHopping":   "40000-50000",
		"hopInterval":   "30s",
		"upMbps":        50,
		"downMbps":      150,
		"obfs":          "salamander",
		"obfsPassword":  "sal-pass",
		"sni":           "hy2.manual.example.com",
		"allowInsecure": false,
		"security":      "reality",
		"network":       "tcp",
		"publicKey":     "stale-reality-pbk",
		"shortId":       "1a2b",
		"spiderX":       "/",
		"mldsa65Verify": "stale-pqv",
		"realitySettings": map[string]interface{}{
			"serverName": "stale.reality.example.com",
			"publicKey":  "stale-reality-pbk",
		},
	}

	st, ss, prof, err := BuildCanonicalDBOutboundFromFlat("hysteria2", flat, nil, nil)
	if err != nil {
		t.Fatalf("BuildCanonicalDBOutboundFromFlat failed: %v", err)
	}
	if prof.Security != "tls" || prof.Transport != "quic" || prof.PublicKey != "" || prof.ShortID != "" || prof.SpiderX != "" || prof.Mldsa65Verify != "" {
		t.Fatalf("expected residual REALITY fields stripped from ingested HY2 profile, got %+v", prof)
	}
	if ss["security"] != "tls" || ss["network"] != "quic" || ss["realitySettings"] != nil {
		t.Fatalf("expected canonical HY2 streamSettings without realitySettings, got %+v", ss)
	}
	for _, forbiddenKey := range []string{"realitySettings", "publicKey", "shortId", "spiderX", "mldsa65Verify", "security", "network"} {
		if _, exists := st[forbiddenKey]; exists {
			t.Fatalf("expected key %q stripped from canonical HY2 settings, got %+v", forbiddenKey, st)
		}
	}

	isolated, err := CompilePanelOutbound("sing-box", "hysteria2", st, ss, "hy2-manual")
	if err != nil {
		t.Fatalf("CompilePanelOutbound(sing-box, hysteria2) failed: %v", err)
	}

	snap := PanelSnapshot{
		TargetCore: "singbox",
		Inbounds: []PanelInboundRecord{
			{ID: 1, Port: 12050, Protocol: "mixed", Core: "singbox", Enable: 1},
		},
		Outbounds: []PanelOutboundRecord{
			{Tag: "direct", Protocol: "freedom", Enable: 1},
			{Tag: "hy2-manual", Protocol: "hysteria2", Enable: 1, Settings: st, StreamSettings: ss},
		},
		RoutingRules: []PanelRoutingRule{
			{OutboundTag: "hy2-manual", Domains: []string{"domain:example.com"}, Enable: 1},
		},
		Settings: PanelSettings{DNSPreset: "google", WorkDir: t.TempDir()},
	}

	fullCfgJSON, err := CompilePanelServerConfig(snap)
	if err != nil {
		t.Fatalf("CompilePanelServerConfig(singbox) failed: %v", err)
	}
	snap.TargetCore = ""
	plan := PlanPanelReconcile(snap)
	if !plan.Success || plan.SingboxConfigJSON == "" {
		t.Fatalf("PlanPanelReconcile failed: success=%v warnings=%v err=%s", plan.Success, plan.Warnings, plan.Error)
	}

	extractOutboundByTag := func(cfgJSON, tag string) map[string]interface{} {
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
			t.Fatalf("unmarshal compiled config: %v", err)
		}
		for _, raw := range parsed["outbounds"].([]interface{}) {
			m := raw.(map[string]interface{})
			if m["tag"] == tag {
				return m
			}
		}
		t.Fatalf("missing outbound %q in config:\n%s", tag, cfgJSON)
		return nil
	}

	isoBytes, _ := json.Marshal(isolated)
	var isoNorm map[string]interface{}
	_ = json.Unmarshal(isoBytes, &isoNorm)
	fullOb := extractOutboundByTag(fullCfgJSON, "hy2-manual")
	reconcileOb := extractOutboundByTag(plan.SingboxConfigJSON, "hy2-manual")

	if !reflect.DeepEqual(isoNorm, fullOb) {
		t.Fatalf("isolated vs full HY2 compilation mismatch:\nisolated=%+v\nfull=%+v", isoNorm, fullOb)
	}
	if !reflect.DeepEqual(fullOb, reconcileOb) {
		t.Fatalf("full vs reconcile HY2 compilation mismatch:\nfull=%+v\nreconcile=%+v", fullOb, reconcileOb)
	}

	// Verify real sing-box binary check passes on the full compiled server config (including server_ports, hop_interval, obfs, up/down_mbps).
	validateWithRealSingboxBinary(t, "ManualHY2FullReconcile", fullCfgJSON)
}
