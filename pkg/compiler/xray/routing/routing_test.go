package routing

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func boolPtr(b bool) *bool {
	return &b
}

func TestBuildAndFinalize_RoutingRules(t *testing.T) {
	spec := &ast.ConfigSpec{
		ClientInbound: &ast.ClientInboundSpec{Mode: ast.InboundModeDesktopTun},
		ServerNode:    &ast.ServerProfile{Name: "edge-ru", Address: "198.51.100.10"},
		ServerInbounds: []ast.ServerInboundSpec{
			{Tag: "vless-in", Protocol: ast.ProtoVLESS, Port: 443},
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{
					Enabled:   boolPtr(true),
					Action:    ast.ActionDirect,
					Domains:   []string{"geosite:ru"},
					IPs:       []string{"geoip:ru"},
					Protocols: []string{"tcp", "bittorrent"},
					IPVersion: 6,
				},
				{
					Enabled:     boolPtr(false),
					OutboundTag: "ignored",
					Domains:     []string{"example.org"},
				},
			},
		},
	}

	balancers := []map[string]interface{}{{"tag": "bal-custom", "selector": []string{"ob-main"}}}
	final := Finalize(spec, []map[string]interface{}{
		{"type": "field", "outboundTag": "ob-main", "port": "8443"},
	}, balancers, map[string]string{"ob-main": "bal-custom"})

	rules := final["rules"].([]map[string]interface{})
	if len(rules) < 6 {
		t.Fatalf("expected compiled + finalized routing rules, got %d", len(rules))
	}
	if rules[0]["outboundTag"] != "api" {
		t.Errorf("expected first rule to target api inbound/outbound, got %+v", rules[0])
	}
	// Bridge rule targeting ob-main should be rewritten to balancerTag: bal-custom.
	if rules[1]["balancerTag"] != "bal-custom" {
		t.Errorf("expected balancerTag rewrite to bal-custom, got %+v", rules[1])
	}

	// Verify geosite:ru -> geosite:category-ru and ::/0 appended for IPv6.
	var foundCategoryRU, foundIPv6Direct, foundServerBypass bool
	for _, r := range rules {
		if doms, ok := r["domain"].([]string); ok {
			for _, d := range doms {
				if d == "geosite:category-ru" {
					foundCategoryRU = true
				}
			}
		}
		if ips, ok := r["ip"].([]string); ok {
			for _, ip := range ips {
				if ip == "::/0" && r["outboundTag"] == "direct" {
					foundIPv6Direct = true
				}
				if ip == "198.51.100.10" && r["outboundTag"] == "direct" {
					foundServerBypass = true
				}
			}
		}
	}
	if !foundCategoryRU || !foundIPv6Direct || !foundServerBypass {
		t.Errorf("missing expected compiled rules: category-ru=%v ipv6=%v serverBypass=%v", foundCategoryRU, foundIPv6Direct, foundServerBypass)
	}
}

func TestAppendRoutingOutbounds_SkipUnsupportedAndFailover(t *testing.T) {
	spec := &ast.ConfigSpec{
		CoreVersion: "v26.10.0",
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "unsupported-tuic",
					"protocol": ast.ProtoTUIC,
				},
				{
					"tag":      "main-vless",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"address":           "1.2.3.4",
						"port":              443,
						"id":                "11111111-1111-1111-1111-111111111111",
						"backup_outbounds":  []string{"bk-1"},
						"fallback_strategy": "priority",
					},
				},
			},
		},
	}

	var outboundsList []map[string]interface{}
	obs, balancers, backupMap, warnings, err := AppendRoutingOutbounds(spec, &outboundsList)
	if err != nil {
		t.Fatalf("AppendRoutingOutbounds failed: %v", err)
	}
	if len(warnings) != 1 || warnings[0].Action != "SKIPPED_UNSUPPORTED_OUTBOUND" {
		t.Errorf("expected unsupported protocol warning for tuic, got %+v", warnings)
	}
	if len(outboundsList) != 1 || outboundsList[0]["tag"] != "main-vless" {
		t.Fatalf("expected 1 compiled routing outbound, got %+v", outboundsList)
	}
	if len(balancers) != 1 || backupMap["main-vless"] != "balancer-main-vless" || obs == nil {
		t.Errorf("expected balancer and observatory for main-vless failover, got obs=%+v balancers=%+v map=%+v", obs, balancers, backupMap)
	}
}

func TestAppendRoutingOutbounds_NormalizationsMuxSockoptAndChainRouting(t *testing.T) {
	spec := &ast.ConfigSpec{
		CoreVersion: "v26.10.0",
		ChainNodes: []*ast.ServerProfile{
			{Name: "hop1", Address: "relay.example.com", Port: 443},
			{Name: "exit-node", Address: "exit.example.com", Port: 443},
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionBlock,
			Outbounds: []map[string]interface{}{
				{
					"tag":      "hy2-norm",
					"protocol": "hysteria2",
					"settings": map[string]interface{}{
						"address":      "hy2.example.com",
						"port":         "20000-20010",
						"password":     "pw",
						"up_mbps":      50,
						"down_mbps":    100,
						"obfs":         map[string]interface{}{"type": "salamander", "password": "obpw"},
						"port_hopping": "20000-30000",
						"mux":          true,
						"muxConcurrency": 8,
						"xudpConcurrency": 16,
						"xudpProxyUDP443": "reject",
						"mark":         100,
						"tcpFastOpen":  true,
						"dialerProxy":  "hop-1",
						"interface":    "eth0",
						"tcpMptcp":     true,
						"domainStrategy": "UseIPv4",
						"finalmask":    map[string]interface{}{"custom": true},
					},
					"streamSettings": map[string]interface{}{
						"tlsSettings": map[string]interface{}{
							"allowInsecure": true,
							"alpn":          "h2,http/1.1",
							"curves":        "X25519",
						},
					},
				},
				{
					"tag":      "bh-norm",
					"protocol": "block",
					"settings": map[string]interface{}{"responseType": "http"},
				},
				{
					"tag":      "mq-norm",
					"protocol": "masque",
					"settings": map[string]interface{}{"address": "mq.example.com", "port": 443},
				},
				{
					"tag":      "socks-flat",
					"protocol": "socks5",
					"settings": map[string]interface{}{"address": "127.0.0.1", "port": 1080},
					"streamSettings": map[string]interface{}{"network": "h2"},
				},
				{
					"tag":      "vless-vnext",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "v.example.com",
								"port":    443,
								"users":   []interface{}{map[string]interface{}{"id": "u1", "flow": "xtls-rprx-vision"}},
							},
							map[string]interface{}{
								"address": "v2.example.com",
								"port":    443,
							},
						},
					},
					"streamSettings": map[string]interface{}{"network": "kcp", "security": "none"},
				},
				{
					"tag":      "proxy",
					"protocol": "direct",
				},
			},
			Rules: []ast.RoutingRule{
				{
					Enabled:     boolPtr(true),
					OutboundTag: "proxy",
					Ports:       []string{"443"},
					Users:       []string{"alice@test"},
					InboundTags: []string{"socks-in"},
					NetworkProtocols: []string{"udp", "quic"},
				},
				{
					Enabled: boolPtr(true),
					Action:  ast.ActionProxy,
					Domains: []string{"example.com"},
				},
			},
		},
	}

	var outboundsList []map[string]interface{}
	_, _, _, warnings, err := AppendRoutingOutbounds(spec, &outboundsList)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("unexpected AppendRoutingOutbounds error=%v warnings=%+v", err, warnings)
	}
	byTag := make(map[string]map[string]interface{}, len(outboundsList))
	for _, ob := range outboundsList {
		byTag[ob["tag"].(string)] = ob
	}

	// Verify hysteria2 normalization (udphop, brutal, mux, sockopt, TLS allowInsecure stripped).
	hy2 := byTag["hy2-norm"]
	hyStream := hy2["streamSettings"].(map[string]interface{})
	hyFM := hyStream["finalmask"].(map[string]interface{})
	hyTLS := hyStream["tlsSettings"].(map[string]interface{})
	if hy2["protocol"] != "hysteria" || hy2["mux"] == nil || hyStream["sockopt"] == nil || hyFM["quicParams"] == nil || hyTLS["allowInsecure"] != nil {
		t.Errorf("unexpected normalized hy2 outbound: %+v", hy2)
	}
	if byTag["bh-norm"]["protocol"] != "blackhole" || byTag["mq-norm"]["streamSettings"].(map[string]interface{})["network"] != "masque" {
		t.Errorf("unexpected blackhole/masque normalization: bh=%+v mq=%+v", byTag["bh-norm"], byTag["mq-norm"])
	}
	if socksStream := byTag["socks-flat"]["streamSettings"].(map[string]interface{}); socksStream["network"] != "xhttp" {
		t.Errorf("expected h2 normalized to xhttp on socks-flat, got %+v", socksStream)
	}

	// VLESS without TLS/REALITY strips flow and injects default encryption/users.
	vlStream := byTag["vless-vnext"]["streamSettings"].(map[string]interface{})
	if vlStream["network"] != "mkcp" {
		t.Errorf("expected kcp normalized to mkcp, got %+v", vlStream)
	}
	vnext := byTag["vless-vnext"]["settings"].(map[string]interface{})["vnext"].([]interface{})
	firstUser := vnext[0].(map[string]interface{})["users"].([]interface{})[0].(map[string]interface{})
	if _, hasFlow := firstUser["flow"]; hasFlow || firstUser["encryption"] != "none" {
		t.Errorf("expected flow stripped and encryption=none defaulted, got %+v", firstUser)
	}

	// Verify chain direct rule for ChainNodes[0] domain, custom "proxy" outbound preserved, ActionProxy -> chain-2-exit-node, DefaultAction -> block.
	built := Build(spec)
	rules := built["rules"].([]map[string]interface{})
	var foundChainDirectDomain, foundCustomProxy, foundChainExit, foundDefaultBlock bool
	for _, r := range rules {
		if doms, ok := r["domain"].([]string); ok && len(doms) == 1 && doms[0] == "relay.example.com" && r["outboundTag"] == "direct" {
			foundChainDirectDomain = true
		}
		if r["outboundTag"] == "proxy" && r["port"] == "443" {
			foundCustomProxy = true
		}
		if r["outboundTag"] == "chain-2-exit-node" {
			foundChainExit = true
		}
		if r["outboundTag"] == "block" && r["network"] == "tcp,udp" {
			foundDefaultBlock = true
		}
	}
	if !foundChainDirectDomain || !foundCustomProxy || !foundChainExit || !foundDefaultBlock {
		t.Errorf("missing expected routing rules: chainDirect=%v customProxy=%v chainExit=%v defaultBlock=%v",
			foundChainDirectDomain, foundCustomProxy, foundChainExit, foundDefaultBlock)
	}
}

func TestAppendRoutingOutbounds_NormalizesDetourAndDialerProxyAliases(t *testing.T) {
	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "ob-from-settings-detour",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext":  []interface{}{map[string]interface{}{"address": "203.0.113.10", "port": 443, "users": []interface{}{map[string]interface{}{"id": "u1"}}}},
						"detour": "ob-entry",
					},
					"streamSettings": map[string]interface{}{"network": "tcp", "security": "tls", "tlsSettings": map[string]interface{}{"serverName": "a.test"}},
				},
				{
					"tag":      "ob-from-stream-sockopt-alias",
					"protocol": "trojan",
					"settings": map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "203.0.113.11", "port": 443, "password": "pw"}}},
					"streamSettings": map[string]interface{}{
						"network":     "tcp",
						"security":    "tls",
						"tlsSettings": map[string]interface{}{"serverName": "b.test"},
						"sockopt":     map[string]interface{}{"detour": "ob-from-settings-detour"},
					},
				},
			},
		},
	}

	var outboundsList []map[string]interface{}
	_, _, _, _, err := AppendRoutingOutbounds(spec, &outboundsList)
	if err != nil {
		t.Fatalf("AppendRoutingOutbounds failed: %v", err)
	}
	byTag := map[string]map[string]interface{}{}
	for _, ob := range outboundsList {
		byTag[ob["tag"].(string)] = ob
	}

	so1 := byTag["ob-from-settings-detour"]["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
	if so1["dialerProxy"] != "ob-entry" {
		t.Fatalf("expected dialerProxy=ob-entry from settings.detour, got %+v", so1)
	}
	if _, hasDetour := byTag["ob-from-settings-detour"]["settings"].(map[string]interface{})["detour"]; hasDetour {
		t.Fatalf("expected detour deleted from settings")
	}

	so2 := byTag["ob-from-stream-sockopt-alias"]["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
	if so2["dialerProxy"] != "ob-from-settings-detour" {
		t.Fatalf("expected sockopt.dialerProxy normalized from sockopt.detour, got %+v", so2)
	}
	if _, hasAlias := so2["detour"]; hasAlias {
		t.Fatalf("expected non-standard sockopt.detour removed, got %+v", so2)
	}
}

func TestAppendRoutingOutbounds_FlattensLegacyNestedSettingsForXray2612(t *testing.T) {
	spec := &ast.ConfigSpec{
		TargetCore:  ast.CoreXray,
		CoreVersion: "v26.12.22",
		Routing: &ast.RoutingSpec{
			Outbounds: []map[string]interface{}{
				{
					"tag":      "vless-nested",
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{
								"address": "198.51.100.10",
								"port":    443,
								"users":   []interface{}{map[string]interface{}{"id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}},
							},
						},
					},
					"streamSettings": map[string]interface{}{"network": "tcp", "security": "none"},
				},
				{
					"tag":      "socks-flat",
					"protocol": "socks",
					"settings": map[string]interface{}{
						"servers": []interface{}{
							map[string]interface{}{
								"address": "127.0.0.1",
								"port":    10808,
								"users":   []interface{}{map[string]interface{}{"user": "u1", "pass": "p1"}},
							},
						},
					},
				},
			},
		},
	}

	var outboundsList []map[string]interface{}
	_, _, _, _, err := AppendRoutingOutbounds(spec, &outboundsList)
	if err != nil {
		t.Fatalf("AppendRoutingOutbounds failed: %v", err)
	}
	byTag := map[string]map[string]interface{}{}
	for _, ob := range outboundsList {
		byTag[ob["tag"].(string)] = ob
	}

	vlSet := byTag["vless-nested"]["settings"].(map[string]interface{})
	if _, hasVnext := vlSet["vnext"]; hasVnext || vlSet["address"] != "198.51.100.10" || vlSet["encryption"] != "none" {
		t.Fatalf("expected flattened vless settings on v26.12.22, got %+v", vlSet)
	}
	if _, hasFlow := vlSet["flow"]; hasFlow {
		t.Fatalf("expected flow stripped on security=none flat vless outbound, got %+v", vlSet)
	}

	skSet := byTag["socks-flat"]["settings"].(map[string]interface{})
	if _, hasSrv := skSet["servers"]; hasSrv || skSet["address"] != "127.0.0.1" || skSet["user"] != "u1" {
		t.Fatalf("expected flattened socks settings on v26.12.22, got %+v", skSet)
	}
}
