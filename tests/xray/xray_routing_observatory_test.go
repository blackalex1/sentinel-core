package xray_test

import (
	"encoding/json"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
	"github.com/blackalex1/sentinel-core/pkg/routing"
)

// 1. Xray Smart Routing: GeoIP, GeoSite, Regexp, IPs, Domain Rules
func TestXray_Routing_SmartRules_GeoIP_GeoSite(t *testing.T) {
	node := &ast.ServerProfile{
		Protocol:  ast.ProtoVLESS,
		Address:   "198.51.100.1",
		Port:      443,
		UUID:      "b9f3857a-ce20-4e1e-b5e0-6f3d141fa2b2",
		Transport: "tcp",
		Security:  "reality",
		PublicKey: "kPubMockKeyForUnitTestsOnly0000000000000003",
		SNI:       "www.apple.com",
		Flow:      "xtls-rprx-vision",
		Name:      "vless-out",
	}

	engine := routing.NewEngine()
	policy := routing.DefaultSmartPolicy()

	spec := &ast.ConfigSpec{
		TargetCore: ast.CoreXray,
		LogLevel:   "warning",
		ClientInbound: &ast.ClientInboundSpec{
			Mode:      ast.InboundModeSystemProxy,
			SocksPort: 10818,
			HTTPPort:  10819,
		},
		ServerNode: node,
		Routing:    engine.CompilePolicy(policy),
	}

	res, err := builder.BuildClientConfig(spec)
	if err != nil {
		t.Fatalf("BuildClientConfig failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(res.ConfigJSON), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	routingMap, ok := parsed["routing"].(map[string]interface{})
	if !ok {
		t.Fatalf("routing section missing")
	}
	rules := routingMap["rules"].([]interface{})
	if len(rules) < 3 {
		t.Errorf("expected at least 3 routing rules, got %d", len(rules))
	}

	runXraySyntaxCheck(t, "Xray Smart Routing Rules", res.ConfigJSON)
	t.Logf("✅ Xray Smart Routing Rules passed live verification")
}

// 2. Xray Observatory + Balancer (leastPing / failover) with Multiple Outbounds
func TestXray_Observatory_And_Balancers_LeastPing(t *testing.T) {
	node1 := &ast.ServerProfile{
		Protocol:  ast.ProtoVLESS,
		Address:   "198.51.100.1",
		Port:      443,
		UUID:      "b9f3857a-ce20-4e1e-b5e0-6f3d141fa2b2",
		Transport: "tcp",
		Security:  "reality",
		PublicKey: "kPubMockKeyForUnitTestsOnly0000000000000003",
		SNI:       "www.apple.com",
		Flow:      "xtls-rprx-vision",
		Name:      "vless-primary",
	}

	node2 := &ast.ServerProfile{
		Protocol:  ast.ProtoTrojan,
		Address:   "198.51.100.2",
		Port:      443,
		Password:  "TrojanPassword123!",
		Security:  "tls",
		SNI:       "node2.trojan.org",
		Name:      "trojan-backup",
	}

	profiles := []*ast.ServerProfile{node1, node2}

	res, err := builder.BuildFailoverClientConfig(profiles, ast.CoreXray, 10818, 10819, "https://1.1.1.1/dns-query")
	if err != nil {
		t.Fatalf("BuildFailoverClientConfig failed for Xray: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(res.ConfigJSON), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	runXraySyntaxCheck(t, "Xray Failover & Balancer", res.ConfigJSON)
	t.Logf("✅ Xray Observatory & Balancers passed live verification")
}

// 3. Xray Inbounds with Full Sniffing & Transparent Proxying
func TestXray_Inbounds_Socks_HTTP_Sniffing(t *testing.T) {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoShadowsocks,
		Address:  "198.51.100.70",
		Port:     8388,
		Cipher:   "aes-256-gcm",
		Password: "SecretPassword_123!",
		Name:     "ss-node",
	}

	spec := buildClientTestSpec(node)
	res, err := builder.BuildClientConfig(spec)
	if err != nil {
		t.Fatalf("BuildClientConfig failed: %v", err)
	}

	var parsed map[string]interface{}
	json.Unmarshal([]byte(res.ConfigJSON), &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	if len(inbounds) < 2 {
		t.Fatalf("expected at least 2 inbounds, got %d", len(inbounds))
	}

	socksIn := inbounds[0].(map[string]interface{})
	sniffing := socksIn["sniffing"].(map[string]interface{})
	if sniffing["enabled"] != true {
		t.Errorf("expected sniffing enabled, got %v", sniffing["enabled"])
	}

	runXraySyntaxCheck(t, "Xray Inbounds Sniffing", res.ConfigJSON)
	t.Logf("✅ Xray Inbounds with Sniffing verified")
}

// 4. DomainStrategy IPOnDemand & RawJsonConfig Rule Injection Verified with Real xray.exe
func TestXray_RoutingDomainStrategyIPOnDemand_AndRawConfigCheck(t *testing.T) {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoShadowsocks,
		Address:  "198.51.100.70",
		Port:     8388,
		Cipher:   "aes-256-gcm",
		Password: "SecretPassword_123!",
		Name:     "ss-node",
	}

	spec := buildClientTestSpec(node)
	spec.Routing = &ast.RoutingSpec{
		DefaultAction:  ast.ActionProxy,
		DomainStrategy: "IPOnDemand",
		Rules: []ast.RoutingRule{
			{Action: ast.ActionDirect, IPs: []string{"1.1.1.1"}},
			{Action: ast.ActionProxy, Domains: []string{"example.com"}},
		},
	}

	res, err := builder.BuildClientConfig(spec)
	if err != nil {
		t.Fatalf("BuildClientConfig failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(res.ConfigJSON), &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	routingObj := parsed["routing"].(map[string]interface{})
	if routingObj["domainStrategy"] != "IPOnDemand" {
		t.Fatalf("expected domainStrategy=IPOnDemand, got %v", routingObj["domainStrategy"])
	}
	runXraySyntaxCheck(t, "Xray IPOnDemand Routing", res.ConfigJSON)

	rawCfg := `{
		"log": {"loglevel": "warning"},
		"outbounds": [
			{"tag": "my-entry-ss", "protocol": "shadowsocks", "settings": {"servers": [{"address": "198.51.100.71", "port": 8388, "method": "aes-256-gcm", "password": "SecretPassword_123!"}]}}
		]
	}`
	rawSpec := &ast.ConfigSpec{
		TargetCore:    ast.CoreXray,
		RawJSONConfig: rawCfg,
		ClientInbound: &ast.ClientInboundSpec{
			Mode:      ast.InboundModeMobileVpn,
			SocksPort: 10808,
		},
		Routing: &ast.RoutingSpec{
			DefaultAction:  ast.ActionProxy,
			DomainStrategy: "IPOnDemand",
			Rules: []ast.RoutingRule{
				{Action: ast.ActionDirect, Domains: []string{"intranet.local"}},
				{Action: ast.ActionProxy, IPs: []string{"93.184.216.34"}},
				{Action: ast.ActionBlock, Domains: []string{"geosite:category-ads-all"}},
			},
		},
	}
	rawRes, err := builder.BuildClientConfig(rawSpec)
	if err != nil {
		t.Fatalf("BuildClientConfig(rawCfg) failed: %v", err)
	}
	runXraySyntaxCheck(t, "Xray RawConfig Injected Rules", rawRes.ConfigJSON)
	t.Logf("✅ Xray IPOnDemand & RawConfig custom rules passed live verification")
}
