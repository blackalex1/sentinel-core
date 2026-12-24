package dns

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func boolPtr(b bool) *bool {
	return &b
}

func TestShouldRouteRussianDNSDirect_AndBuild(t *testing.T) {
	// Default spec (nil routing) enables RU direct DNS block.
	defDNS := Build(&ast.ConfigSpec{})
	servers := defDNS["servers"].([]interface{})
	if len(servers) < 2 {
		t.Fatalf("expected at least 2 DNS server entries by default, got %+v", servers)
	}
	if _, isMap := servers[0].(map[string]interface{}); !isMap {
		t.Errorf("expected first DNS entry to be RU direct rule map, got %T", servers[0])
	}
	if defDNS["queryStrategy"] != "UseIPv4" {
		t.Errorf("expected default queryStrategy UseIPv4, got %v", defDNS["queryStrategy"])
	}

	// Global proxy without enabled RU direct rule disables RU direct DNS routing.
	proxyOnlySpec := &ast.ConfigSpec{
		DNS: &ast.DNSSpec{
			DirectServer: "https://8.8.8.8/dns-query",
			RemoteServer: "https://1.1.1.1/dns-query",
			Servers:      []string{"https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query"},
			Strategy:     "ipv6_only",
		},
		Routing: &ast.RoutingSpec{
			DefaultAction: ast.ActionProxy,
			Rules: []ast.RoutingRule{
				{Enabled: boolPtr(false), Action: ast.ActionDirect, Domains: []string{"geosite:ru"}},
			},
		},
	}
	if proxyOnlySpec.ShouldRouteRussianDNSDirect() {
		t.Errorf("did not expect disabled geosite:ru rule to trigger RU direct DNS routing")
	}
	builtProxy := Build(proxyOnlySpec)
	if builtProxy["queryStrategy"] != "UseIPv6" {
		t.Errorf("expected UseIPv6 for ipv6_only strategy, got %v", builtProxy["queryStrategy"])
	}
	proxyServers := builtProxy["servers"].([]interface{})
	// Must contain remoteDNS, deduplicated 9.9.9.9, and localhost.
	if len(proxyServers) != 3 || proxyServers[0] != "https://1.1.1.1/dns-query" || proxyServers[1] != "https://9.9.9.9/dns-query" || proxyServers[2] != "localhost" {
		t.Errorf("unexpected deduplicated servers list: %+v", proxyServers)
	}

	// Active direct .рф rule re-enables RU direct DNS block.
	proxyOnlySpec.Routing.Rules[0] = ast.RoutingRule{
		Enabled: boolPtr(true),
		Action:  ast.ActionDirect,
		Domains: []string{"пример.рф"},
	}
	if !proxyOnlySpec.ShouldRouteRussianDNSDirect() {
		t.Errorf("expected active .рф direct rule to trigger RU direct DNS routing")
	}

	// ChainNodes[0] domain gets a localhost bootstrap DNS entry before remote DoH servers
	chainDNSSpec := &ast.ConfigSpec{
		ChainNodes: []*ast.ServerProfile{
			{Name: "Entry", Address: "entry.vpn.example", Port: 443},
			{Name: "Exit", Address: "203.0.113.2", Port: 443},
		},
		DNS:     &ast.DNSSpec{RemoteServer: "https://1.1.1.1/dns-query"},
		Routing: &ast.RoutingSpec{DefaultAction: ast.ActionProxy},
	}
	builtChainDNS := Build(chainDNSSpec)
	chainServers := builtChainDNS["servers"].([]interface{})
	firstMap, ok := chainServers[0].(map[string]interface{})
	if !ok || firstMap["address"] != "localhost" {
		t.Fatalf("expected first DNS server to bootstrap domain entry via localhost, got %+v", chainServers)
	}
	doms, _ := firstMap["domains"].([]string)
	if len(doms) != 1 || doms[0] != "full:entry.vpn.example" {
		t.Fatalf("unexpected bootstrap domains: %+v", firstMap)
	}
}
