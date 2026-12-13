package adapter

import "testing"

func TestValidateRoutingRule(t *testing.T) {
	// Missing outbound_tag
	res := ValidateRoutingRule(RoutingRuleValidationRequest{Domains: []string{"example.com"}, Lang: "en"})
	if res.Valid || res.Field != "outbound_tag" {
		t.Fatalf("expected outbound_tag failure, got %+v", res)
	}

	// Missing all match conditions
	res = ValidateRoutingRule(RoutingRuleValidationRequest{OutboundTag: "direct", Lang: "en"})
	if res.Valid || res.Field != "domains" {
		t.Fatalf("expected condition failure, got %+v", res)
	}

	// Reject per-user rule attached exclusively to Hysteria *-socks bridges
	res = ValidateRoutingRule(RoutingRuleValidationRequest{
		OutboundTag: "warp-out",
		InboundTags: []string{"inbound-7-socks"},
		Users:       []string{"alice@test"},
		Lang:        "ru",
	})
	if res.Valid || res.Field != "users" {
		t.Fatalf("expected *-socks per-user rejection, got %+v", res)
	}

	// Valid rule normalizes duplicate domains and CIDRs
	res = ValidateRoutingRule(RoutingRuleValidationRequest{
		OutboundTag: "proxy",
		Domains:     []string{"EXAMPLE.COM", "example.com"},
		IPs:         []string{"1.1.1.1/32", "1.1.1.1/32"},
	})
	if !res.Valid {
		t.Fatalf("expected valid rule, got %+v", res)
	}
	if len(res.NormalizedDomains) != 1 || len(res.NormalizedIPs) != 1 {
		t.Fatalf("expected deduplicated matchers, got dom=%v ips=%v", res.NormalizedDomains, res.NormalizedIPs)
	}
}

func TestPlanPanelReconcile(t *testing.T) {
	snap := PanelSnapshot{
		Inbounds: []PanelInboundRecord{
			{
				ID:       1,
				Port:     443,
				Protocol: "vless",
				Core:     "xray",
				Enable:   true,
				Settings: map[string]interface{}{"decryption": "none"},
				Clients:  []PanelClientRecord{{Email: "xray@test", ClientUUIDOrPwd: "11111111-1111-1111-1111-111111111111", Enable: true}},
			},
			{
				ID:       2,
				Port:     8443,
				Protocol: "shadowtls",
				Enable:   true,
				Settings: map[string]interface{}{"version": 3, "password": "secret"},
			},
			{
				ID:       3,
				Port:     9443,
				Protocol: "hysteria2",
				Core:     "xray", // simulates DB default core="xray" for hysteria2 rows
				Enable:   true,
				StreamSettings: map[string]interface{}{
					"hysteria": map[string]interface{}{
						"certMode":       "self",
						"routingViaXray": true,
					},
				},
				Clients: []PanelClientRecord{{Email: "hy@test", Password: "hy-pw", Enable: true}},
			},
			{
				ID:       4,
				Port:     9444,
				Protocol: "hysteria2",
				Enable:   false,
			},
		},
		Settings: PanelSettings{
			HysteriaCertPath:       "/tmp/hy.crt",
			HysteriaKeyPath:        "/tmp/hy.key",
			HysteriaInternalSecret: "sec",
			PanelPort:              2053,
		},
	}

	plan := PlanPanelReconcile(snap)
	if !plan.Success {
		t.Fatalf("expected plan success, got error: %s", plan.Error)
	}
	if !plan.ActiveCores.Xray || !plan.ActiveCores.Singbox || !plan.ActiveCores.Hysteria {
		t.Fatalf("expected all three cores active, got %+v", plan.ActiveCores)
	}
	if len(plan.KnownHysteriaIDs) != 2 {
		t.Fatalf("expected 2 known hysteria IDs, got %v", plan.KnownHysteriaIDs)
	}
	if plan.XrayConfigJSON == "" || plan.XrayConfigSHA256 == "" || plan.XrayAPIAddr == "" {
		t.Fatalf("expected compiled Xray config and API addr")
	}
	if plan.SingboxConfigJSON == "" || plan.SingboxSHA256 == "" || plan.ClashAddr == "" {
		t.Fatalf("expected compiled Sing-box config and Clash addr")
	}
	if len(plan.HysteriaInbounds) != 1 || plan.HysteriaInbounds[0].InboundID != 3 || !plan.HysteriaInbounds[0].NeedsSelfSigned || plan.HysteriaInbounds[0].ConfigJSON == "" {
		t.Fatalf("unexpected Hysteria plan: %+v", plan.HysteriaInbounds)
	}
}
