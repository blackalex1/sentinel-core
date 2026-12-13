package common

import (
	"reflect"
	"strings"
	"testing"
)

func TestFallbackPolicyHelpers(t *testing.T) {
	for _, s := range []string{"", "priority", " PRIORITY ", "primary", "fallback"} {
		if !IsStrictPriorityStrategy(s) {
			t.Errorf("expected IsStrictPriorityStrategy(%q) = true", s)
		}
	}
	if IsStrictPriorityStrategy("load_balance") {
		t.Errorf("expected load_balance not to be strict priority")
	}

	for _, s := range []string{"load_balance", "round_robin", "RANDOM"} {
		if !IsRoundRobinStrategy(s) {
			t.Errorf("expected IsRoundRobinStrategy(%q) = true", s)
		}
	}

	if NormalizeProbeInterval(0) != DefaultSingboxProbeInterval {
		t.Errorf("expected default probe interval for 0")
	}
	if NormalizeProbeInterval(2) != 5 {
		t.Errorf("expected minimum clamp 5s for 2")
	}
	if NormalizeProbeInterval(9000) != 3600 {
		t.Errorf("expected maximum clamp 3600s for 9000")
	}
	if NormalizeProbeInterval(45) != 45 {
		t.Errorf("expected 45s unchanged")
	}

	wRR := CollectFallbackStrategyWarnings("round_robin", true)
	if len(wRR) != 1 || wRR[0].Action != "downgrade_to_urltest_least_ping" {
		t.Errorf("unexpected round_robin warning: %+v", wRR)
	}
	wPrioNoClash := CollectFallbackStrategyWarnings("priority", false)
	if len(wPrioNoClash) != 1 || wPrioNoClash[0].Action != "downgrade_to_urltest" {
		t.Errorf("unexpected priority non-clash warning: %+v", wPrioNoClash)
	}
	if wPrioClash := CollectFallbackStrategyWarnings("priority", true); len(wPrioClash) != 0 {
		t.Errorf("expected zero warnings for strict priority with Clash controller, got %+v", wPrioClash)
	}

	backups, probeURL, probeInt, strat := ExtractFallbackSettings(map[string]interface{}{
		"backup_outbounds":      []interface{}{"primary", "bk-1", "", "bk-2"},
		"fallback_outbound":     "bk-2",
		"health_check_url":      "https://cp.cloudflare.com",
		"health_check_interval": float64(15),
		"fallback_strategy":     "load_balance",
	}, "primary")
	if !reflect.DeepEqual(backups, []string{"bk-1", "bk-2"}) {
		t.Errorf("unexpected backups: %v", backups)
	}
	if probeURL != "https://cp.cloudflare.com" || probeInt != 15 || strat != "load_balance" {
		t.Errorf("unexpected extracted settings: url=%q int=%d strat=%q", probeURL, probeInt, strat)
	}

	if CalculateTolerance("priority") != DefaultSingboxToleranceMs {
		t.Errorf("unexpected tolerance %d", CalculateTolerance("priority"))
	}
}

func TestParseHelpers(t *testing.T) {
	if got := ParseMapOrJSON(`{"a": "b"}`); got["a"] != "b" {
		t.Errorf("ParseMapOrJSON failed: %+v", got)
	}
	if ParseMapOrJSON("{}") != nil || ParseMapOrJSON("invalid-json") != nil || ParseMapOrJSON(nil) != nil {
		t.Errorf("expected nil for empty/invalid inputs")
	}

	m := map[string]interface{}{"k1": "", "k2": "val2", "num": 5}
	if got := FirstMapStr(m, "k1", "k2"); got != "val2" {
		t.Errorf("FirstMapStr expected 'val2', got %q", got)
	}
	if got := FirstMapVal(m, "missing", "num"); got != 5 {
		t.Errorf("FirstMapVal expected 5, got %v", got)
	}

	if got := ExtractStringList(" a , b \n c "); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("ExtractStringList failed: %v", got)
	}
	headers := ExtractHTTPHeaderMap(`{"Host": "cdn.example.com", "X-List": ["v1", "v2"], "X-One": ["only"]}`)
	if headers["Host"] != "cdn.example.com" || headers["X-One"] != "only" {
		t.Errorf("ExtractHTTPHeaderMap unexpected: %+v", headers)
	}

	if ParseDurationField(30) != "30s" || ParseDurationField("15") != "15s" || ParseDurationField("5m") != "5m" || ParseDurationField("0") != "" {
		t.Errorf("ParseDurationField mismatch")
	}
	if ParseIntValue(" 42 ") != 42 || ParseIntValue(float64(9)) != 9 || ParseIntValue("bad") != 0 {
		t.Errorf("ParseIntValue mismatch")
	}
	if v, ok := ParseBoolValue("1"); !ok || !v {
		t.Errorf("ParseBoolValue('1') failed")
	}
	if v, ok := ParseBoolValue("false"); !ok || v {
		t.Errorf("ParseBoolValue('false') failed")
	}
	if _, ok := ParseBoolValue("maybe"); ok {
		t.Errorf("expected invalid bool to return ok=false")
	}

	h, p := ParseHostPortValue("1.2.3.4:8443", 443)
	if h != "1.2.3.4" || p != 8443 {
		t.Errorf("ParseHostPortValue host:port mismatch: %s:%d", h, p)
	}
	h2, p2 := ParseHostPortValue("[::1]", 443)
	if h2 != "::1" || p2 != 443 {
		t.Errorf("ParseHostPortValue ipv6 default port mismatch: %s:%d", h2, p2)
	}

	slice := UnmarshalAnyMapSlice(`[{"id": 1}, {"id": 2}]`)
	if len(slice) != 2 || ParseBandwidth("150 mbps") != 150 {
		t.Errorf("UnmarshalAnyMapSlice or ParseBandwidth mismatch")
	}
}

func TestPathSanitizers(t *testing.T) {
	if tag, err := SanitizeRuleSetTag("geosite-ru_01"); err != nil || tag != "geosite-ru_01" {
		t.Errorf("expected valid tag accepted, got %q err=%v", tag, err)
	}
	for _, bad := range []string{"", "../secret", "a/b", "bad;rm"} {
		if _, err := SanitizeRuleSetTag(bad); err == nil {
			t.Errorf("expected error for unsafe tag %q", bad)
		}
	}

	if !IsWindowsDriveAbs(`C:\singbox`) || IsWindowsDriveAbs(`/var/lib`) {
		t.Errorf("IsWindowsDriveAbs mismatch")
	}

	if p, err := ResolveSingBoxDataPath("", "rules", "ru.srs"); err != nil || p != "rules/ru.srs" {
		t.Errorf("relative ResolveSingBoxDataPath unexpected: %q err=%v", p, err)
	}
	if p, err := ResolveSingBoxDataPath("/var/lib/sing-box/", "cache.db"); err != nil || p != "/var/lib/sing-box/cache.db" {
		t.Errorf("unix ResolveSingBoxDataPath unexpected: %q err=%v", p, err)
	}
	if p, err := ResolveSingBoxDataPath(`C:\sentinel\work`, "rules", "ru.srs"); err != nil || p != `C:\sentinel\work\rules\ru.srs` {
		t.Errorf("windows ResolveSingBoxDataPath unexpected: %q err=%v", p, err)
	}

	for _, badDir := range []string{"relative/path", `\\unc-host\share`, "/var/lib/../etc", "/tmp;evil"} {
		if _, err := ResolveSingBoxDataPath(badDir, "cache.db"); err == nil {
			t.Errorf("expected error for unsafe workDir %q", badDir)
		}
	}
}

func TestValidateOutboundsStrict(t *testing.T) {
	// Direct / block / selector / urltest are skipped safely.
	err := ValidateOutboundsStrict([]map[string]interface{}{
		nil,
		{"type": "direct", "tag": "direct"},
		{"type": "block", "tag": "block"},
		{"type": "selector", "tag": "sel"},
	})
	if err != nil {
		t.Fatalf("unexpected error for built-in outbounds: %v", err)
	}

	// ShadowTLS requires password + TLS + explicit SNI.
	if err := ValidateOutboundsStrict([]map[string]interface{}{
		{"type": "shadowtls", "tag": "st-1"},
	}); err == nil || !strings.Contains(err.Error(), "password") {
		t.Errorf("expected password error for shadowtls, got %v", err)
	}

	// TUIC requires TLS block.
	if err := ValidateOutboundsStrict([]map[string]interface{}{
		{"type": "tuic", "tag": "tuic-1"},
	}); err == nil || !strings.Contains(err.Error(), "requires TLS") {
		t.Errorf("expected TLS required error for tuic, got %v", err)
	}

	// REALITY requires server_name and public_key.
	if err := ValidateOutboundsStrict([]map[string]interface{}{
		{
			"type": "vless",
			"tag":  "vless-rel",
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": "cdn.example.com",
				"reality": map[string]interface{}{
					"enabled": true,
				},
			},
		},
	}); err == nil || !strings.Contains(err.Error(), "public_key") {
		t.Errorf("expected REALITY public_key error, got %v", err)
	}

	// Valid pinned TLS outbound without server_name passes strict mode.
	err = ValidateOutboundsStrict([]map[string]interface{}{
		{
			"type": "vless",
			"tag":  "vless-pinned",
			"tls": map[string]interface{}{
				"enabled":                       true,
				"certificate_public_key_sha256": []string{"pin-hash"},
			},
		},
	})
	if err != nil {
		t.Errorf("expected pinned TLS outbound without SNI to pass, got %v", err)
	}
}
