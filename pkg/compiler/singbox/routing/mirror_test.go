package routing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestMirror_DefaultMirrorsConfigured(t *testing.T) {
	if len(DefaultMirrors) < 4 {
		t.Fatalf("expected at least 4 default mirrors, got %d", len(DefaultMirrors))
	}
	for _, m := range DefaultMirrors {
		if m.Name == "" || m.GeositePattern == "" || m.GeoipPattern == "" || m.ProbeURL == "" {
			t.Errorf("mirror %q has empty fields: %+v", m.Name, m)
		}
	}
}

func TestMirror_GetActiveRuleMirror(t *testing.T) {
	mirror := GetActiveRuleMirror()
	if mirror.Name == "" {
		t.Fatal("expected non-empty active rule mirror")
	}
	if !strings.Contains(mirror.GeositePattern, "%s") {
		t.Errorf("geosite pattern must have placeholder: %s", mirror.GeositePattern)
	}
}

func TestMirror_ProbeOutboundsViaClashAPI(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/proxies/proxy-working/delay") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int{"delay": 45})
			return
		}
		if strings.Contains(r.URL.Path, "/proxies/proxy-failing/delay") {
			http.Error(w, "connection timeout", http.StatusGatewayTimeout)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	hostPort := strings.TrimPrefix(ts.URL, "http://")
	outbounds := []string{"proxy-failing", "proxy-working"}

	working := ProbeOutboundsViaClashAPI(hostPort, outbounds, "https://example.com/test", 1*time.Second)
	if working != "proxy-working" {
		t.Errorf("expected working outbound 'proxy-working', got %q", working)
	}
}

func TestIs114OrNewer(t *testing.T) {
	if Is114OrNewer("1.9.0") {
		t.Fatalf("expected 1.9.0 to be older than 1.14.0")
	}
	if !Is114OrNewer("1.14.0") || !Is114OrNewer("2.0.0") {
		t.Fatalf("expected 1.14.0 and 2.0.0 to be >= 1.14.0")
	}
}

func TestHasRemoteRuleSetRefs(t *testing.T) {
	failoverSpec := &ast.ConfigSpec{
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{
				{Action: ast.ActionProxy, OutboundTag: "failover-proxy", Domains: []string{"example.com"}, IPs: []string{"geoip:private"}},
			},
		},
	}
	if hasRemoteRuleSetRefs(failoverSpec) {
		t.Fatalf("expected failover/private-geoip spec to skip remote ruleset mirror probing")
	}

	geoSiteSpec := &ast.ConfigSpec{
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{{Action: ast.ActionDirect, OutboundTag: "direct", Domains: []string{"geosite:ru"}}},
		},
	}
	if !hasRemoteRuleSetRefs(geoSiteSpec) {
		t.Fatalf("expected geosite rule to require remote ruleset mirror check")
	}

	geoIPSpec := &ast.ConfigSpec{
		Routing: &ast.RoutingSpec{
			Rules: []ast.RoutingRule{{Action: ast.ActionDirect, OutboundTag: "direct", IPs: []string{"geoip:ru"}}},
		},
	}
	if !hasRemoteRuleSetRefs(geoIPSpec) {
		t.Fatalf("expected non-private geoip rule to require remote ruleset mirror check")
	}
}
