package diagnostics

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLookupGeoIPLocalAndPublic(t *testing.T) {
	for _, local := range []string{"", "unknown", "127.0.0.1", "10.0.0.1", "192.168.1.5", "::1", "fd00::1"} {
		res := LookupGeoIP(local, time.Second)
		if !res.Success || !res.Local || res.Summary != "Локальная сеть" {
			t.Fatalf("expected local classification for %q, got %+v", local, res)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "success",
			"country": "Germany",
			"city":    "Frankfurt",
			"org":     "Hetzner",
		})
	}))
	defer srv.Close()

	res := lookupGeoIPWithEndpoints("198.51.100.77", 2*time.Second, srv.URL, "")
	if !res.Success || res.Summary != "Germany - Frankfurt - ISP: Hetzner" {
		t.Fatalf("unexpected public GeoIP lookup result: %+v", res)
	}
	// Cached hit still succeeds even after server closes
	srv.Close()
	cached := lookupGeoIPWithEndpoints("198.51.100.77", time.Second, srv.URL, "")
	if !cached.Success || cached.Summary != "Germany - Frankfurt - ISP: Hetzner" {
		t.Fatalf("expected cached GeoIP result, got %+v", cached)
	}
}
