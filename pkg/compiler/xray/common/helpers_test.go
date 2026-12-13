package common

import (
	"reflect"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func TestSliceAndMapHelpers(t *testing.T) {
	if ToStringSlice(nil) != nil {
		t.Errorf("expected nil for nil ToStringSlice input")
	}
	if got := ToStringSlice([]string{" a ", "", "b"}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("ToStringSlice([]string) mismatch: %v", got)
	}
	if got := ToStringSlice([]interface{}{" x ", 123, "y"}); !reflect.DeepEqual(got, []string{"x", "y"}) {
		t.Errorf("ToStringSlice([]interface{}) mismatch: %v", got)
	}
	if got := ToStringSlice("one, , two , three"); !reflect.DeepEqual(got, []string{"one", "two", "three"}) {
		t.Errorf("ToStringSlice(string) mismatch: %v", got)
	}

	orig := map[string]interface{}{"a": 1}
	cloned := CloneMap(orig)
	cloned["b"] = 2
	if _, leaked := orig["b"]; leaked {
		t.Errorf("CloneMap mutated original map")
	}

	if got := ParseMapField(`{"k":"v"}`); got["k"] != "v" {
		t.Errorf("ParseMapField JSON string failed: %+v", got)
	}
	if ParseMapField("invalid") != nil {
		t.Errorf("expected nil for invalid JSON string")
	}
	if FirstNonEmpty("", "fb") != "fb" || FirstNonEmpty("val", "fb") != "val" {
		t.Errorf("FirstNonEmpty mismatch")
	}
}

func TestPortsLoopbackAndVersionHelpers(t *testing.T) {
	spec := &ast.ConfigSpec{
		ClientInbound: &ast.ClientInboundSpec{
			SocksPort:    10808,
			HTTPPort:     10809,
			LanHTTPPort:  20809,
			LanSocksPort: 20808,
		},
		ServerInbounds: []ast.ServerInboundSpec{
			{Port: 443},
			{Port: 8443},
		},
	}
	used := CollectUsedLocalPorts(spec)
	for _, p := range []int{10808, 10809, 20809, 20808, 443, 8443} {
		if !used[p] {
			t.Errorf("expected port %d marked as used", p)
		}
	}

	freePort := AllocateFreeLocalUDPPort(used)
	if freePort <= 0 || !used[freePort] {
		t.Errorf("expected valid allocated UDP port recorded in used map, got %d", freePort)
	}

	for _, host := range []string{"127.0.0.1", "[::1]", " localhost "} {
		if !IsLoopbackHost(host) {
			t.Errorf("expected %q recognized as loopback", host)
		}
	}
	if IsLoopbackHost("1.1.1.1") {
		t.Errorf("did not expect 1.1.1.1 to be loopback")
	}

	if got := ResolveHysteriaTargetPort(443, "20000-40000"); got != 20000 {
		t.Errorf("expected out-of-range port 443 adjusted to 20000, got %d", got)
	}
	if got := ResolveHysteriaTargetPort(25000, "20000-40000"); got != 25000 {
		t.Errorf("expected in-range port 25000 preserved, got %d", got)
	}

	if !SupportsXrayUdpHop("v26.10.0") || !SupportsXrayUdpHop("27.0.1") {
		t.Errorf("expected v26.10+ to support udphop")
	}
	for _, oldVer := range []string{"", "v26.9.5", "25.12.0", "bad"} {
		if SupportsXrayUdpHop(oldVer) {
			t.Errorf("did not expect %q to support udphop", oldVer)
		}
	}

	if FormatBrutalBandwidth("100") != "100 mbps" || FormatBrutalBandwidth("200 gbps") != "200 gbps" || FormatBrutalBandwidth("  ") != "" {
		t.Errorf("FormatBrutalBandwidth mismatch")
	}
}
