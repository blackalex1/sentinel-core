package supervisor

import (
	"testing"
	"time"
)

func TestComputeTrafficDeltas_WraparoundAndCoreAttribution(t *testing.T) {
	ctrl := &Controller{}
	now := time.Now().Unix()
	sessions := []*SessionInfo{
		{Email: "alice@test", Core: "Sing-box", IP: "198.51.100.10", LastSeenAt: now},
		{Email: "alice@test", Core: "Sing-box", IP: "127.0.0.1", LastSeenAt: now},
	}

	// First snapshot establishes baseline
	res1 := ctrl.ComputeTrafficDeltas(map[string]ClientTraffic{
		"alice@test":      {Email: "alice@test", UpBytes: 1000, DownBytes: 2000, Online: true},
		"outbound:warp-1": {UpBytes: 500, DownBytes: 1500},
	}, sessions)
	if !res1.Success || len(res1.Deltas) != 2 {
		t.Fatalf("expected 2 initial deltas, got %+v", res1)
	}
	if _, hasLoopback := res1.SessionIPs["alice@test"]["127.0.0.1"]; hasLoopback {
		t.Fatalf("expected loopback IP filtered from SessionIPs")
	}
	if _, hasRemote := res1.SessionIPs["alice@test"]["198.51.100.10"]; !hasRemote {
		t.Fatalf("expected remote IP recorded in SessionIPs")
	}

	// Second snapshot increments alice, zeroes out zero-delta outbound
	res2 := ctrl.ComputeTrafficDeltas(map[string]ClientTraffic{
		"alice@test":      {Email: "alice@test", UpBytes: 1300, DownBytes: 2600},
		"outbound:warp-1": {UpBytes: 500, DownBytes: 1500},
	}, sessions)
	if len(res2.Deltas) != 1 || res2.Deltas[0].UpDelta != 300 || res2.Deltas[0].DownDelta != 600 || res2.Deltas[0].ActiveCore != "singbox" {
		t.Fatalf("unexpected second delta: %+v", res2.Deltas)
	}

	// Third snapshot simulates counter reset / restart (counter drops below baseline)
	res3 := ctrl.ComputeTrafficDeltas(map[string]ClientTraffic{
		"alice@test": {Email: "alice@test", UpBytes: 250, DownBytes: 400},
	}, sessions)
	if len(res3.Deltas) != 1 || res3.Deltas[0].UpDelta != 250 || res3.Deltas[0].DownDelta != 400 {
		t.Fatalf("expected counter wraparound fallback to new counter value, got %+v", res3.Deltas)
	}

	// ResetTrafficBaseline restores fresh tracking
	ctrl.ResetTrafficBaseline()
	res4 := ctrl.ComputeTrafficDeltas(map[string]ClientTraffic{
		"outbound:warp-1": {UpBytes: 900, DownBytes: 1800},
	}, nil)
	if len(res4.Deltas) != 1 || res4.Deltas[0].Kind != "outbound" || res4.Deltas[0].OutboundTag != "warp-1" || res4.Deltas[0].UpDelta != 900 {
		t.Fatalf("expected outbound delta after baseline reset, got %+v", res4.Deltas)
	}

	// SetClientTrafficBaseline isolates single-client sync without disturbing other baselines
	ctrl.ResetTrafficBaseline()
	ctrl.ComputeTrafficDeltas(map[string]ClientTraffic{
		"alice@test": {UpBytes: 100, DownBytes: 200},
		"bob@test":   {UpBytes: 500, DownBytes: 1000},
	}, nil)
	ctrl.SetClientTrafficBaseline("alice@test", 300, 700)
	res5 := ctrl.ComputeTrafficDeltas(map[string]ClientTraffic{
		"alice@test": {UpBytes: 300, DownBytes: 700},
		"bob@test":   {UpBytes: 650, DownBytes: 1250},
	}, nil)
	if len(res5.Deltas) != 1 || res5.Deltas[0].Email != "bob@test" || res5.Deltas[0].UpDelta != 150 || res5.Deltas[0].DownDelta != 250 {
		t.Fatalf("expected only bob@test delta after alice baseline sync, got %+v", res5)
	}
}
