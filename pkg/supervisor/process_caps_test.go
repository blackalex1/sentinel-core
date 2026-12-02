package supervisor

import (
	"reflect"
	"testing"
)

func TestParseProcStatusCaps(t *testing.T) {
	statusSample := `Name:	python
Umask:	0022
State:	S (sleeping)
CapInh:	0000000000000000
CapPrm:	0000000000001400
CapEff:	0000000000001400
CapBnd:	00000000a80425fb
CapAmb:	0000000000000000
`
	prm, bnd, ok := parseProcStatusCaps(statusSample)
	if !ok {
		t.Fatalf("expected parseProcStatusCaps to succeed")
	}
	if prm != 0x1400 {
		t.Fatalf("expected CapPrm=0x1400, got 0x%x", prm)
	}
	if bnd != 0xa80425fb {
		t.Fatalf("expected CapBnd=0xa80425fb, got 0x%x", bnd)
	}

	if _, _, ok := parseProcStatusCaps("Name:\tpython\nCapPrm:\t0000000000001400\n"); ok {
		t.Fatalf("expected missing CapBnd to return ok=false")
	}
	if _, _, ok := parseProcStatusCaps("CapPrm:\tnot_hex\nCapBnd:\t0000000000001400\n"); ok {
		t.Fatalf("expected invalid hex to return ok=false")
	}
}

func TestSelectAllowedAmbientCaps(t *testing.T) {
	fullDangerousMask := ^uint64(0)
	// Even if process somehow had all capabilities, only CAP_NET_BIND_SERVICE (10) and CAP_NET_ADMIN (12) may be selected.
	got := selectAllowedAmbientCaps(fullDangerousMask, fullDangerousMask)
	want := []uintptr{capNetBindService, capNetAdmin}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}

	// Only CAP_NET_BIND_SERVICE in both Permitted and Bounding.
	prmBindOnly := uint64(1) << capNetBindService
	got = selectAllowedAmbientCaps(prmBindOnly, fullDangerousMask)
	want = []uintptr{capNetBindService}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}

	// Present in Permitted but stripped from Bounding -> must not be selected.
	bndWithoutBind := fullDangerousMask &^ (uint64(1) << capNetBindService)
	got = selectAllowedAmbientCaps(prmBindOnly, bndWithoutBind)
	if len(got) != 0 {
		t.Fatalf("expected empty caps when missing from bounding set, got %v", got)
	}

	// Unprivileged process with no network caps.
	got = selectAllowedAmbientCaps(0, fullDangerousMask)
	if len(got) != 0 {
		t.Fatalf("expected empty caps for unprivileged mask, got %v", got)
	}
}
