package inbound

import (
	"testing"
)

func TestFields_VLESSTabs(t *testing.T) {
	tabs := BuildVLESSTabDefinitions("ru", true)
	if len(tabs) < 5 {
		t.Fatalf("expected at least 5 tabs for VLESS Xray, got: %d", len(tabs))
	}
}
