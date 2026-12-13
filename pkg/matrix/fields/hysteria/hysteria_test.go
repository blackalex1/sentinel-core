package hysteria

import (
	"testing"
)

func TestFields_Hysteria2Tabs(t *testing.T) {
	tabs := BuildHysteria2TabDefinitions("ru")
	if len(tabs) < 4 {
		t.Fatalf("expected at least 4 tabs for Hysteria 2, got: %d", len(tabs))
	}
}
