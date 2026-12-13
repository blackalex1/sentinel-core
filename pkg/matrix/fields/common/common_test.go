package common

import (
	"testing"
)

func TestFields_BasicTab(t *testing.T) {
	tabRU := BuildBasicTab("ru", "vless", 443)
	if tabRU.ID != "basic" || tabRU.Title == "" {
		t.Fatalf("expected valid basic tab for RU, got: %+v", tabRU)
	}

	tabEN := BuildBasicTab("en", "vless", 443)
	if tabEN.ID != "basic" || tabEN.Title == "" {
		t.Fatalf("expected valid basic tab for EN, got: %+v", tabEN)
	}
}
