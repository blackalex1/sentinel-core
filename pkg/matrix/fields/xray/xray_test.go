package xray

import (
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func assertXrayTabsValid(t *testing.T, name string, tabs []types.TabDefinition) {
	t.Helper()
	if len(tabs) < 4 {
		t.Fatalf("%s: expected at least 4 tabs, got %d", name, len(tabs))
	}
	seenTabs := make(map[string]bool, len(tabs))
	for _, tab := range tabs {
		if tab.ID == "" {
			t.Errorf("%s: empty tab ID", name)
		}
		if seenTabs[tab.ID] {
			t.Errorf("%s: duplicate tab ID %q", name, tab.ID)
		}
		seenTabs[tab.ID] = true
		if strings.HasPrefix(tab.Title, "UI_") {
			t.Errorf("%s (%s): untranslated tab Title %q", name, tab.ID, tab.Title)
		}
		for _, grp := range tab.Groups {
			for _, f := range grp.Fields {
				if f.ID == "" || f.TargetField == "" {
					t.Errorf("%s (%s/%s): invalid field %+v", name, tab.ID, grp.ID, f)
				}
				if strings.HasPrefix(f.Label, "UI_") {
					t.Errorf("%s (%s/%s): untranslated field label %q", name, tab.ID, f.ID, f.Label)
				}
			}
		}
	}
}

func TestXrayFields_InboundTabBuilders(t *testing.T) {
	builders := map[string]func(string) []types.TabDefinition{
		"socks":    BuildSocksTabDefinitions,
		"http":     BuildHTTPTabDefinitions,
		"dokodemo": BuildDokodemoTabDefinitions,
		"tun":      BuildTunTabDefinitions,
		"masque":   BuildMasqueTabDefinitions,
		"hysteria": BuildHysteriaTabDefinitions,
	}

	for name, fn := range builders {
		for _, lang := range []string{"ru", "en"} {
			tabs := fn(lang)
			assertXrayTabsValid(t, name+"/"+lang, tabs)
		}
	}

	// TUN protocol tab must contain groups for both xray-core and sing-box.
	tunTabs := BuildTunTabDefinitions("en")
	var hasXrayGroup, hasSingboxGroup bool
	for _, grp := range tunTabs[1].Groups {
		for _, eng := range grp.SupportedEngines {
			if eng == "xray-core" {
				hasXrayGroup = true
			}
			if eng == "sing-box" {
				hasSingboxGroup = true
			}
		}
	}
	if !hasXrayGroup || !hasSingboxGroup {
		t.Errorf("expected TUN protocol tab to include both xray-core and sing-box groups (xray=%v, singbox=%v)", hasXrayGroup, hasSingboxGroup)
	}
}

func TestXrayFields_OutboundBuilders(t *testing.T) {
	secNoReality := BuildOutboundSecurityExtraFields("en", false)
	secWithReality := BuildOutboundSecurityExtraFields("en", true)
	if len(secWithReality) != len(secNoReality)+1 {
		t.Fatalf("expected allowReality=true to add 1 extra field (got %d vs %d)", len(secWithReality), len(secNoReality))
	}
	if secWithReality[len(secWithReality)-1].ID != "ob-reality-mldsa65-verify" {
		t.Errorf("unexpected last field for allowReality=true: %q", secWithReality[len(secWithReality)-1].ID)
	}

	trNoXHTTP := BuildOutboundTransportExtraFields("en", false)
	trWithXHTTP := BuildOutboundTransportExtraFields("en", true)
	if len(trWithXHTTP) != len(trNoXHTTP)+1 {
		t.Fatalf("expected hasXHTTP=true to add 1 extra field (got %d vs %d)", len(trWithXHTTP), len(trNoXHTTP))
	}
	if trWithXHTTP[len(trWithXHTTP)-1].ID != "ob-xhttp-extra" {
		t.Errorf("unexpected last field for hasXHTTP=true: %q", trWithXHTTP[len(trWithXHTTP)-1].ID)
	}

	for _, lang := range []string{"ru", "en"} {
		groups := BuildOutboundMuxSockoptGroup(lang)
		if len(groups) < 2 {
			t.Errorf("lang=%s: expected at least 2 groups in BuildOutboundMuxSockoptGroup, got %d", lang, len(groups))
		}
		advTab := BuildOutboundAdvancedTab(lang)
		if advTab.ID != "xray_advanced" || len(advTab.Groups) < 3 {
			t.Errorf("lang=%s: unexpected BuildOutboundAdvancedTab result: %+v", lang, advTab)
		}
	}
}
