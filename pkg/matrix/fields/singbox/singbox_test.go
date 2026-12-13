package singbox

import (
	"strings"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/matrix/types"
)

func assertSingBoxFieldsValid(t *testing.T, context string, fields []types.FormField) {
	t.Helper()
	seen := make(map[string]bool, len(fields))
	for _, f := range fields {
		if f.ID == "" {
			t.Errorf("%s: form field has empty ID", context)
		}
		if seen[f.ID] {
			t.Errorf("%s: duplicate form field ID %q", context, f.ID)
		}
		seen[f.ID] = true
		if f.TargetField == "" {
			t.Errorf("%s (%s): empty TargetField", context, f.ID)
		}
		if strings.HasPrefix(f.Label, "UI_") {
			t.Errorf("%s (%s): untranslated Label key %q", context, f.ID, f.Label)
		}
	}
}

func TestSingBoxFields_InboundBuilders(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		withoutMux := BuildInboundDialerMuxGroup(lang, false)
		withMux := BuildInboundDialerMuxGroup(lang, true)
		if len(withoutMux) == 0 || len(withMux) <= len(withoutMux) {
			t.Fatalf("lang=%s: expected allowMux=true to append mux group (got without=%d, with=%d)", lang, len(withoutMux), len(withMux))
		}
		for _, grp := range withMux {
			if strings.HasPrefix(grp.Title, "UI_") {
				t.Errorf("lang=%s group %s: untranslated Title %q", lang, grp.ID, grp.Title)
			}
			assertSingBoxFieldsValid(t, "dialer/"+lang+"/"+grp.ID, grp.Fields)
		}

		extras := BuildInboundStreamExtras(lang)
		if len(extras) < 5 {
			t.Errorf("lang=%s: expected at least 5 stream extra fields, got %d", lang, len(extras))
		}
		assertSingBoxFieldsValid(t, "streamExtras/"+lang, extras)

		trojanGrp := BuildInboundTrojanFallbackGroup(lang)
		if trojanGrp.ID != "sb_trojan_fallback_group" || len(trojanGrp.Fields) < 2 {
			t.Errorf("unexpected trojan fallback group: %+v", trojanGrp)
		}
		assertSingBoxFieldsValid(t, "trojanFallback/"+lang, trojanGrp.Fields)

		tlsConditional := BuildInboundTLSExtraFields(lang, false)
		tlsAlways := BuildInboundTLSExtraFields(lang, true)
		if len(tlsConditional) == 0 || len(tlsConditional) != len(tlsAlways) {
			t.Fatalf("unexpected TLS extra fields lengths: %d vs %d", len(tlsConditional), len(tlsAlways))
		}
		if tlsConditional[0].ShowIf == nil {
			t.Errorf("expected conditional ShowIf when requireTLSAlways=false")
		}
		if tlsAlways[0].ShowIf != nil {
			t.Errorf("expected nil ShowIf when requireTLSAlways=true, got %+v", tlsAlways[0].ShowIf)
		}
		assertSingBoxFieldsValid(t, "tlsExtra/"+lang, tlsConditional)

		acmeCond := BuildInboundACMEGroup(lang, false)
		acmeAlways := BuildInboundACMEGroup(lang, true)
		if acmeCond.ShowIf == nil || acmeAlways.ShowIf != nil {
			t.Errorf("unexpected ACME ShowIf visibility: cond=%+v always=%+v", acmeCond.ShowIf, acmeAlways.ShowIf)
		}
		assertSingBoxFieldsValid(t, "acme/"+lang, acmeAlways.Fields)

		tlsGroups := BuildInboundTLSGroup(lang)
		if len(tlsGroups) < 2 {
			t.Errorf("expected at least 2 groups from BuildInboundTLSGroup, got %d", len(tlsGroups))
		}
		for _, grp := range tlsGroups {
			assertSingBoxFieldsValid(t, "tlsGroup/"+lang+"/"+grp.ID, grp.Fields)
		}
	}
}

func TestSingBoxFields_OutboundBuildersAndOptions(t *testing.T) {
	if len(OutboundTUICCongestionOptions()) < 3 {
		t.Errorf("expected at least 3 TUIC congestion options")
	}
	if len(OutboundTUICUDPRelayOptions()) < 2 {
		t.Errorf("expected at least 2 TUIC UDP relay options")
	}
	if len(OutboundShadowTLSVersionOptions()) < 3 {
		t.Errorf("expected at least 3 ShadowTLS version options")
	}

	for _, lang := range []string{"ru", "en"} {
		tabNoMux := BuildOutboundAdvancedTab(lang, false)
		tabWithMux := BuildOutboundAdvancedTab(lang, true)
		if len(tabNoMux.Groups) == 0 || len(tabWithMux.Groups) <= len(tabNoMux.Groups) {
			t.Fatalf("lang=%s: expected includeMux=true to include mux group (without=%d, with=%d)", lang, len(tabNoMux.Groups), len(tabWithMux.Groups))
		}
		for _, grp := range tabWithMux.Groups {
			assertSingBoxFieldsValid(t, "obAdv/"+lang+"/"+grp.ID, grp.Fields)
		}

		assertSingBoxFieldsValid(t, "obQUIC/"+lang, BuildOutboundQUICFields(lang))
		assertSingBoxFieldsValid(t, "obTLS/"+lang, BuildOutboundTLSExtraFields(lang))
		assertSingBoxFieldsValid(t, "obTransport/"+lang, BuildOutboundTransportExtraFields(lang))
	}
}
