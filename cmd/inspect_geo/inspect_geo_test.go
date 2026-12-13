package main

import (
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/geo"
)

func TestParseSingleSiteGroup_Empty(t *testing.T) {
	cat := geo.ParseSingleSiteGroup([]byte{})
	if cat.Tag != "" {
		t.Fatalf("expected empty tag on empty data, got: %s", cat.Tag)
	}
}

func TestParseSingleGeoIP_Empty(t *testing.T) {
	g := geo.ParseSingleGeoIP([]byte{})
	if g.CountryCode != "" {
		t.Fatalf("expected empty country code on empty data, got: %s", g.CountryCode)
	}
}
