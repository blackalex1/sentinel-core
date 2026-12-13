package geo

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func encodeProtobufBytes(fieldNum int, val []byte) []byte {
	var buf []byte
	buf = binary.AppendUvarint(buf, uint64((fieldNum<<3)|2))
	buf = binary.AppendUvarint(buf, uint64(len(val)))
	buf = append(buf, val...)
	return buf
}

func TestInspectGeoFiles(t *testing.T) {
	domainMsg := encodeProtobufBytes(2, []byte("openai.com"))
	siteEntry := append(encodeProtobufBytes(1, []byte("openai")), encodeProtobufBytes(2, domainMsg)...)
	geositeList := encodeProtobufBytes(1, siteEntry)

	cidrMsg := encodeProtobufBytes(1, []byte{1, 1, 1, 1})
	geoipEntry := append(encodeProtobufBytes(1, []byte("CLOUDFLARE")), encodeProtobufBytes(2, cidrMsg)...)
	geoipList := encodeProtobufBytes(1, geoipEntry)

	dir := t.TempDir()
	gsPath := filepath.Join(dir, "geosite.dat")
	giPath := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(gsPath, geositeList, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(giPath, geoipList, 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := InspectGeoFiles(gsPath, giPath)
	if err != nil {
		t.Fatalf("InspectGeoFiles error: %v", err)
	}
	if !rep.Success || len(rep.GeositeCategories) != 1 || rep.GeositeCategories[0].Tag != "openai" {
		t.Fatalf("unexpected geosite categories: %+v", rep)
	}
	if rep.GeositeCategories[0].SampleItems[0] != "openai.com" {
		t.Fatalf("unexpected sample domain: %+v", rep.GeositeCategories[0])
	}
	if len(rep.GeoIPCountries) != 1 || rep.GeoIPCountries[0].CountryCode != "CLOUDFLARE" || rep.GeoIPCountries[0].CIDRCount != 1 {
		t.Fatalf("unexpected geoip entries: %+v", rep)
	}
}
