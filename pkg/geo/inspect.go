package geo

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
)

// CategoryInfo summarizes a single Geosite category in geosite.dat.
type CategoryInfo struct {
	Tag         string   `json:"tag"`
	DomainCount int      `json:"domainCount"`
	SampleItems []string `json:"sampleItems,omitempty"`
}

// GeoIPInfo summarizes a single CountryCode entry in geoip.dat.
type GeoIPInfo struct {
	CountryCode string `json:"countryCode"`
	CIDRCount   int    `json:"cidrCount"`
}

// InspectReport represents structured inspection output for geosite.dat and geoip.dat.
type InspectReport struct {
	Success           bool           `json:"success"`
	GeositeBytes      int64          `json:"geositeBytes"`
	GeoIPBytes        int64          `json:"geoipBytes"`
	GeositeCategories []CategoryInfo `json:"geositeCategories"`
	GeoIPCountries    []GeoIPInfo    `json:"geoipCountries"`
	Error             string         `json:"error,omitempty"`
}

// InspectGeoFiles reads geosite.dat and geoip.dat and returns structured protobuf statistics.
func InspectGeoFiles(geositePath, geoipPath string) (*InspectReport, error) {
	rep := &InspectReport{
		Success:           true,
		GeositeCategories: []CategoryInfo{},
		GeoIPCountries:    []GeoIPInfo{},
	}
	if strings.TrimSpace(geositePath) != "" {
		data, err := os.ReadFile(geositePath)
		if err != nil {
			return &InspectReport{Success: false, Error: fmt.Sprintf("failed to read geosite file: %v", err)}, err
		}
		rep.GeositeBytes = int64(len(data))
		rep.GeositeCategories = ParseGeositeProtobuf(data)
	}
	if strings.TrimSpace(geoipPath) != "" {
		data, err := os.ReadFile(geoipPath)
		if err != nil {
			return &InspectReport{Success: false, Error: fmt.Sprintf("failed to read geoip file: %v", err)}, err
		}
		rep.GeoIPBytes = int64(len(data))
		rep.GeoIPCountries = ParseGeoIPProtobuf(data)
	}
	return rep, nil
}

// ParseGeositeProtobuf decodes a V2Ray/Xray GeositeList protobuf payload into category stats.
func ParseGeositeProtobuf(data []byte) []CategoryInfo {
	var categories []CategoryInfo
	offset := 0

	for offset < len(data) {
		tagWire, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			break
		}
		offset += n
		wireType := tagWire & 7
		fieldNum := tagWire >> 3
		if wireType != 2 {
			break
		}
		length, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			break
		}
		offset += n
		if offset+int(length) > len(data) {
			break
		}
		if fieldNum == 1 {
			cat := ParseSingleSiteGroup(data[offset : offset+int(length)])
			if cat.Tag != "" {
				categories = append(categories, cat)
			}
		}
		offset += int(length)
	}

	sort.Slice(categories, func(i, j int) bool {
		return categories[i].Tag < categories[j].Tag
	})
	return categories
}

// ParseSingleSiteGroup decodes one Geosite Entry message.
func ParseSingleSiteGroup(data []byte) CategoryInfo {
	var cat CategoryInfo
	offset := 0

	for offset < len(data) {
		tagWire, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			break
		}
		offset += n
		fieldNum := tagWire >> 3
		wireType := tagWire & 7

		if wireType == 2 {
			length, n := binary.Uvarint(data[offset:])
			if n <= 0 {
				break
			}
			offset += n
			if offset+int(length) > len(data) {
				break
			}
			valBytes := data[offset : offset+int(length)]
			offset += int(length)

			if fieldNum == 1 {
				cat.Tag = string(valBytes)
			} else if fieldNum == 2 {
				cat.DomainCount++
				if len(cat.SampleItems) < 5 {
					if domainVal := extractDomainValue(valBytes); domainVal != "" {
						cat.SampleItems = append(cat.SampleItems, domainVal)
					}
				}
			}
		} else if wireType == 0 {
			_, n := binary.Uvarint(data[offset:])
			if n <= 0 {
				break
			}
			offset += n
		} else {
			break
		}
	}
	return cat
}

func extractDomainValue(domainData []byte) string {
	offset := 0
	for offset < len(domainData) {
		tagWire, n := binary.Uvarint(domainData[offset:])
		if n <= 0 {
			break
		}
		offset += n
		fieldNum := tagWire >> 3
		wireType := tagWire & 7
		if wireType == 2 {
			length, n := binary.Uvarint(domainData[offset:])
			if n <= 0 {
				break
			}
			offset += n
			if offset+int(length) > len(domainData) {
				break
			}
			if fieldNum == 2 {
				return string(domainData[offset : offset+int(length)])
			}
			offset += int(length)
		} else if wireType == 0 {
			_, n := binary.Uvarint(domainData[offset:])
			if n <= 0 {
				break
			}
			offset += n
		} else {
			break
		}
	}
	return ""
}

// ParseGeoIPProtobuf decodes a V2Ray/Xray GeoIPList protobuf payload into CIDR counts per country/service tag.
func ParseGeoIPProtobuf(data []byte) []GeoIPInfo {
	var list []GeoIPInfo
	offset := 0

	for offset < len(data) {
		tagWire, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			break
		}
		offset += n
		fieldNum := tagWire >> 3
		wireType := tagWire & 7
		if wireType != 2 {
			break
		}
		length, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			break
		}
		offset += n
		if offset+int(length) > len(data) {
			break
		}
		if fieldNum == 1 {
			g := ParseSingleGeoIP(data[offset : offset+int(length)])
			if g.CountryCode != "" {
				list = append(list, g)
			}
		}
		offset += int(length)
	}
	return list
}

// ParseSingleGeoIP decodes one GeoIP Entry message.
func ParseSingleGeoIP(data []byte) GeoIPInfo {
	var g GeoIPInfo
	offset := 0

	for offset < len(data) {
		tagWire, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			break
		}
		offset += n
		fieldNum := tagWire >> 3
		wireType := tagWire & 7
		if wireType == 2 {
			length, n := binary.Uvarint(data[offset:])
			if n <= 0 {
				break
			}
			offset += n
			if offset+int(length) > len(data) {
				break
			}
			valBytes := data[offset : offset+int(length)]
			offset += int(length)
			if fieldNum == 1 {
				g.CountryCode = string(valBytes)
			} else if fieldNum == 2 {
				g.CIDRCount++
			}
		} else if wireType == 0 {
			_, n := binary.Uvarint(data[offset:])
			if n <= 0 {
				break
			}
			offset += n
		} else {
			break
		}
	}
	return g
}
