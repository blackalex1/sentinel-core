package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// GeoIPResult represents geolocation details for an arbitrary IP address.
type GeoIPResult struct {
	Success bool   `json:"success"`
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`
	Org     string `json:"org,omitempty"`
	Local   bool   `json:"local,omitempty"`
	Summary string `json:"summary"`
}

var (
	geoIPCacheMu sync.RWMutex
	geoIPCache   = make(map[string]GeoIPResult)
)

func isLocalOrSpecialIP(raw string) bool {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if trimmed == "" || strings.EqualFold(trimmed, "unknown") {
		return true
	}
	if strings.HasPrefix(trimmed, "127.") ||
		strings.HasPrefix(trimmed, "192.168.") ||
		strings.HasPrefix(trimmed, "10.") ||
		strings.HasPrefix(trimmed, "172.16.") {
		return true
	}
	parsed := net.ParseIP(trimmed)
	if parsed == nil {
		return false
	}
	return parsed.IsLoopback() ||
		parsed.IsPrivate() ||
		parsed.IsLinkLocalUnicast() ||
		parsed.IsLinkLocalMulticast() ||
		parsed.IsUnspecified()
}

func formatGeoIPSummary(country, city, org string) string {
	var parts []string
	if strings.TrimSpace(country) != "" {
		parts = append(parts, strings.TrimSpace(country))
	}
	if strings.TrimSpace(city) != "" {
		parts = append(parts, strings.TrimSpace(city))
	}
	if strings.TrimSpace(org) != "" {
		parts = append(parts, "ISP: "+strings.TrimSpace(org))
	}
	if len(parts) == 0 {
		return i18n.TGlobal("GEOIP_DETECTED")
	}
	return strings.Join(parts, " - ")
}

// LookupGeoIP resolves geolocation metadata for the given IP with bounded in-memory caching.
func LookupGeoIP(ip string, timeout time.Duration) GeoIPResult {
	return lookupGeoIPWithEndpoints(ip, timeout, "http://ip-api.com/json/", "https://ipwho.is/")
}

func lookupGeoIPWithEndpoints(ip string, timeout time.Duration, primaryBase, fallbackBase string) GeoIPResult {
	cleanIP := strings.Trim(strings.TrimSpace(ip), "[]")
	if isLocalOrSpecialIP(cleanIP) {
		return GeoIPResult{
			Success: true,
			IP:      cleanIP,
			Local:   true,
			Summary: i18n.TGlobal("GEOIP_LOCAL_NET"),
		}
	}

	geoIPCacheMu.RLock()
	if cached, ok := geoIPCache[cleanIP]; ok {
		geoIPCacheMu.RUnlock()
		return cached
	}
	geoIPCacheMu.RUnlock()

	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client := &http.Client{Timeout: timeout}

	// Primary: ip-api.com (matching legacy behavior + localized format)
	if res, ok := queryIPAPI(ctx, client, primaryBase, cleanIP); ok {
		storeGeoIPCache(cleanIP, res)
		return res
	}
	// Fallback: ipwho.is
	if fallbackBase != "" {
		if res, ok := queryIPWho(ctx, client, fallbackBase, cleanIP); ok {
			storeGeoIPCache(cleanIP, res)
			return res
		}
	}

	return GeoIPResult{
		Success: false,
		IP:      cleanIP,
		Summary: i18n.TGlobal("GEOIP_UNKNOWN"),
	}
}

func storeGeoIPCache(ip string, res GeoIPResult) {
	geoIPCacheMu.Lock()
	defer geoIPCacheMu.Unlock()
	if len(geoIPCache) > 5000 {
		geoIPCache = make(map[string]GeoIPResult)
	}
	geoIPCache[ip] = res
}

func queryIPAPI(ctx context.Context, client *http.Client, baseURL, ip string) (GeoIPResult, bool) {
	reqURL := strings.TrimRight(baseURL, "/") + "/" + url.PathEscape(ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return GeoIPResult{}, false
	}
	req.Header.Set("User-Agent", "SentinelCore/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return GeoIPResult{}, false
	}
	defer closeQuietly(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return GeoIPResult{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return GeoIPResult{}, false
	}
	var data struct {
		Status  string `json:"status"`
		Country string `json:"country"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if err := json.Unmarshal(body, &data); err != nil || !strings.EqualFold(data.Status, "success") {
		return GeoIPResult{}, false
	}
	return GeoIPResult{
		Success: true,
		IP:      ip,
		Country: data.Country,
		City:    data.City,
		Org:     data.Org,
		Summary: formatGeoIPSummary(data.Country, data.City, data.Org),
	}, true
}

func queryIPWho(ctx context.Context, client *http.Client, baseURL, ip string) (GeoIPResult, bool) {
	reqURL := fmt.Sprintf("%s/%s?output=json", strings.TrimRight(baseURL, "/"), url.PathEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return GeoIPResult{}, false
	}
	req.Header.Set("User-Agent", "SentinelCore/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return GeoIPResult{}, false
	}
	defer closeQuietly(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return GeoIPResult{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return GeoIPResult{}, false
	}
	var data struct {
		Success    bool   `json:"success"`
		Country    string `json:"country"`
		City       string `json:"city"`
		Connection struct {
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(body, &data); err != nil || !data.Success {
		return GeoIPResult{}, false
	}
	org := data.Connection.Org
	if org == "" {
		org = data.Connection.ISP
	}
	return GeoIPResult{
		Success: true,
		IP:      ip,
		Country: data.Country,
		City:    data.City,
		Org:     org,
		Summary: formatGeoIPSummary(data.Country, data.City, org),
	}, true
}
