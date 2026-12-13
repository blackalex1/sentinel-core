package rotator

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var cacheFileMu sync.Mutex

// LoadCachedNodes reads cached VPN URIs from disk while excluding env/primary proxy URI.
func LoadCachedNodes(cachePath, excludeURI string) []string {
	if strings.TrimSpace(cachePath) == "" {
		return nil
	}
	cacheFileMu.Lock()
	defer cacheFileMu.Unlock()

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	excl := strings.TrimSpace(excludeURI)
	var out []string
	for _, u := range list {
		clean := strings.TrimSpace(u)
		if clean == "" {
			continue
		}
		if excl != "" && (clean == excl || strings.Contains(clean, excl)) {
			continue
		}
		out = append(out, clean)
	}
	return out
}

// SaveCachedNodes prepends new URIs to cached_vpn_nodes.json (capped at 50 entries).
func SaveCachedNodes(cachePath string, uris []string, excludeURI string) error {
	if strings.TrimSpace(cachePath) == "" || len(uris) == 0 {
		return nil
	}
	existing := LoadCachedNodes(cachePath, excludeURI)
	excl := strings.TrimSpace(excludeURI)

	seen := make(map[string]struct{})
	var combined []string
	for _, u := range append(append([]string(nil), uris...), existing...) {
		clean := strings.TrimSpace(u)
		if clean == "" {
			continue
		}
		if excl != "" && (clean == excl || strings.Contains(clean, excl)) {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		combined = append(combined, clean)
		if len(combined) >= 50 {
			break
		}
	}

	cacheFileMu.Lock()
	defer cacheFileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(combined, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cachePath, data, 0o644)
}

// RefreshDiskCache passively fetches Tier 1 & Tier 2 lists and updates cached URIs without port scanning.
func RefreshDiskCache(cachePath, excludeURI string) int {
	client := &http.Client{Timeout: 5 * time.Second}
	t1 := FetchTierURIs(client, BlackListSources)
	t2 := FetchTierURIs(client, WhiteListSources)

	var combined []string
	seen := make(map[string]struct{})
	for _, u := range append(t1, t2...) {
		if !isAllowedFailoverURI(u) {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		combined = append(combined, u)
		if len(combined) >= 50 {
			break
		}
	}
	if len(combined) == 0 {
		return 0
	}
	if err := SaveCachedNodes(cachePath, combined, excludeURI); err != nil {
		return 0
	}
	return len(combined)
}
