package rotator

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const rotatorUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Sentinel/1.0"

// ExpandSourceMirrors returns direct + CDN mirror candidates for a GitHub raw URL.
func ExpandSourceMirrors(rawURL string) []string {
	u := strings.TrimSpace(rawURL)
	if u == "" || (!strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://")) {
		return nil
	}
	candidates := []string{u}
	if strings.Contains(u, "raw.githubusercontent.com/") {
		rest := strings.SplitN(u, "raw.githubusercontent.com/", 2)[1]
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) == 3 {
			user, repo, branchPath := parts[0], parts[1], parts[2]
			branch, filePath := branchPath, ""
			if idx := strings.Index(branchPath, "/"); idx >= 0 {
				branch = branchPath[:idx]
				filePath = branchPath[idx+1:]
			}
			candidates = append(candidates,
				fmt.Sprintf("https://fastly.jsdelivr.net/gh/%s/%s@%s/%s", user, repo, branch, filePath),
				fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s", user, repo, branch, filePath),
			)
		}
	}
	candidates = append(candidates, "https://ghfast.top/"+u, "https://gh-proxy.com/"+u)
	return candidates
}

// FetchSingleSource downloads a subscription or proxy list using mirror fallbacks.
func FetchSingleSource(client *http.Client, baseURL string) []string {
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	for _, cand := range ExpandSourceMirrors(baseURL) {
		req, err := http.NewRequest(http.MethodGet, cand, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", rotatorUserAgent)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		if err != nil || len(body) <= 10 {
			continue
		}
		var lines []string
		for _, ln := range strings.Split(string(body), "\n") {
			trimmed := strings.TrimSpace(ln)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				lines = append(lines, trimmed)
			}
		}
		if len(lines) > 0 {
			return lines
		}
	}
	return nil
}

// FetchTierURIs concurrently downloads all sources for a tier and deduplicates URIs.
func FetchTierURIs(client *http.Client, sources []string) []string {
	if len(sources) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	perSource := make([][]string, len(sources))
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, urlStr string) {
			defer wg.Done()
			perSource[idx] = FetchSingleSource(client, urlStr)
		}(i, src)
	}
	wg.Wait()

	seen := make(map[string]struct{})
	var out []string
	for _, list := range perSource {
		for _, item := range list {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}
