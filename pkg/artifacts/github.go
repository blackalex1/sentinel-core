package artifacts

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

const defaultUserAgent = "Sentinel-Panel-Updater/1.0"

type repoMeta struct {
	Owner      string
	Repo       string
	ReleaseURL string
}

var targetRepos = map[string]repoMeta{
	"xray":            {Owner: "XTLS", Repo: "Xray-core", ReleaseURL: "https://github.com/XTLS/Xray-core/releases"},
	"sing-box":        {Owner: "SagerNet", Repo: "sing-box", ReleaseURL: "https://github.com/SagerNet/sing-box/releases"},
	"hysteria2":       {Owner: "HyNetworks", Repo: "hysteria", ReleaseURL: "https://github.com/HyNetworks/hysteria/releases"},
	"sentinel-core":   {Owner: "blackalex1", Repo: "sentinel-core", ReleaseURL: "https://github.com/blackalex1/sentinel-core/releases"},
	"sentinel-panel":  {Owner: "blackalex1", Repo: "sentinel-panel", ReleaseURL: "https://github.com/blackalex1/sentinel-panel/releases"},
	"sentinel-mobile": {Owner: "blackalex1", Repo: "sentinel-mobile", ReleaseURL: "https://github.com/blackalex1/sentinel-mobile/releases"},
}

type cacheItem struct {
	fetchedAt time.Time
	releases  []ReleaseEntry
}

var (
	releaseCacheMu sync.Mutex
	releaseCache   = make(map[string]cacheItem)
	gitHubAPIBase  = "https://api.github.com"
	gitHubWebBase  = "https://github.com"
)

// InvalidateReleaseCache clears cached GitHub release metadata.
func InvalidateReleaseCache() {
	releaseCacheMu.Lock()
	defer releaseCacheMu.Unlock()
	releaseCache = make(map[string]cacheItem)
}

func newHTTPClient(proxyURL string, timeout time.Duration) *http.Client {
	tr := &http.Transport{}
	cleanProxy := strings.TrimSpace(proxyURL)
	if cleanProxy != "" {
		if parsed, err := url.Parse(cleanProxy); err == nil {
			tr.Proxy = http.ProxyURL(parsed)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

type ghAssetJSON struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

func normalizeGitHubDigestSHA256(digest string) string {
	trimmed := strings.TrimSpace(digest)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "sha256:") {
		trimmed = strings.TrimSpace(trimmed[len("sha256:"):])
	}
	if len(trimmed) != 64 {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return ""
		}
	}
	return strings.ToLower(trimmed)
}

var (
	clipboardCopyTagRE = regexp.MustCompile(`(?is)<clipboard-copy\b[^>]*>`)
	ariaLabelAttrRE    = regexp.MustCompile(`(?is)\baria-label\s*=\s*"([^"]+)"`)
	digestValueAttrRE  = regexp.MustCompile(`(?is)\bvalue\s*=\s*"sha256:([0-9a-fA-F]{64})"`)
	liBlockRE          = regexp.MustCompile(`(?is)<li\b[^>]*>(.*?)</li>`)
	hrefAssetRE        = regexp.MustCompile(`(?is)href\s*=\s*"[^"]*?/releases/download/[^"/]+/([^"?#/]+)"`)
	inlineDigestRE     = regexp.MustCompile(`(?i)\bsha256:([0-9a-fA-F]{64})\b`)
)

// ParseExpandedAssetsSHA256 extracts filename -> lowercase SHA-256 digests from GitHub expanded_assets HTML.
func ParseExpandedAssetsSHA256(rawHTML string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(rawHTML) == "" {
		return out
	}
	for _, tag := range clipboardCopyTagRE.FindAllString(rawHTML, -1) {
		valM := digestValueAttrRE.FindStringSubmatch(tag)
		ariaM := ariaLabelAttrRE.FindStringSubmatch(tag)
		if len(valM) < 2 || len(ariaM) < 2 {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(ariaM[1]))
		if len(fields) == 0 {
			continue
		}
		fname := filepath.Base(strings.TrimSpace(fields[len(fields)-1]))
		if fname != "" {
			out[fname] = strings.ToLower(valM[1])
		}
	}
	for _, blk := range liBlockRE.FindAllStringSubmatch(rawHTML, -1) {
		if len(blk) < 2 {
			continue
		}
		hrefM := hrefAssetRE.FindStringSubmatch(blk[1])
		digM := inlineDigestRE.FindStringSubmatch(blk[1])
		if len(hrefM) >= 2 && len(digM) >= 2 {
			fname := filepath.Base(strings.TrimSpace(hrefM[1]))
			if fname != "" {
				if _, exists := out[fname]; !exists {
					out[fname] = strings.ToLower(digM[1])
				}
			}
		}
	}
	return out
}

func expandAPIMirrorURLs(rawURL string) []string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return nil
	}
	if !strings.HasPrefix(u, "https://api.github.com/") {
		return []string{u}
	}
	out := []string{u}
	for _, m := range DefaultMirrors {
		if m != "" {
			out = append(out, m+u)
		}
	}
	return out
}

func doHTTPGetBytes(client *http.Client, candidateURLs []string, acceptHeader string, maxBytes int64) ([]byte, bool) {
	for _, rawURL := range candidateURLs {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", defaultUserAgent)
		if acceptHeader != "" {
			req.Header.Set("Accept", acceptHeader)
		}
		resp, err := client.Do(req)
		if err != nil || resp == nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
		if readErr == nil && len(body) > 0 {
			return body, true
		}
	}
	return nil, false
}

func decodeGHReleaseAssets(rawAssets []ghAssetJSON) []ReleaseAsset {
	releaseAssets := make([]ReleaseAsset, 0, len(rawAssets))
	for _, a := range rawAssets {
		if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.BrowserDownloadURL) == "" {
			continue
		}
		releaseAssets = append(releaseAssets, ReleaseAsset{
			Name:        a.Name,
			DownloadURL: a.BrowserDownloadURL,
			Size:        a.Size,
			ABI:         mapAssetABI(a.Name),
			SHA256:      normalizeGitHubDigestSHA256(a.Digest),
		})
	}
	return releaseAssets
}

func candidateTagsForLookup(normTarget, rawTag string) []string {
	t := strings.TrimSpace(rawTag)
	if t == "" {
		return nil
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(t, "app/"), "v")
	seen := make(map[string]bool)
	var out []string
	add := func(cand string) {
		if cand != "" && !seen[cand] {
			seen[cand] = true
			out = append(out, cand)
		}
	}
	add(t)
	if normTarget == "hysteria2" && !strings.HasPrefix(t, "app/") {
		add("app/v" + clean)
	}
	add("v" + clean)
	add(clean)
	return out
}

func fetchReleaseAssetsByTag(normTarget, tag, proxyURL string) []ReleaseAsset {
	meta, ok := targetRepos[normTarget]
	if !ok {
		return nil
	}
	client := newHTTPClient(proxyURL, 8*time.Second)
	for _, candTag := range candidateTagsForLookup(normTarget, tag) {
		apiURL := fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s", strings.TrimRight(gitHubAPIBase, "/"), meta.Owner, meta.Repo, candTag)
		body, got := doHTTPGetBytes(client, expandAPIMirrorURLs(apiURL), "application/vnd.github.v3+json", 2*1024*1024)
		if !got {
			continue
		}
		var rel ghReleaseJSON
		if json.Unmarshal(body, &rel) == nil && len(rel.Assets) > 0 {
			return decodeGHReleaseAssets(rel.Assets)
		}
	}
	return nil
}

func fetchExpandedAssetsSHA256(normTarget, tag, wantAsset, proxyURL string) string {
	meta, ok := targetRepos[normTarget]
	if !ok || strings.TrimSpace(wantAsset) == "" {
		return ""
	}
	client := newHTTPClient(proxyURL, 8*time.Second)
	for _, candTag := range candidateTagsForLookup(normTarget, tag) {
		expURL := fmt.Sprintf("%s/%s/%s/releases/expanded_assets/%s", strings.TrimRight(gitHubWebBase, "/"), meta.Owner, meta.Repo, candTag)
		body, got := doHTTPGetBytes(client, expandMirrorURLs(expURL), "text/html", 2*1024*1024)
		if !got {
			continue
		}
		digests := ParseExpandedAssetsSHA256(string(body))
		if sha := digests[wantAsset]; sha != "" {
			return sha
		}
	}
	return ""
}

type ghReleaseJSON struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	PublishedAt string        `json:"published_at"`
	Body        string        `json:"body"`
	HTMLURL     string        `json:"html_url"`
	Assets      []ghAssetJSON `json:"assets"`
}

func selectAssetDownloadURL(normTarget, rawTag string, assets []ghAssetJSON) string {
	osName, arch, libExt, exeExt := PlatformStrings()
	cleanTag := strings.TrimPrefix(strings.TrimPrefix(rawTag, "app/"), "v")

	var expectedNames []string
	var fallbackMatchers func(lowerName string) bool

	switch normTarget {
	case "xray":
		var assetName string
		switch osName {
		case "windows":
			if arch == "arm64" {
				assetName = "Xray-windows-arm64-v8a.zip"
			} else {
				assetName = "Xray-windows-64.zip"
			}
		case "android":
			switch arch {
			case "arm64":
				assetName = "Xray-android-arm64-v8a.zip"
			case "arm":
				assetName = "Xray-android-armeabi-v7a.zip"
			case "x86_64", "amd64":
				assetName = "Xray-android-amd64.zip"
			default:
				assetName = "Xray-android-arm64-v8a.zip"
			}
		default:
			if arch == "arm64" {
				assetName = "Xray-linux-arm64-v8a.zip"
			} else {
				assetName = "Xray-linux-64.zip"
			}
		}
		expectedNames = []string{assetName}
	case "sing-box":
		ext := ".tar.gz"
		if osName == "windows" {
			ext = ".zip"
		}
		expectedNames = []string{fmt.Sprintf("sing-box-%s-%s-%s%s", cleanTag, osName, arch, ext)}
		fallbackMatchers = func(n string) bool {
			return strings.Contains(n, osName) && strings.Contains(n, arch) &&
				!strings.Contains(n, "legacy") && (strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".tar.gz"))
		}
	case "hysteria2":
		hyArch := arch
		if hyArch == "armv7" {
			hyArch = "arm"
		}
		expectedNames = []string{fmt.Sprintf("hysteria-%s-%s%s", osName, hyArch, exeExt)}
		fallbackMatchers = func(n string) bool {
			return strings.Contains(n, osName) && strings.Contains(n, hyArch) && !strings.Contains(n, "-avx")
		}
	case "sentinel-core":
		expectedNames = []string{fmt.Sprintf("libsentinel-core-%s-%s%s", osName, arch, libExt)}
		expectedABI := ""
		if osName == "android" {
			switch arch {
			case "arm64":
				expectedABI = "arm64-v8a"
			case "arm":
				expectedABI = "armeabi-v7a"
			case "x86_64":
				expectedABI = "x86_64"
			}
		}
		fallbackMatchers = func(n string) bool {
			if !strings.HasSuffix(n, strings.ToLower(libExt)) {
				return false
			}
			if expectedABI != "" {
				return mapAssetABI(n) == expectedABI
			}
			return strings.Contains(n, osName) && strings.Contains(n, arch)
		}
	case "sentinel-mobile":
		fallbackMatchers = func(n string) bool {
			return strings.HasSuffix(n, ".apk")
		}
	}

	for _, exp := range expectedNames {
		expLower := strings.ToLower(exp)
		for _, a := range assets {
			if strings.ToLower(a.Name) == expLower {
				return a.BrowserDownloadURL
			}
		}
	}
	if fallbackMatchers != nil {
		for _, a := range assets {
			if fallbackMatchers(strings.ToLower(a.Name)) {
				return a.BrowserDownloadURL
			}
		}
	}
	return ""
}

func mapAssetABI(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "android-arm64") || strings.Contains(lower, "arm64-v8a"):
		return "arm64-v8a"
	case strings.Contains(lower, "android-arm.") || strings.Contains(lower, "android-armv7") || strings.Contains(lower, "armeabi-v7a"):
		return "armeabi-v7a"
	case strings.Contains(lower, "android-x86_64") || strings.Contains(lower, "android-amd64"):
		return "x86_64"
	case strings.Contains(lower, "windows-amd64") || strings.Contains(lower, "windows-64"):
		return "windows-amd64"
	case strings.Contains(lower, "linux-amd64") || strings.Contains(lower, "linux-64"):
		return "linux-amd64"
	case strings.Contains(lower, "linux-arm64"):
		return "linux-arm64"
	default:
		return "unknown"
	}
}

func buildAtomAssetURL(normTarget, rawTag string, meta repoMeta) string {
	osName, arch, _, exeExt := PlatformStrings()
	cleanTag := strings.TrimPrefix(strings.TrimPrefix(rawTag, "app/"), "v")
	switch normTarget {
	case "xray":
		tag := rawTag
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		name := "Xray-linux-64.zip"
		switch osName {
		case "windows":
			if arch == "arm64" {
				name = "Xray-windows-arm64-v8a.zip"
			} else {
				name = "Xray-windows-64.zip"
			}
		case "android":
			switch arch {
			case "arm64":
				name = "Xray-android-arm64-v8a.zip"
			case "arm":
				name = "Xray-android-armeabi-v7a.zip"
			case "x86_64", "amd64":
				name = "Xray-android-amd64.zip"
			default:
				name = "Xray-android-arm64-v8a.zip"
			}
		default:
			if arch == "arm64" {
				name = "Xray-linux-arm64-v8a.zip"
			}
		}
		return fmt.Sprintf("%s/%s/%s/releases/download/%s/%s", gitHubWebBase, meta.Owner, meta.Repo, tag, name)
	case "sing-box":
		tag := rawTag
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		ext := ".tar.gz"
		if osName == "windows" {
			ext = ".zip"
		}
		return fmt.Sprintf("%s/%s/%s/releases/download/%s/sing-box-%s-%s-%s%s", gitHubWebBase, meta.Owner, meta.Repo, tag, cleanTag, osName, arch, ext)
	case "hysteria2":
		tag := rawTag
		if !strings.HasPrefix(tag, "app/") {
			if strings.HasPrefix(tag, "v") {
				tag = "app/" + tag
			} else {
				tag = "app/v" + tag
			}
		}
		hyArch := arch
		if hyArch == "armv7" {
			hyArch = "arm"
		}
		return fmt.Sprintf("%s/%s/%s/releases/download/%s/hysteria-%s-%s%s", gitHubWebBase, meta.Owner, meta.Repo, tag, osName, hyArch, exeExt)
	default:
		return fmt.Sprintf("%s/%s/%s/releases/tag/%s", gitHubWebBase, meta.Owner, meta.Repo, rawTag)
	}
}

func fetchAtomReleases(normTarget string, meta repoMeta, client *http.Client) []ReleaseEntry {
	atomURL := fmt.Sprintf("%s/%s/%s/releases.atom", gitHubWebBase, meta.Owner, meta.Repo)
	req, err := http.NewRequest(http.MethodGet, atomURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", defaultUserAgent)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil
	}

	var feed struct {
		Entries []struct {
			Title   string `xml:"title"`
			Updated string `xml:"updated"`
		} `xml:"entry"`
	}
	if xml.Unmarshal(body, &feed) != nil {
		return nil
	}
	out := make([]ReleaseEntry, 0, len(feed.Entries))
	for _, e := range feed.Entries {
		fields := strings.Fields(strings.TrimSpace(e.Title))
		if len(fields) == 0 {
			continue
		}
		rawTag := fields[len(fields)-1]
		cleanTag := strings.TrimPrefix(rawTag, "app/")
		if !strings.HasPrefix(cleanTag, "v") && !strings.HasPrefix(cleanTag, "V") {
			cleanTag = "v" + cleanTag
		}
		isPre := IsPrereleaseTag(cleanTag, false)
		out = append(out, ReleaseEntry{
			Tag:          cleanTag,
			Name:         cleanTag,
			DownloadURL:  buildAtomAssetURL(normTarget, rawTag, meta),
			Prerelease:   isPre,
			IsPrerelease: isPre,
			PublishedAt:  e.Updated,
			HTMLURL:      fmt.Sprintf("%s/%s/%s/releases/tag/%s", gitHubWebBase, meta.Owner, meta.Repo, rawTag),
		})
	}
	return out
}

func fetchAllTargetReleases(normTarget, proxyURL string, force bool) ([]ReleaseEntry, bool, error) {
	meta, ok := targetRepos[normTarget]
	if !ok {
		return nil, false, fmt.Errorf("unsupported artifact target: %s", normTarget)
	}

	cacheKey := normTarget
	if !force {
		releaseCacheMu.Lock()
		if item, exists := releaseCache[cacheKey]; exists && time.Since(item.fetchedAt) < DefaultCacheTTL*time.Second && len(item.releases) > 0 {
			copied := append([]ReleaseEntry(nil), item.releases...)
			releaseCacheMu.Unlock()
			return copied, true, nil
		}
		releaseCacheMu.Unlock()
	}

	client := newHTTPClient(proxyURL, 8*time.Second)
	apiURL := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=30", strings.TrimRight(gitHubAPIBase, "/"), meta.Owner, meta.Repo)

	var entries []ReleaseEntry
	fetchOK := false

	if body, ok := doHTTPGetBytes(client, expandAPIMirrorURLs(apiURL), "application/vnd.github.v3+json", 4*1024*1024); ok {
		var rawList []ghReleaseJSON
		if json.Unmarshal(body, &rawList) == nil {
			fetchOK = true
			for _, r := range rawList {
				if r.Draft || strings.TrimSpace(r.TagName) == "" {
					continue
				}
				tag := strings.TrimPrefix(r.TagName, "app/")
				isPre := IsPrereleaseTag(tag, r.Prerelease)
				dl := selectAssetDownloadURL(normTarget, r.TagName, r.Assets)
				name := strings.TrimSpace(r.Name)
				if name == "" {
					name = tag
				}
				entries = append(entries, ReleaseEntry{
					Tag:          tag,
					Name:         name,
					DownloadURL:  dl,
					Prerelease:   isPre,
					IsPrerelease: isPre,
					PublishedAt:  r.PublishedAt,
					Body:         r.Body,
					HTMLURL:      r.HTMLURL,
					Assets:       decodeGHReleaseAssets(r.Assets),
				})
			}
			sort.SliceStable(entries, func(i, j int) bool {
				if c := CompareVersions(entries[i].Tag, entries[j].Tag); c != 0 {
					return c > 0
				}
				return entries[i].PublishedAt > entries[j].PublishedAt
			})
		}
	}

	if len(entries) == 0 && normTarget != "sentinel-core" && normTarget != "sentinel-panel" && normTarget != "sentinel-mobile" {
		if atom := fetchAtomReleases(normTarget, meta, client); len(atom) > 0 {
			entries = atom
			fetchOK = true
		}
	}

	if fetchOK {
		releaseCacheMu.Lock()
		releaseCache[cacheKey] = cacheItem{fetchedAt: time.Now(), releases: append([]ReleaseEntry(nil), entries...)}
		releaseCacheMu.Unlock()
		return entries, true, nil
	}

	releaseCacheMu.Lock()
	if stale, exists := releaseCache[cacheKey]; exists {
		copied := append([]ReleaseEntry(nil), stale.releases...)
		releaseCacheMu.Unlock()
		return copied, false, nil
	}
	releaseCacheMu.Unlock()

	return nil, false, nil
}

// ListReleases returns GitHub releases filtered by channel / prerelease preference.
func ListReleases(req ListReleasesRequest) ([]ReleaseEntry, error) {
	norm := NormalizeTarget(req.Target)
	all, _, err := fetchAllTargetReleases(norm, req.ProxyURL, req.Force)
	if err != nil {
		return nil, err
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 20
	}
	includePre := req.IncludePrerelease || NormalizeChannel(req.Channel) == "beta"
	out := make([]ReleaseEntry, 0, limit)
	for _, r := range all {
		if !includePre && (r.Prerelease || r.IsPrerelease) {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// CheckReleaseUpdate compares installed/loaded version against latest GitHub releases.
func CheckReleaseUpdate(req ReleaseCheckRequest) ReleaseCheckResult {
	norm := NormalizeTarget(req.Target)
	meta, ok := targetRepos[norm]
	if !ok {
		return ReleaseCheckResult{Success: false, Error: fmt.Sprintf("unsupported target: %s", req.Target)}
	}
	channel := NormalizeChannel(req.Channel)
	all, _, err := fetchAllTargetReleases(norm, req.ProxyURL, req.Force)
	if err != nil {
		return ReleaseCheckResult{Success: false, Channel: channel, Error: err.Error(), ReleaseURL: meta.ReleaseURL}
	}

	var stableList, visibleList []ReleaseEntry
	for _, r := range all {
		if !r.Prerelease {
			stableList = append(stableList, r)
		}
		if channel == "beta" || !r.Prerelease {
			visibleList = append(visibleList, r)
		}
	}

	stableVer := ""
	if len(stableList) > 0 {
		stableVer = stableList[0].Tag
	}
	latestAnyVer := ""
	if len(all) > 0 {
		latestAnyVer = all[0].Tag
	}

	var chosen *ReleaseEntry
	if len(visibleList) > 0 {
		chosen = &visibleList[0]
	}

	curr := strings.TrimSpace(req.CurrentVersion)
	latestVer := curr
	latestPre := false
	changelog := ""
	dlURL := meta.ReleaseURL
	hasUpdate := false

	if chosen != nil && chosen.Tag != "" {
		latestVer = chosen.Tag
		latestPre = chosen.Prerelease
		changelog = chosen.Body
		if chosen.HTMLURL != "" {
			dlURL = chosen.HTMLURL
		}
		if norm == "sentinel-panel" {
			hasUpdate = IsNewerVersion(chosen.Tag, curr)
		} else if !req.IsInstalled || NormalizeVersion(curr) == "" {
			hasUpdate = true
		} else {
			hasUpdate = IsNewerVersion(chosen.Tag, curr)
		}
	}

	if len(visibleList) > 15 {
		visibleList = visibleList[:15]
	}
	if visibleList == nil {
		visibleList = []ReleaseEntry{}
	}

	return ReleaseCheckResult{
		Success:          true,
		Channel:          channel,
		IsInstalled:      req.IsInstalled,
		CurrentVersion:   curr,
		LatestVersion:    latestVer,
		StableVersion:    common.FirstNonEmptyTrimmed(stableVer, curr),
		LatestAnyVersion: common.FirstNonEmptyTrimmed(latestAnyVer, curr),
		LatestPrerelease: latestPre,
		IsPrerelease:     latestPre,
		HasUpdate:        hasUpdate,
		LoadedVersion:    strings.TrimSpace(req.LoadedVersion),
		RestartRequired:  IsRestartRequired(req.IsInstalled, curr, req.LoadedVersion),
		Changelog:        changelog,
		Releases:         visibleList,
		ReleaseURL:       meta.ReleaseURL,
		DownloadURL:      dlURL,
	}
}
