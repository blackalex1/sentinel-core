package artifacts

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultUserAgent = "Sentinel-Panel-Updater/1.0"

type repoMeta struct {
	Owner      string
	Repo       string
	ReleaseURL string
}

var targetRepos = map[string]repoMeta{
	"xray":           {Owner: "XTLS", Repo: "Xray-core", ReleaseURL: "https://github.com/XTLS/Xray-core/releases"},
	"sing-box":       {Owner: "SagerNet", Repo: "sing-box", ReleaseURL: "https://github.com/SagerNet/sing-box/releases"},
	"hysteria2":      {Owner: "HyNetworks", Repo: "hysteria", ReleaseURL: "https://github.com/HyNetworks/hysteria/releases"},
	"sentinel-core":  {Owner: "blackalex1", Repo: "sentinel-core", ReleaseURL: "https://github.com/blackalex1/sentinel-core/releases"},
	"sentinel-panel": {Owner: "blackalex1", Repo: "sentinel-panel", ReleaseURL: "https://github.com/blackalex1/sentinel-panel/releases"},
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
		if osName == "windows" {
			if arch == "arm64" {
				assetName = "Xray-windows-arm64-v8a.zip"
			} else {
				assetName = "Xray-windows-64.zip"
			}
		} else {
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
	if len(assets) > 0 {
		return assets[0].BrowserDownloadURL
	}
	return ""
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
		if osName == "windows" {
			if arch == "arm64" {
				name = "Xray-windows-arm64-v8a.zip"
			} else {
				name = "Xray-windows-64.zip"
			}
		} else if arch == "arm64" {
			name = "Xray-linux-arm64-v8a.zip"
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

	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", defaultUserAgent)
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		if resp, err := client.Do(req); err == nil {
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode == http.StatusOK {
				var rawList []ghReleaseJSON
				if json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&rawList) == nil {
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
		}
	}

	if len(entries) == 0 && normTarget != "sentinel-core" && normTarget != "sentinel-panel" {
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
		StableVersion:    firstNonEmpty(stableVer, curr),
		LatestAnyVersion: firstNonEmpty(latestAnyVer, curr),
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

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
