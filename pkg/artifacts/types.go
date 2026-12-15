package artifacts

import (
	"runtime"
	"strings"
)

const (
	DefaultGeoIPURL   = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
	DefaultGeositeURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	DefaultCacheTTL   = 900 // seconds
)

var DefaultMirrors = []string{
	"",
	"https://gh-proxy.com/",
	"https://ghfast.top/",
}

// ReleaseAsset describes a single downloadable asset attached to a GitHub release.
type ReleaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"download_url"`
	Size        int64  `json:"size"`
	ABI         string `json:"abi,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
}

// ReleaseEntry represents a single GitHub release item normalized for the UI and updaters.
type ReleaseEntry struct {
	Tag          string         `json:"tag"`
	Name         string         `json:"name"`
	DownloadURL  string         `json:"download_url,omitempty"`
	Prerelease   bool           `json:"prerelease"`
	IsPrerelease bool           `json:"is_prerelease"`
	PublishedAt  string         `json:"published_at,omitempty"`
	Body         string         `json:"body,omitempty"`
	HTMLURL      string         `json:"html_url,omitempty"`
	Assets       []ReleaseAsset `json:"assets,omitempty"`
}

// ListReleasesRequest configures fetching GitHub releases for a target component.
type ListReleasesRequest struct {
	Target            string `json:"target"` // xray | sing-box | hysteria2 | sentinel-core | sentinel-panel | sentinel-mobile
	Channel           string `json:"channel,omitempty"`
	IncludePrerelease bool   `json:"includePrerelease,omitempty"`
	Limit             int    `json:"limit,omitempty"`
	Force             bool   `json:"force,omitempty"`
	ProxyURL          string `json:"proxyUrl,omitempty"`
}

// ReleaseCheckRequest configures checking installed vs latest release for a target.
type ReleaseCheckRequest struct {
	Target         string `json:"target"` // sentinel-core | sentinel-panel | sentinel-mobile
	Channel        string `json:"channel,omitempty"`
	CurrentVersion string `json:"currentVersion,omitempty"`
	LoadedVersion  string `json:"loadedVersion,omitempty"`
	IsInstalled    bool   `json:"isInstalled,omitempty"`
	Force          bool   `json:"force,omitempty"`
	ProxyURL       string `json:"proxyUrl,omitempty"`
}

// ReleaseCheckResult describes current vs available update state.
type ReleaseCheckResult struct {
	Success           bool           `json:"success"`
	Error             string         `json:"error,omitempty"`
	Channel           string         `json:"channel"`
	IsInstalled       bool           `json:"is_installed,omitempty"`
	CurrentVersion    string         `json:"current_version"`
	LatestVersion     string         `json:"latest_version"`
	StableVersion     string         `json:"stable_version,omitempty"`
	LatestAnyVersion  string         `json:"latest_any_version,omitempty"`
	LatestPrerelease  bool           `json:"latest_is_prerelease"`
	IsPrerelease      bool           `json:"is_prerelease"`
	HasUpdate         bool           `json:"has_update"`
	LoadedVersion     string         `json:"loaded_version,omitempty"`
	RestartRequired   bool           `json:"restart_required,omitempty"`
	Changelog         string         `json:"changelog,omitempty"`
	Releases          []ReleaseEntry `json:"releases"`
	ReleaseURL        string         `json:"release_url"`
	DownloadURL       string         `json:"download_url,omitempty"`
}

// DownloadArtifactRequest instructs sentinel-core to download, verify, self-test, and install a binary/core.
type DownloadArtifactRequest struct {
	Target      string `json:"target"` // xray | sing-box | hysteria2 | sentinel-core
	BinDir      string `json:"binDir"`
	Version     string `json:"version,omitempty"`
	DownloadURL string `json:"downloadUrl,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Channel     string `json:"channel,omitempty"`
	ProxyURL    string `json:"proxyUrl,omitempty"`
	Force       bool   `json:"force,omitempty"`
	TaskKey     string `json:"taskKey,omitempty"`
}

// DownloadArtifactResult returns the outcome of an artifact install operation.
type DownloadArtifactResult struct {
	Success         bool   `json:"success"`
	Version         string `json:"version,omitempty"`
	BinPath         string `json:"binPath,omitempty"`
	LibPath         string `json:"libPath,omitempty"`
	RestartRequired bool   `json:"restart_required,omitempty"`
	Message         string `json:"msg,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ProgressSnapshot captures live download/install progress for polling endpoints.
type ProgressSnapshot struct {
	Active          bool   `json:"active"`
	Percent         int    `json:"percent"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	Speed           string `json:"speed"`
	ETA             string `json:"eta"`
	Stage           string `json:"stage"`
	Filename        string `json:"filename"`
	Finished        bool   `json:"finished"`
	Success         bool   `json:"success"`
	Error           string `json:"error"`
}

// GeoDownloadRequest configures downloading geoip.dat and geosite.dat.
type GeoDownloadRequest struct {
	BinDir     string `json:"binDir"`
	GeoIPURL   string `json:"geoipUrl,omitempty"`
	GeositeURL string `json:"geositeUrl,omitempty"`
	ProxyURL   string `json:"proxyUrl,omitempty"`
}

// GeoDownloadResult reports download status per file.
type GeoDownloadResult struct {
	Success bool     `json:"success"`
	GeoIP   bool     `json:"geoip"`
	Geosite bool     `json:"geosite"`
	Errors  []string `json:"errors"`
}

// GeoFileMeta describes an installed .dat file on disk.
type GeoFileMeta struct {
	Exists    bool    `json:"exists"`
	SizeKB    float64 `json:"size_kb"`
	UpdatedAt *string `json:"updated_at"`
}

// GeoFilesStatus summarizes installed geo files and active URLs.
type GeoFilesStatus struct {
	GeoIP      GeoFileMeta `json:"geoip.dat"`
	Geosite    GeoFileMeta `json:"geosite.dat"`
	GeoIPURL   string      `json:"geoip_url"`
	GeositeURL string      `json:"geosite_url"`
}

// NormalizeTarget maps core/target aliases to canonical identifiers.
func NormalizeTarget(target string) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "xray", "xray-core":
		return "xray"
	case "singbox", "sing-box":
		return "sing-box"
	case "hysteria", "hysteria2", "hy2":
		return "hysteria2"
	case "sentinel-core", "core", "sentinel_core":
		return "sentinel-core"
	case "sentinel-panel", "panel", "sentinel_panel":
		return "sentinel-panel"
	case "sentinel-mobile", "mobile", "sentinel_mobile":
		return "sentinel-mobile"
	default:
		return strings.ToLower(strings.TrimSpace(target))
	}
}

// PlatformStrings returns (osName, arch, libExt, exeExt) matching GitHub release assets.
func PlatformStrings() (string, string, string, string) {
	osName := runtime.GOOS
	if osName != "windows" && osName != "darwin" && osName != "android" {
		osName = "linux"
	}
	arch := "amd64"
	switch runtime.GOARCH {
	case "arm64":
		arch = "arm64"
	case "arm":
		if osName == "android" {
			arch = "arm"
		} else {
			arch = "armv7"
		}
	case "amd64":
		if osName == "android" {
			arch = "x86_64"
		}
	case "386":
		arch = "386"
	}
	libExt := ".so"
	exeExt := ""
	switch osName {
	case "windows":
		libExt = ".dll"
		exeExt = ".exe"
	case "darwin":
		libExt = ".dylib"
	}
	return osName, arch, libExt, exeExt
}
