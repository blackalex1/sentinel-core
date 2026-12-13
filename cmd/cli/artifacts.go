package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/blackalex1/sentinel-core/pkg/artifacts"
)

func printJSONAndExit(v any, ok bool) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
	if !ok {
		exitFunc(1)
	}
}

func handleArtifactsList() {
	fs := flag.NewFlagSet("artifacts-list", flag.ExitOnError)
	target := fs.String("target", "", "Target component (xray|sing-box|hysteria2|sentinel-core|sentinel-panel)")
	channel := fs.String("channel", "stable", "Release channel (stable|dev)")
	prerelease := fs.Bool("prerelease", false, "Include prereleases")
	limit := fs.Int("limit", 15, "Maximum releases to return")
	force := fs.Bool("force", false, "Bypass release cache")
	proxyURL := fs.String("proxy", "", "Optional HTTP/SOCKS5 proxy URL")
	_ = fs.Parse(os.Args[2:])

	releases, err := artifacts.ListReleases(artifacts.ListReleasesRequest{
		Target:            *target,
		Channel:           *channel,
		IncludePrerelease: *prerelease,
		Limit:             *limit,
		Force:             *force,
		ProxyURL:          *proxyURL,
	})
	if err != nil {
		printJSONAndExit(map[string]any{"success": false, "error": err.Error()}, false)
		return
	}
	printJSONAndExit(map[string]any{"success": true, "releases": releases}, true)
}

func handleArtifactsCheck() {
	fs := flag.NewFlagSet("artifacts-check", flag.ExitOnError)
	target := fs.String("target", "", "Target component (sentinel-core|sentinel-panel)")
	channel := fs.String("channel", "stable", "Release channel (stable|dev)")
	current := fs.String("current", "", "Current installed version")
	loaded := fs.String("loaded", "", "Loaded runtime version")
	installed := fs.Bool("installed", true, "Whether binary is installed on disk")
	force := fs.Bool("force", false, "Bypass release cache")
	proxyURL := fs.String("proxy", "", "Optional proxy URL")
	_ = fs.Parse(os.Args[2:])

	res := artifacts.CheckReleaseUpdate(artifacts.ReleaseCheckRequest{
		Target:         *target,
		Channel:        *channel,
		CurrentVersion: *current,
		LoadedVersion:  *loaded,
		IsInstalled:    *installed,
		Force:          *force,
		ProxyURL:       *proxyURL,
	})
	printJSONAndExit(res, res.Success)
}

func handleArtifactsDownload() {
	fs := flag.NewFlagSet("artifacts-download", flag.ExitOnError)
	rawJSON := fs.String("json", "", "DownloadArtifactRequest JSON")
	target := fs.String("target", "", "Target component (xray|sing-box|hysteria2|sentinel-core)")
	binDir := fs.String("bin-dir", "", "Target binary directory")
	version := fs.String("version", "", "Release tag/version")
	dlURL := fs.String("url", "", "Optional explicit archive download URL")
	channel := fs.String("channel", "stable", "Release channel")
	proxyURL := fs.String("proxy", "", "Optional proxy URL")
	force := fs.Bool("force", false, "Force reinstall even if already present")
	_ = fs.Parse(os.Args[2:])

	var req artifacts.DownloadArtifactRequest
	if *rawJSON != "" {
		if err := json.Unmarshal([]byte(*rawJSON), &req); err != nil {
			printJSONAndExit(map[string]any{"success": false, "error": err.Error()}, false)
			return
		}
	} else {
		req = artifacts.DownloadArtifactRequest{
			Target:      *target,
			BinDir:      *binDir,
			Version:     *version,
			DownloadURL: *dlURL,
			Channel:     *channel,
			ProxyURL:    *proxyURL,
			Force:       *force,
		}
	}
	res := artifacts.DownloadCoreArtifact(req)
	printJSONAndExit(res, res.Success)
}

func handleGeoDownload() {
	fs := flag.NewFlagSet("geo-download", flag.ExitOnError)
	binDir := fs.String("bin-dir", "", "Target bin directory")
	geoipURL := fs.String("geoip-url", "", "Custom geoip.dat URL")
	geositeURL := fs.String("geosite-url", "", "Custom geosite.dat URL")
	proxyURL := fs.String("proxy", "", "Optional proxy URL")
	_ = fs.Parse(os.Args[2:])

	res := artifacts.DownloadGeoFiles(artifacts.GeoDownloadRequest{
		BinDir:     *binDir,
		GeoIPURL:   *geoipURL,
		GeositeURL: *geositeURL,
		ProxyURL:   *proxyURL,
	})
	printJSONAndExit(res, res.Success)
}

func handleGeoStatus() {
	fs := flag.NewFlagSet("geo-status", flag.ExitOnError)
	binDir := fs.String("bin-dir", "", "Target bin directory")
	geoipURL := fs.String("geoip-url", "", "Configured geoip.dat URL")
	geositeURL := fs.String("geosite-url", "", "Configured geosite.dat URL")
	_ = fs.Parse(os.Args[2:])

	st := artifacts.GetGeoFilesStatus(*binDir, *geoipURL, *geositeURL)
	printJSONAndExit(st, true)
}
