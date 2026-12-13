package artifacts

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemverAndChannelHelpers(t *testing.T) {
	if IsPrereleaseTag("v0.0.26", false) {
		t.Fatal("stable tag flagged as prerelease")
	}
	if !IsPrereleaseTag("v0.0.26-beta", false) || !IsPrereleaseTag("0.0.26-rc.1", false) {
		t.Fatal("beta/rc tags must be detected as prerelease")
	}
	if !IsPrereleaseTag("v0.0.26", true) {
		t.Fatal("explicit prerelease flag must be respected")
	}

	if !IsNewerVersion("v0.0.26", "v0.0.26-beta") {
		t.Fatal("stable must be newer than prerelease of same version")
	}
	if !IsNewerVersion("v0.0.26-beta.2", "v0.0.26-beta.1") {
		t.Fatal("beta.2 must be newer than beta.1")
	}
	if IsNewerVersion("v0.0.29", "v0.0.30-dev") {
		t.Fatal("older release must not overwrite newer dev build")
	}
	if !IsNewerVersion("v0.0.30", "v0.0.30-dev") {
		t.Fatal("final v0.0.30 must be newer than v0.0.30-dev")
	}
	if !IsRestartRequired(true, "v0.0.26-beta", "0.0.25") {
		t.Fatal("mismatched loaded version should require restart")
	}
	if IsRestartRequired(true, "v0.0.26-beta", "") {
		t.Fatal("unloaded library must not require restart")
	}
}

func TestCheckReleaseUpdateAndAtomFallback(t *testing.T) {
	InvalidateReleaseCache()
	origAPI, origWeb := gitHubAPIBase, gitHubWebBase
	defer func() {
		gitHubAPIBase, gitHubWebBase = origAPI, origWeb
		InvalidateReleaseCache()
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/repos/blackalex1/sentinel-core/releases"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v0.0.26-beta", "name": "Beta Core", "prerelease": true, "published_at": "2026-12-01T00:00:00Z"},
				{"tag_name": "v0.0.25", "name": "Stable Core", "prerelease": false, "published_at": "2026-11-30T00:00:00Z"},
			})
		case strings.Contains(r.URL.Path, "/repos/XTLS/Xray-core/releases"):
			w.WriteHeader(http.StatusForbidden) // trigger Atom fallback
		case strings.Contains(r.URL.Path, "/XTLS/Xray-core/releases.atom"):
			_, _ = fmt.Fprint(w, `<?xml version="1.0"?><feed><entry><title>Xray v26.1.1</title><updated>2026-12-01</updated></entry></feed>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gitHubAPIBase, gitHubWebBase = srv.URL, srv.URL

	stable := CheckReleaseUpdate(ReleaseCheckRequest{
		Target:         "sentinel-core",
		Channel:        "stable",
		IsInstalled:    true,
		CurrentVersion: "v0.0.25",
		LoadedVersion:  "0.0.25",
		Force:          true,
	})
	if !stable.Success || stable.HasUpdate || stable.LatestVersion != "v0.0.25" || len(stable.Releases) != 1 {
		t.Fatalf("unexpected stable check result: %+v", stable)
	}

	beta := CheckReleaseUpdate(ReleaseCheckRequest{
		Target:         "sentinel-core",
		Channel:        "beta",
		IsInstalled:    true,
		CurrentVersion: "v0.0.25",
		LoadedVersion:  "0.0.24",
	})
	if !beta.Success || !beta.HasUpdate || !beta.RestartRequired || beta.LatestVersion != "v0.0.26-beta" {
		t.Fatalf("unexpected beta check result: %+v", beta)
	}

	xrayAtom, err := ListReleases(ListReleasesRequest{Target: "xray", Force: true})
	if err != nil || len(xrayAtom) != 1 || xrayAtom[0].Tag != "v26.1.1" {
		t.Fatalf("expected Xray Atom fallback release v26.1.1, got %+v err=%v", xrayAtom, err)
	}
}

func TestArchiveZipSlipAndTarGzGuards(t *testing.T) {
	tmpDir := t.TempDir()

	// Malicious zip traversal entry must fail.
	badZip := filepath.Join(tmpDir, "bad.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../../evil.txt")
	_, _ = w.Write([]byte("pwn"))
	_ = zw.Close()
	_ = os.WriteFile(badZip, buf.Bytes(), 0o644)

	if err := ExtractZipSafely(badZip, filepath.Join(tmpDir, "out_zip")); err == nil {
		t.Fatal("expected ZipSlip traversal error")
	}

	// Malicious tar.gz traversal entry must fail.
	badTar := filepath.Join(tmpDir, "bad.tar.gz")
	var tbuf bytes.Buffer
	gzw := gzip.NewWriter(&tbuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "../escape", Mode: 0o644, Size: 3})
	_, _ = tw.Write([]byte("bad"))
	_ = tw.Close()
	_ = gzw.Close()
	_ = os.WriteFile(badTar, tbuf.Bytes(), 0o644)

	if err := ExtractTarGzSafely(badTar, filepath.Join(tmpDir, "out_tar")); err == nil {
		t.Fatal("expected tar.gz traversal error")
	}
}

func TestDownloadSentinelCoreChecksumVerificationAndGeo(t *testing.T) {
	InvalidateReleaseCache()
	origWeb := gitHubWebBase
	defer func() {
		gitHubWebBase = origWeb
		InvalidateReleaseCache()
	}()

	osName, arch, libExt, exeExt := PlatformStrings()
	libAsset := fmt.Sprintf("libsentinel-core-%s-%s%s", osName, arch, libExt)
	cliAsset := fmt.Sprintf("sentinel-core-%s-%s%s", osName, arch, exeExt)
	goodLib := []byte("VALID_SENTINEL_LIB_BYTES")
	goodCLI := []byte("VALID_SENTINEL_CLI_BYTES")
	libSum := sha256.Sum256(goodLib)
	cliSum := sha256.Sum256(goodCLI)
	goodHex := hex.EncodeToString(libSum[:])
	cliHex := hex.EncodeToString(cliSum[:])

	corruptLib := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = fmt.Fprintf(w, "%s  %s\n%s  %s\n", goodHex, libAsset, cliHex, cliAsset)
		case strings.HasSuffix(r.URL.Path, "/"+libAsset):
			if corruptLib {
				_, _ = w.Write([]byte("CORRUPTED"))
			} else {
				_, _ = w.Write(goodLib)
			}
		case strings.HasSuffix(r.URL.Path, "/"+cliAsset):
			_, _ = w.Write(goodCLI)
		case strings.HasSuffix(r.URL.Path, "/sentinel-core.h"):
			_, _ = w.Write([]byte("/* header */"))
		case strings.HasSuffix(r.URL.Path, "/geoip.dat") || strings.HasSuffix(r.URL.Path, "/geosite.dat"):
			_, _ = w.Write(bytes.Repeat([]byte("G"), 2048))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gitHubWebBase = srv.URL

	binDir := filepath.Join(t.TempDir(), "bin")
	_ = os.MkdirAll(binDir, 0o755)
	targetLib := filepath.Join(binDir, "libsentinel-core"+libExt)
	_ = os.WriteFile(targetLib, []byte("ORIGINAL_CORE"), 0o755)

	// 1. Corrupt checksum must abort and preserve original core.
	resBad := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:  "sentinel-core",
		BinDir:  binDir,
		Version: "v0.0.30",
	})
	if resBad.Success || !strings.Contains(resBad.Error, "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got: %+v", resBad)
	}
	if cur, _ := os.ReadFile(targetLib); string(cur) != "ORIGINAL_CORE" {
		t.Fatal("original core library must remain untouched on checksum failure")
	}

	// 2. Valid checksum atomically swaps library, alias, CLI, and header.
	corruptLib = false
	resOK := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:  "sentinel-core",
		BinDir:  binDir,
		Version: "v0.0.30",
	})
	if !resOK.Success {
		t.Fatalf("expected valid sentinel-core install, got: %+v", resOK)
	}
	if cur, _ := os.ReadFile(targetLib); string(cur) != string(goodLib) {
		t.Fatal("expected updated lib contents")
	}
	if alias, _ := os.ReadFile(filepath.Join(binDir, "sentinel-core"+libExt)); string(alias) != string(goodLib) {
		t.Fatal("expected alias lib updated")
	}
	if cli, _ := os.ReadFile(filepath.Join(binDir, "sentinel-core"+exeExt)); string(cli) != string(goodCLI) {
		t.Fatal("expected updated CLI binary")
	}

	// 3. Geo files download & status check.
	geoRes := DownloadGeoFiles(GeoDownloadRequest{
		BinDir:     binDir,
		GeoIPURL:   srv.URL + "/geoip.dat",
		GeositeURL: srv.URL + "/geosite.dat",
	})
	if !geoRes.Success || !geoRes.GeoIP || !geoRes.Geosite {
		t.Fatalf("expected geo files download success, got: %+v", geoRes)
	}
	geoStatus := GetGeoFilesStatus(binDir, "", "")
	if !geoStatus.GeoIP.Exists || !geoStatus.Geosite.Exists || geoStatus.GeoIP.SizeKB < 1.5 {
		t.Fatalf("unexpected geo status: %+v", geoStatus)
	}
}
