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
	if !IsValidVersionTag("v0.0.0.4-beta") {
		t.Fatal("4-segment version tag v0.0.0.4-beta must be valid")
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
	origAPI, origWeb := gitHubAPIBase, gitHubWebBase
	defer func() {
		gitHubAPIBase, gitHubWebBase = origAPI, origWeb
		InvalidateReleaseCache()
	}()

	osName, arch, libExt, exeExt := PlatformStrings()
	libAsset := fmt.Sprintf("libsentinel-core-%s-%s%s", osName, arch, libExt)
	cliAsset := fmt.Sprintf("sentinel-core-%s-%s%s", osName, arch, exeExt)
	goodLib := []byte("VALID_SENTINEL_LIB_BYTES")
	goodCLI := []byte("VALID_SENTINEL_CLI_BYTES")
	goodGeo := bytes.Repeat([]byte("G"), 2048)
	libSum := sha256.Sum256(goodLib)
	cliSum := sha256.Sum256(goodCLI)
	geoSum := sha256.Sum256(goodGeo)
	goodHex := hex.EncodeToString(libSum[:])
	cliHex := hex.EncodeToString(cliSum[:])
	geoHex := hex.EncodeToString(geoSum[:])

	corruptLib := true
	serveChecksums := true
	serveGeoChecksums := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			if !serveChecksums {
				w.WriteHeader(http.StatusNotFound)
				return
			}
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
		case strings.HasSuffix(r.URL.Path, "/geoip.dat.sha256sum"):
			if !serveGeoChecksums {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprintf(w, "%s  geoip.dat\n", geoHex)
		case strings.HasSuffix(r.URL.Path, "/geosite.dat.sha256sum"):
			if !serveGeoChecksums {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprintf(w, "%s  geosite.dat\n", geoHex)
		case strings.HasSuffix(r.URL.Path, "/geoip.dat") || strings.HasSuffix(r.URL.Path, "/geosite.dat"):
			_, _ = w.Write(goodGeo)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gitHubAPIBase, gitHubWebBase = srv.URL, srv.URL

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

	// 1b. Missing checksums.txt must also reject install (no unverified skip).
	serveChecksums = false
	corruptLib = false
	resNoCs := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:  "sentinel-core",
		BinDir:  binDir,
		Version: "v0.0.30",
	})
	if resNoCs.Success || !strings.Contains(resNoCs.Error, "checksums.txt") {
		t.Fatalf("expected missing checksums.txt error, got: %+v", resNoCs)
	}
	serveChecksums = true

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

	// 3. Geo files download requires valid .sha256sum & reports status.
	serveGeoChecksums = false
	geoMissingCs := DownloadGeoFiles(GeoDownloadRequest{
		BinDir:     binDir,
		GeoIPURL:   srv.URL + "/geoip.dat",
		GeositeURL: srv.URL + "/geosite.dat",
	})
	if geoMissingCs.Success || geoMissingCs.GeoIP || geoMissingCs.Geosite {
		t.Fatalf("expected geo files without .sha256sum to fail, got: %+v", geoMissingCs)
	}
	serveGeoChecksums = true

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

func TestParseDgstSHA256AndMobileTarget(t *testing.T) {
	sample := "MD5= abc\nSHA2-256= A1B2C3D4E5F60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef\n"
	got := ParseDgstSHA256(sample)
	want := "a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef"
	if got != want {
		t.Fatalf("ParseDgstSHA256 mismatch: got=%s want=%s", got, want)
	}

	InvalidateReleaseCache()
	origAPI, origWeb := gitHubAPIBase, gitHubWebBase
	defer func() {
		gitHubAPIBase, gitHubWebBase = origAPI, origWeb
		InvalidateReleaseCache()
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/repos/blackalex1/sentinel-mobile/releases"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name":     "v0.0.6",
					"name":         "Sentinel v0.0.6",
					"prerelease":   false,
					"published_at": "2026-12-10T00:00:00Z",
					"body":         "Release notes",
					"html_url":     "https://github.com/blackalex1/sentinel-mobile/releases/tag/v0.0.6",
					"assets": []map[string]any{
						{
							"name":                 "sentinel-foss-release.apk",
							"browser_download_url": "https://github.com/blackalex1/sentinel-mobile/releases/download/v0.0.6/sentinel-foss-release.apk",
							"size":                 123456,
						},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gitHubAPIBase, gitHubWebBase = srv.URL, srv.URL

	chk := CheckReleaseUpdate(ReleaseCheckRequest{
		Target:         "sentinel-mobile",
		CurrentVersion: "0.0.5",
		IsInstalled:    true,
		Force:          true,
	})
	if !chk.Success || !chk.HasUpdate || chk.LatestVersion != "v0.0.6" || len(chk.Releases) != 1 {
		t.Fatalf("unexpected sentinel-mobile update check: %+v", chk)
	}
	if !strings.HasSuffix(chk.Releases[0].DownloadURL, ".apk") {
		t.Fatalf("expected apk download_url on release entry, got: %q", chk.Releases[0].DownloadURL)
	}
	if !IsNewerVersion("v0.0.0.5-beta", "v0.0.0.4-beta") {
		t.Fatalf("expected v0.0.0.5-beta > v0.0.0.4-beta")
	}

	apkBytes := bytes.Repeat([]byte("PK"), 1024)
	apkSum := sha256.Sum256(apkBytes)
	apkHex := hex.EncodeToString(apkSum[:])
	apkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/checksums.txt"):
			_, _ = fmt.Fprintf(w, "%s  sentinel-foss-release.apk\n", apkHex)
		case strings.HasSuffix(r.URL.Path, "/sentinel-foss-release.apk"):
			_, _ = w.Write(apkBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apkSrv.Close()
	gitHubWebBase = apkSrv.URL

	apkDir := t.TempDir()
	apkRes := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:      "sentinel-mobile",
		BinDir:      apkDir,
		Version:     "v0.0.6",
		DownloadURL: apkSrv.URL + "/blackalex1/sentinel-mobile/releases/download/v0.0.6/sentinel-foss-release.apk",
	})
	if !apkRes.Success || apkRes.BinPath != filepath.Join(apkDir, "sentinel_update.apk") {
		t.Fatalf("expected sentinel-mobile APK download success, got %+v", apkRes)
	}

	// Missing checksums.txt must reject sentinel-mobile APK installation.
	noCsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sentinel-foss-release.apk"):
			_, _ = w.Write(apkBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer noCsSrv.Close()
	gitHubWebBase = noCsSrv.URL

	apkMissingCs := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:      "sentinel-mobile",
		BinDir:      apkDir,
		Version:     "v0.0.6",
		DownloadURL: noCsSrv.URL + "/blackalex1/sentinel-mobile/releases/download/v0.0.6/sentinel-foss-release.apk",
	})
	if apkMissingCs.Success || !strings.Contains(apkMissingCs.Error, "checksums.txt") {
		t.Fatalf("expected missing checksums.txt error, got %+v", apkMissingCs)
	}

	// Real sentinel-mobile releases publish SHA256SUMS.txt; verify it is accepted as well.
	shaSumsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/SHA256SUMS.txt"):
			_, _ = fmt.Fprintf(w, "%s  sentinel-foss-release.apk\n", strings.ToUpper(apkHex))
		case strings.HasSuffix(r.URL.Path, "/sentinel-foss-release.apk"):
			_, _ = w.Write(apkBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer shaSumsSrv.Close()
	gitHubWebBase = shaSumsSrv.URL

	apkViaShaSums := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:      "sentinel-mobile",
		BinDir:      apkDir,
		Version:     "v0.0.6",
		DownloadURL: shaSumsSrv.URL + "/blackalex1/sentinel-mobile/releases/download/v0.0.6/sentinel-foss-release.apk",
	})
	if !apkViaShaSums.Success {
		t.Fatalf("expected SHA256SUMS.txt verification to succeed, got %+v", apkViaShaSums)
	}

	// Blind assets[0] fallback must NOT pick unrelated architecture assets.
	wrongURL := selectAssetDownloadURL("sing-box", "v1.14.9", []ghAssetJSON{
		{Name: "unrelated-plan9-riscv.tar.gz", BrowserDownloadURL: "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/unrelated.tar.gz"},
	})
	if wrongURL != "" {
		t.Fatalf("expected empty URL when no matching platform asset exists, got %q", wrongURL)
	}

	// Parse GitHub API digest ("sha256:...") onto ReleaseAsset.
	if got := normalizeGitHubDigestSHA256("sha256:" + strings.ToUpper(apkHex)); got != apkHex {
		t.Fatalf("normalizeGitHubDigestSHA256 failed: got=%q want=%q", got, apkHex)
	}
}

func TestSingBoxGitHubDigestVerificationStrict(t *testing.T) {
	InvalidateReleaseCache()
	origAPI, origWeb := gitHubAPIBase, gitHubWebBase
	defer func() {
		gitHubAPIBase, gitHubWebBase = origAPI, origWeb
		InvalidateReleaseCache()
	}()

	_, _, _, exeExt := PlatformStrings()
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("sing-box" + exeExt)
	_, _ = w.Write([]byte("FAKE_SINGBOX"))
	_ = zw.Close()
	goodZip := zipBuf.Bytes()
	goodSum := sha256.Sum256(goodZip)
	goodHex := hex.EncodeToString(goodSum[:])

	var sbSrv *httptest.Server
	var digestMode string
	sbSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/repos/SagerNet/sing-box/releases"):
			asset := map[string]any{
				"name":                 "sing-box-1.14.9-windows-amd64.zip",
				"browser_download_url": sbSrv.URL + "/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
				"size":                 len(goodZip),
			}
			switch digestMode {
			case "wrong":
				asset["digest"] = "sha256:" + strings.Repeat("0", 64)
			case "good":
				asset["digest"] = "sha256:" + goodHex
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"tag_name": "v1.14.9",
				"name":     "v1.14.9",
				"assets":   []map[string]any{asset},
			}})
		case strings.HasSuffix(r.URL.Path, "/sing-box-1.14.9-windows-amd64.zip"):
			_, _ = w.Write(goodZip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer sbSrv.Close()
	gitHubAPIBase, gitHubWebBase = sbSrv.URL, sbSrv.URL

	binDir := t.TempDir()
	resNoDigest := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:      "sing-box",
		BinDir:      binDir,
		Version:     "v1.14.9",
		DownloadURL: sbSrv.URL + "/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
	})
	if resNoDigest.Success || !strings.Contains(resNoDigest.Error, "checksums.txt missing or has no SHA-256 entry") {
		t.Fatalf("expected sing-box install without GitHub API digest to fail with missing checksum, got: %+v", resNoDigest)
	}

	InvalidateReleaseCache()
	digestMode = "wrong"
	resWrongDigest := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:      "sing-box",
		BinDir:      binDir,
		Version:     "v1.14.9",
		DownloadURL: sbSrv.URL + "/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
	})
	if resWrongDigest.Success || !strings.Contains(resWrongDigest.Error, "SHA-256 mismatch") {
		t.Fatalf("expected sing-box install with mismatched GitHub API digest to fail, got: %+v", resWrongDigest)
	}

	InvalidateReleaseCache()
	digestMode = "good"
	resWithDigest := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:      "sing-box",
		BinDir:      binDir,
		Version:     "v1.14.9",
		DownloadURL: sbSrv.URL + "/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
	})
	// Fake dummy payload passes SHA-256 verification and archive extraction cleanly,
	// then stops at runBinarySelfTest because dummy bytes are not a runnable binary.
	if !resWithDigest.Success && !strings.Contains(resWithDigest.Error, "self-test failed:") {
		t.Fatalf("expected sing-box install with valid GitHub API digest to pass verification and extraction, got: %+v", resWithDigest)
	}
}

func TestBSDChecksumsAndArchLibLayout(t *testing.T) {
	bsdHash := strings.Repeat("a", 64)
	parsed := ParseChecksumsMap(fmt.Sprintf("SHA256 (sing-box-1.13.18-windows-amd64.zip) = %s\n", bsdHash))
	if parsed["sing-box-1.13.18-windows-amd64.zip"] != bsdHash {
		t.Fatalf("expected BSD checksum match, got: %+v", parsed)
	}

	InvalidateReleaseCache()
	origAPI, origWeb := gitHubAPIBase, gitHubWebBase
	defer func() {
		gitHubAPIBase, gitHubWebBase = origAPI, origWeb
		InvalidateReleaseCache()
	}()

	osName, arch, libExt, exeExt := PlatformStrings()
	libAsset := fmt.Sprintf("libsentinel-core-%s-%s%s", osName, arch, libExt)
	cliAsset := fmt.Sprintf("sentinel-core-%s-%s%s", osName, arch, exeExt)
	goodLib := []byte("ARCH_LIB_BYTES")
	goodCLI := []byte("ARCH_CLI_BYTES")
	libSum := sha256.Sum256(goodLib)
	cliSum := sha256.Sum256(goodCLI)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = fmt.Fprintf(w, "SHA256 (%s) = %x\nSHA256 (%s) = %x\n", libAsset, libSum, cliAsset, cliSum)
		case strings.HasSuffix(r.URL.Path, "/"+libAsset):
			_, _ = w.Write(goodLib)
		case strings.HasSuffix(r.URL.Path, "/"+cliAsset):
			_, _ = w.Write(goodCLI)
		case strings.HasSuffix(r.URL.Path, "/sentinel-core.h"):
			_, _ = w.Write([]byte("/* h */"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gitHubAPIBase, gitHubWebBase = srv.URL, srv.URL

	binDir := t.TempDir()
	archLibPath := filepath.Join(binDir, libAsset)
	_ = os.WriteFile(archLibPath, []byte("OLD_ARCH_LIB"), 0o755)

	res := DownloadCoreArtifact(DownloadArtifactRequest{
		Target:  "sentinel-core",
		BinDir:  binDir,
		Version: "v0.0.31",
	})
	if !res.Success || res.LibPath != archLibPath {
		t.Fatalf("expected arch-named lib install to update %s cleanly, got: %+v", archLibPath, res)
	}
	if cur, _ := os.ReadFile(archLibPath); !bytes.Equal(cur, goodLib) {
		t.Fatalf("expected archLib updated on disk")
	}
	if _, err := os.Stat(filepath.Join(binDir, "libsentinel-core"+libExt)); !os.IsNotExist(err) {
		t.Fatalf("expected no duplicate unprefixed libsentinel-core%s created in arch layout", libExt)
	}
}

func TestParseExpandedAssetsSHA256AndTagFallbacks(t *testing.T) {
	hashHex := strings.Repeat("b", 64)
	html := `<li class="Box-row">
<a href="/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz">sing-box-1.14.11-linux-amd64.tar.gz</a>
<clipboard-copy id="cb" aria-label="Copy to clipboard digest for sing-box-1.14.11-linux-amd64.tar.gz" value="sha256:` + hashHex + `"></clipboard-copy>
</li>`
	parsed := ParseExpandedAssetsSHA256(html)
	if parsed["sing-box-1.14.11-linux-amd64.tar.gz"] != hashHex {
		t.Fatalf("expected parsed digest %s, got %+v", hashHex, parsed)
	}

	InvalidateReleaseCache()
	origAPI, origWeb := gitHubAPIBase, gitHubWebBase
	defer func() {
		gitHubAPIBase, gitHubWebBase = origAPI, origWeb
		InvalidateReleaseCache()
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/SagerNet/sing-box/releases":
			w.WriteHeader(http.StatusForbidden)
		case "/SagerNet/sing-box/releases.atom":
			_, _ = w.Write([]byte(`<feed><entry><title>sing-box v1.14.11</title><updated>2026-12-25T00:00:00Z</updated></entry></feed>`))
		case "/repos/SagerNet/sing-box/releases/tags/v1.14.11":
			w.WriteHeader(http.StatusForbidden)
		case "/SagerNet/sing-box/releases/expanded_assets/v1.14.11":
			_, _ = w.Write([]byte(html))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	gitHubAPIBase, gitHubWebBase = srv.URL, srv.URL

	got := resolveReleaseAssetSHA256("sing-box", "v1.14.11", srv.URL+"/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz", "", "")
	if got != hashHex {
		t.Fatalf("expected expanded_assets SHA-256 fallback %s, got %q", hashHex, got)
	}
}
