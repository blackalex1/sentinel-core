package artifacts

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

var (
	shaLineTokenRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	bsdShaLineRE   = regexp.MustCompile(`(?i)^SHA256\s*\(([^)]+)\)\s*=\s*([0-9a-fA-F]{64})$`)
	dgstTokenRE    = regexp.MustCompile(`\b([0-9a-fA-F]{64})\b`)
)

// ParseDgstSHA256 extracts a SHA-256 hex digest from an Xray .dgst verification file.
func ParseDgstSHA256(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "sha256") || strings.Contains(lower, "sha-256") || strings.Contains(lower, "sha2-256") {
			if m := dgstTokenRE.FindStringSubmatch(line); len(m) >= 2 {
				return strings.ToLower(m[1])
			}
		}
	}
	if m := dgstTokenRE.FindStringSubmatch(raw); len(m) >= 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

// ParseChecksumsMap parses standard sha256sum and BSD "SHA256 (file) = hex" text into filename -> lowercase hex digest.
func ParseChecksumsMap(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if bsd := bsdShaLineRE.FindStringSubmatch(trimmed); len(bsd) == 3 {
			rawName := strings.ReplaceAll(strings.TrimSpace(bsd[1]), "\\", "/")
			out[filepath.Base(rawName)] = strings.ToLower(bsd[2])
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && shaLineTokenRE.MatchString(fields[0]) {
			rawName := strings.ReplaceAll(strings.TrimPrefix(fields[len(fields)-1], "*"), "\\", "/")
			fname := filepath.Base(rawName)
			out[fname] = strings.ToLower(fields[0])
		}
	}
	return out
}

// installOrStageFile atomically replaces destPath while keeping srcTmp intact when keepSrc is true,
// or on Windows stages destPath+".pending_update" when the active binary or loaded DLL is locked.
func installOrStageFile(srcTmp, destPath string, keepSrc bool) (bool, error) {
	workSrc := srcTmp
	if keepSrc {
		dupTmp := destPath + ".copy.tmp"
		if err := copyFile(srcTmp, dupTmp); err != nil {
			return false, err
		}
		defer func() { _ = os.Remove(dupTmp) }()
		workSrc = dupTmp
	}

	if err := replaceFileAtomic(workSrc, destPath); err == nil {
		return false, nil
	} else if runtime.GOOS != "windows" {
		return false, err
	} else {
		pendingPath := destPath + ".pending_update"
		_ = os.Remove(pendingPath)
		if copyErr := copyFile(workSrc, pendingPath); copyErr != nil {
			return false, fmt.Errorf("replace failed (%v); pending stage failed (%v)", err, copyErr)
		}
		return true, nil
	}
}

func fetchReleaseChecksums(client *http.Client, releaseBaseURL, tempDir string, filenames []string) map[string]string {
	if strings.TrimSpace(releaseBaseURL) == "" {
		return map[string]string{}
	}
	for _, fname := range filenames {
		csURLs := expandMirrorURLs(strings.TrimRight(releaseBaseURL, "/") + "/" + fname)
		if len(csURLs) == 0 {
			continue
		}
		csTmp := filepath.Join(tempDir, ".checksums_"+filepath.Base(fname)+".tmp")
		if ok, _ := downloadToFileWithProgress(client, csURLs, csTmp, "", "Fetching checksums", fname); ok {
			b, err := os.ReadFile(csTmp)
			_ = os.Remove(csTmp)
			if err == nil {
				parsed := ParseChecksumsMap(string(b))
				if len(parsed) > 0 {
					return parsed
				}
			}
		} else {
			_ = os.Remove(csTmp)
		}
	}
	return map[string]string{}
}

func resolveReleaseAssetSHA256(normTarget, tag, dlURL, proxyURL, explicitSHA string) string {
	if norm := normalizeGitHubDigestSHA256(explicitSHA); norm != "" {
		return norm
	}
	wantAsset := filepath.Base(strings.SplitN(strings.TrimSpace(dlURL), "?", 2)[0])
	wantNormVer := NormalizeVersion(tag)
	for _, force := range []bool{false, true} {
		releases, err := ListReleases(ListReleasesRequest{
			Target:            normTarget,
			IncludePrerelease: true,
			Limit:             30,
			Force:             force,
			ProxyURL:          proxyURL,
		})
		if err != nil {
			continue
		}
		for _, r := range releases {
			if wantNormVer != "" && NormalizeVersion(r.Tag) != wantNormVer && r.Tag != tag {
				continue
			}
			for _, a := range r.Assets {
				if (a.Name == wantAsset || a.DownloadURL == dlURL) && a.SHA256 != "" {
					if norm := normalizeGitHubDigestSHA256(a.SHA256); norm != "" {
						return norm
					}
				}
			}
		}
	}
	return ""
}

func verifyFileSHA256(filePath, wantHex, assetLabel string) error {
	want := normalizeGitHubDigestSHA256(wantHex)
	if want == "" {
		return fmt.Errorf("checksums.txt missing or has no SHA-256 entry for %s", assetLabel)
	}
	got, err := sha256FileHex(filePath)
	if err != nil {
		return fmt.Errorf("failed to compute SHA-256 for %s: %w", assetLabel, err)
	}
	if got != want {
		return fmt.Errorf("SHA-256 mismatch for %s (got=%s want=%s)", assetLabel, got, want)
	}
	return nil
}

func ValidateReleaseDownloadURL(normTarget, rawURL string) (bool, string) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return false, ""
	}
	meta, ok := targetRepos[normTarget]
	if !ok {
		return false, ""
	}
	expectedPrefix := strings.ToLower(fmt.Sprintf("/%s/%s/releases/download/", meta.Owner, meta.Repo))
	pathLower := strings.ToLower(parsed.Path)
	hostLower := strings.ToLower(parsed.Hostname())
	expectedHost := "github.com"
	if parsedBase, err := url.Parse(gitHubWebBase); err == nil && parsedBase.Hostname() != "" {
		expectedHost = strings.ToLower(parsedBase.Hostname())
	}
	if hostLower != expectedHost && hostLower != "github.com" && hostLower != "gh-proxy.com" && hostLower != "ghfast.top" {
		return false, ""
	}
	idx := strings.Index(pathLower, expectedPrefix)
	if idx < 0 {
		return false, ""
	}
	rest := strings.TrimPrefix(parsed.Path[idx+len(expectedPrefix):], "app/")
	parts := strings.SplitN(rest, "/", 2)
	ver := ""
	if len(parts) > 0 {
		ver = parts[0]
	}
	return true, ver
}

func expandMirrorURLs(rawURL string) []string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return nil
	}
	if !strings.HasPrefix(u, "https://github.com/") && !strings.HasPrefix(u, "http://github.com/") {
		return []string{u}
	}
	out := make([]string, 0, len(DefaultMirrors))
	for _, m := range DefaultMirrors {
		if m == "" {
			out = append(out, u)
		} else {
			out = append(out, m+u)
		}
	}
	return out
}

func downloadToFileWithProgress(client *http.Client, candidateURLs []string, destPath, taskKey, stageLabel, assetName string) (bool, error) {
	partPath := destPath + ".part"
	defer func() { _ = os.Remove(partPath) }()

	var lastErr error
	for _, rawURL := range candidateURLs {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", defaultUserAgent)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
			_ = resp.Body.Close()
			continue
		}

		total := resp.ContentLength
		out, err := os.Create(partPath)
		if err != nil {
			_ = resp.Body.Close()
			return false, err
		}

		buf := make([]byte, 64*1024)
		var downloaded int64
		startedAt := time.Now()
		lastTick := startedAt
		var copyErr error
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if _, wErr := out.Write(buf[:n]); wErr != nil {
					copyErr = wErr
					break
				}
				downloaded += int64(n)
				now := time.Now()
				if taskKey != "" && (now.Sub(lastTick) >= 100*time.Millisecond || (total > 0 && downloaded >= total)) {
					lastTick = now
					pct, spd, eta := formatSpeedAndETA(downloaded, total, startedAt)
					SetProgress(taskKey, ProgressSnapshot{
						Active:          true,
						Percent:         pct,
						DownloadedBytes: downloaded,
						TotalBytes:      total,
						Speed:           spd,
						ETA:             eta,
						Stage:           stageLabel,
						Filename:        assetName,
					})
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				copyErr = rErr
				break
			}
		}
		closeErr := out.Close()
		_ = resp.Body.Close()

		if copyErr != nil || closeErr != nil || downloaded == 0 {
			if copyErr != nil {
				lastErr = copyErr
			} else if closeErr != nil {
				lastErr = closeErr
			} else {
				lastErr = fmt.Errorf("empty download from %s", rawURL)
			}
			_ = os.Remove(partPath)
			continue
		}
		if err := os.Rename(partPath, destPath); err != nil {
			return false, err
		}
		return true, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no download URLs succeeded")
	}
	return false, lastErr
}

func runBinarySelfTest(binPath string) error {
	if runtime.GOOS == "android" {
		_ = os.Chmod(binPath, 0o700)
	} else if runtime.GOOS != "windows" {
		_ = os.Chmod(binPath, 0o755)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "version")
	sysproc.HideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("self-test failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func replaceFileAtomic(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	_ = os.Remove(dst)
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".staging"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(src)
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".copytmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// DownloadCoreArtifact downloads, verifies, extracts, self-tests, and atomically installs a core or sentinel-core.
func DownloadCoreArtifact(req DownloadArtifactRequest) DownloadArtifactResult {
	norm := NormalizeTarget(req.Target)
	taskKey := req.TaskKey
	if taskKey == "" {
		taskKey = norm
	}
	fail := func(msg string) DownloadArtifactResult {
		SetProgress(taskKey, ProgressSnapshot{Active: false, Finished: true, Success: false, Error: msg})
		return DownloadArtifactResult{Success: false, Error: msg, Message: msg}
	}

	if strings.TrimSpace(req.BinDir) == "" {
		return fail("binDir is required")
	}
	if !IsValidVersionTag(req.Version) {
		return fail("invalid version tag format")
	}
	if err := os.MkdirAll(req.BinDir, 0o755); err != nil {
		return fail(err.Error())
	}

	if norm == "sentinel-core" {
		return downloadSentinelCorePair(req, taskKey)
	}
	if norm == "sentinel-mobile" {
		return downloadMobileApk(req, taskKey)
	}

	dlURL := strings.TrimSpace(req.DownloadURL)
	version := strings.TrimSpace(req.Version)
	if dlURL != "" {
		ok, extracted := ValidateReleaseDownloadURL(norm, dlURL)
		if !ok {
			return fail("invalid download URL for " + norm)
		}
		if version == "" {
			version = extracted
		}
	} else {
		releases, err := ListReleases(ListReleasesRequest{
			Target:            norm,
			Channel:           req.Channel,
			IncludePrerelease: NormalizeChannel(req.Channel) == "beta",
			Limit:             10,
			ProxyURL:          req.ProxyURL,
		})
		if err != nil || len(releases) == 0 {
			return fail(fmt.Sprintf("could not locate release for %s", norm))
		}
		chosen := releases[0]
		if version != "" {
			wantNorm := NormalizeVersion(version)
			for _, r := range releases {
				if r.Tag == version || NormalizeVersion(r.Tag) == wantNorm {
					chosen = r
					break
				}
			}
		}
		dlURL = chosen.DownloadURL
		version = chosen.Tag
	}
	if dlURL == "" {
		return fail("release download URL is empty")
	}

	client := newHTTPClient(req.ProxyURL, 60*time.Second)
	osName, arch, _, exeExt := PlatformStrings()

	if norm == "hysteria2" {
		hyArch := arch
		if hyArch == "armv7" {
			hyArch = "arm"
		}
		archBin := filepath.Join(req.BinDir, fmt.Sprintf("hysteria-%s-%s%s", osName, hyArch, exeExt))
		aliasBin := filepath.Join(req.BinDir, "hysteria"+exeExt)
		tmpBin := archBin + ".tmp"
		defer func() { _ = os.Remove(tmpBin) }()

		SetProgress(taskKey, ProgressSnapshot{Active: true, Percent: 5, Stage: "Downloading Hysteria 2", Filename: filepath.Base(archBin)})
		if ok, err := downloadToFileWithProgress(client, expandMirrorURLs(dlURL), tmpBin, taskKey, "Downloading Hysteria 2", filepath.Base(archBin)); !ok {
			return fail(err.Error())
		}
		hyAsset := filepath.Base(strings.SplitN(dlURL, "?", 2)[0])
		wantHySHA := ""
		if dlIdx := strings.LastIndex(dlURL, "/"); dlIdx > 0 {
			hyChecksumBase := dlURL[:dlIdx]
			hyChecksums := fetchReleaseChecksums(client, hyChecksumBase, req.BinDir, []string{"hashes.txt", "checksums.txt", "SHA256SUMS.txt"})
			wantHySHA = hyChecksums[hyAsset]
		}
		if wantHySHA == "" {
			wantHySHA = resolveReleaseAssetSHA256("hysteria2", version, dlURL, req.ProxyURL, req.SHA256)
		}
		if err := verifyFileSHA256(tmpBin, wantHySHA, hyAsset); err != nil {
			return fail(err.Error())
		}
		if err := runBinarySelfTest(tmpBin); err != nil {
			return fail(err.Error())
		}
		hy2Bin := filepath.Join(req.BinDir, "hysteria2"+exeExt)
		primaryBin := archBin
		if _, err := os.Stat(hy2Bin); err == nil {
			primaryBin = hy2Bin
		}
		staged, err := installOrStageFile(tmpBin, primaryBin, true)
		if err != nil {
			return fail(err.Error())
		}
		if primaryBin != archBin {
			if _, err := os.Stat(archBin); err == nil {
				if extraStaged, _ := installOrStageFile(tmpBin, archBin, true); extraStaged {
					staged = true
				}
			}
		}
		if primaryBin != aliasBin && aliasBin != archBin {
			if _, err := os.Stat(aliasBin); err == nil || primaryBin == archBin {
				if extraStaged, _ := installOrStageFile(tmpBin, aliasBin, true); extraStaged {
					staged = true
				}
				if runtime.GOOS != "windows" {
					_ = os.Chmod(aliasBin, 0o755)
				}
			}
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(primaryBin, 0o755)
		}
		msg := "installed"
		stageLabel := "Installed"
		if staged {
			msg = "staged pending update"
			stageLabel = "Staged"
		}
		SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: stageLabel, Filename: filepath.Base(primaryBin)})
		return DownloadArtifactResult{Success: true, Version: version, BinPath: primaryBin, RestartRequired: staged, Message: msg}
	}

	// Archive-based cores: xray (.zip) and sing-box (.tar.gz / .zip)
	isTar := strings.HasSuffix(strings.ToLower(dlURL), ".tar.gz") || strings.HasSuffix(strings.ToLower(dlURL), ".tgz")
	archiveName := norm + "_temp.zip"
	if isTar {
		archiveName = norm + "_temp.tar.gz"
	}
	archivePath := filepath.Join(req.BinDir, archiveName)
	extractDir := filepath.Join(req.BinDir, norm+"_temp_extract")
	defer func() {
		_ = os.Remove(archivePath)
		_ = os.RemoveAll(extractDir)
	}()

	SetProgress(taskKey, ProgressSnapshot{Active: true, Percent: 5, Stage: "Downloading " + norm, Filename: filepath.Base(dlURL)})
	if ok, err := downloadToFileWithProgress(client, expandMirrorURLs(dlURL), archivePath, taskKey, "Downloading "+norm, filepath.Base(dlURL)); !ok {
		return fail(err.Error())
	}

	if norm == "xray" {
		dgstPath := archivePath + ".dgst"
		defer func() { _ = os.Remove(dgstPath) }()
		SetProgress(taskKey, ProgressSnapshot{Active: true, Percent: 82, Stage: "Verifying SHA-256", Filename: filepath.Base(dlURL)})
		if ok, dErr := downloadToFileWithProgress(client, expandMirrorURLs(dlURL+".dgst"), dgstPath, "", "Verifying SHA-256", filepath.Base(dlURL)+".dgst"); !ok {
			return fail(fmt.Sprintf("failed to download xray checksum file: %v", dErr))
		}
		dgstBytes, rErr := os.ReadFile(dgstPath)
		if rErr != nil {
			return fail(fmt.Sprintf("failed to read xray checksum file: %v", rErr))
		}
		wantSHA := ParseDgstSHA256(string(dgstBytes))
		if wantSHA == "" {
			return fail("failed to parse SHA-256 from xray .dgst file")
		}
		gotSHA, sErr := sha256FileHex(archivePath)
		if sErr != nil || gotSHA != wantSHA {
			return fail(fmt.Sprintf("SHA-256 mismatch for %s (got=%s want=%s)", filepath.Base(dlURL), gotSHA, wantSHA))
		}
	} else {
		sbAsset := filepath.Base(strings.SplitN(dlURL, "?", 2)[0])
		wantSHA := ""
		if dlIdx := strings.LastIndex(dlURL, "/"); dlIdx > 0 {
			sbChecksums := fetchReleaseChecksums(client, dlURL[:dlIdx], req.BinDir, []string{"checksums.txt", "SHA256SUMS.txt"})
			wantSHA = sbChecksums[sbAsset]
		}
		if wantSHA == "" {
			wantSHA = resolveReleaseAssetSHA256(norm, version, dlURL, req.ProxyURL, req.SHA256)
		}
		if err := verifyFileSHA256(archivePath, wantSHA, sbAsset); err != nil {
			return fail(err.Error())
		}
	}

	var extractErr error
	if isTar {
		extractErr = ExtractTarGzSafely(archivePath, extractDir)
	} else {
		extractErr = ExtractZipSafely(archivePath, extractDir)
	}
	if extractErr != nil {
		return fail(fmt.Sprintf("failed to extract %s: %v", norm, extractErr))
	}

	binName := norm + exeExt
	extractedBin := FindExtractedBinary(extractDir, binName)
	if extractedBin == "" {
		return fail(fmt.Sprintf("executable %q not found in archive", binName))
	}
	if err := runBinarySelfTest(extractedBin); err != nil {
		return fail(err.Error())
	}

	destBin := filepath.Join(req.BinDir, binName)
	var restartRequired bool
	if norm == "xray" {
		entries, _ := os.ReadDir(extractDir)
		for _, entry := range entries {
			srcPath := filepath.Join(extractDir, entry.Name())
			dstPath := filepath.Join(req.BinDir, entry.Name())
			if entry.IsDir() {
				_ = os.RemoveAll(dstPath)
				_ = os.Rename(srcPath, dstPath)
				continue
			}
			// Preserve fuller Loyalsoldier geoip.dat/geosite.dat over bundled stripped .dat files.
			if entry.Name() == "geoip.dat" || entry.Name() == "geosite.dat" {
				if srcInfo, sErr := os.Stat(srcPath); sErr == nil {
					if dstInfo, dErr := os.Stat(dstPath); dErr == nil && dstInfo.Size() > srcInfo.Size() {
						continue
					}
				}
			}
			if stagedFile, repErr := installOrStageFile(srcPath, dstPath, false); repErr == nil {
				if stagedFile {
					restartRequired = true
				}
				if runtime.GOOS == "android" && (entry.Name() == "geoip.dat" || entry.Name() == "geosite.dat") {
					_ = os.Chmod(dstPath, 0o600)
				}
			} else if strings.EqualFold(entry.Name(), binName) {
				return fail(repErr.Error())
			}
		}
	} else {
		staged, err := installOrStageFile(extractedBin, destBin, false)
		if err != nil {
			return fail(err.Error())
		}
		restartRequired = staged
	}
	if runtime.GOOS == "android" {
		_ = os.Chmod(destBin, 0o700)
	} else if runtime.GOOS != "windows" {
		_ = os.Chmod(destBin, 0o755)
	}

	msg := "installed"
	stageLabel := "Installed"
	if restartRequired {
		msg = "staged pending update"
		stageLabel = "Staged"
	}
	SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: stageLabel, Filename: binName})
	return DownloadArtifactResult{Success: true, Version: version, BinPath: destBin, RestartRequired: restartRequired, Message: msg}
}

func downloadMobileApk(req DownloadArtifactRequest, taskKey string) DownloadArtifactResult {
	fail := func(msg string) DownloadArtifactResult {
		SetProgress(taskKey, ProgressSnapshot{Active: false, Finished: true, Success: false, Error: msg})
		return DownloadArtifactResult{Success: false, Error: msg, Message: msg}
	}

	tag := strings.TrimSpace(req.Version)
	dlURL := strings.TrimSpace(req.DownloadURL)

	if dlURL != "" {
		ok, extracted := ValidateReleaseDownloadURL("sentinel-mobile", dlURL)
		if !ok || !strings.HasSuffix(strings.ToLower(strings.SplitN(dlURL, "?", 2)[0]), ".apk") {
			return fail("invalid APK download URL for sentinel-mobile")
		}
		if tag == "" {
			tag = extracted
		}
	} else {
		releases, err := ListReleases(ListReleasesRequest{
			Target:            "sentinel-mobile",
			Channel:           req.Channel,
			IncludePrerelease: tag != "" || NormalizeChannel(req.Channel) == "beta",
			Limit:             15,
			Force:             req.Force,
			ProxyURL:          req.ProxyURL,
		})
		if err != nil || len(releases) == 0 {
			return fail("failed to locate sentinel-mobile release")
		}
		chosen := releases[0]
		if tag != "" {
			wantNorm := NormalizeVersion(tag)
			for _, r := range releases {
				if r.Tag == tag || NormalizeVersion(r.Tag) == wantNorm {
					chosen = r
					break
				}
			}
		}
		tag = chosen.Tag
		dlURL = chosen.DownloadURL
	}

	if dlURL == "" || !strings.HasSuffix(strings.ToLower(strings.SplitN(dlURL, "?", 2)[0]), ".apk") {
		return fail("no matching APK asset found for sentinel-mobile")
	}

	client := newHTTPClient(req.ProxyURL, 60*time.Second)
	assetName := filepath.Base(strings.SplitN(dlURL, "?", 2)[0])

	checksums := map[string]string{}
	if tag != "" {
		baseURL := fmt.Sprintf("%s/blackalex1/sentinel-mobile/releases/download/%s", gitHubWebBase, tag)
		checksums = fetchReleaseChecksums(client, baseURL, req.BinDir, []string{"SHA256SUMS.txt", "checksums.txt"})
	}

	targetApk := filepath.Join(req.BinDir, "sentinel_update.apk")
	tmpApk := filepath.Join(req.BinDir, ".sentinel_update.apk.tmp")
	defer func() { _ = os.Remove(tmpApk) }()

	SetProgress(taskKey, ProgressSnapshot{Active: true, Percent: 5, Stage: "Downloading APK", Filename: assetName})
	if ok, err := downloadToFileWithProgress(client, expandMirrorURLs(dlURL), tmpApk, taskKey, "Downloading "+assetName, assetName); !ok {
		return fail(fmt.Sprintf("failed to download %s: %v", assetName, err))
	}

	info, err := os.Stat(tmpApk)
	if err != nil || info.Size() < 1000 {
		return fail("downloaded APK file is missing or incomplete")
	}

	wantSHA := checksums[assetName]
	if wantSHA == "" {
		wantSHA = resolveReleaseAssetSHA256("sentinel-mobile", tag, dlURL, req.ProxyURL, req.SHA256)
	}
	if err := verifyFileSHA256(tmpApk, wantSHA, assetName); err != nil {
		return fail(err.Error())
	}

	if err := replaceFileAtomic(tmpApk, targetApk); err != nil {
		return fail(err.Error())
	}
	_ = os.Chmod(targetApk, 0o644)

	SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: "Downloaded", Filename: "sentinel_update.apk"})
	return DownloadArtifactResult{
		Success: true,
		Version: tag,
		BinPath: targetApk,
		Message: "APK downloaded cleanly",
	}
}
