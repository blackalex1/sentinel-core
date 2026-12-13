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
)

var shaLineTokenRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// ParseChecksumsMap parses standard sha256sum checksums.txt text into filename -> lowercase hex digest.
func ParseChecksumsMap(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && shaLineTokenRE.MatchString(fields[0]) {
			fname := filepath.Base(strings.TrimPrefix(fields[len(fields)-1], "*"))
			out[fname] = strings.ToLower(fields[0])
		}
	}
	return out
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
	if runtime.GOOS != "windows" {
		_ = os.Chmod(binPath, 0o755)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "version")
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
		if err := runBinarySelfTest(tmpBin); err != nil {
			return fail(err.Error())
		}
		if err := replaceFileAtomic(tmpBin, archBin); err != nil {
			return fail(err.Error())
		}
		if archBin != aliasBin {
			_ = copyFile(archBin, aliasBin)
			if runtime.GOOS != "windows" {
				_ = os.Chmod(aliasBin, 0o755)
			}
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(archBin, 0o755)
		}
		SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: "Installed", Filename: filepath.Base(archBin)})
		return DownloadArtifactResult{Success: true, Version: version, BinPath: archBin, Message: "installed"}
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
			_ = replaceFileAtomic(srcPath, dstPath)
		}
	} else {
		if err := replaceFileAtomic(extractedBin, destBin); err != nil {
			return fail(err.Error())
		}
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(destBin, 0o755)
	}

	SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: "Installed", Filename: binName})
	return DownloadArtifactResult{Success: true, Version: version, BinPath: destBin, Message: "installed"}
}
