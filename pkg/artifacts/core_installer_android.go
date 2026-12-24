//go:build android

package artifacts

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

func downloadSentinelCorePair(req DownloadArtifactRequest, taskKey string) DownloadArtifactResult {
	fail := func(msg string) DownloadArtifactResult {
		SetProgress(taskKey, ProgressSnapshot{Active: false, Finished: true, Success: false, Error: msg})
		return DownloadArtifactResult{Success: false, Error: msg, Message: msg}
	}

	tag := strings.TrimSpace(req.Version)
	dlURL := strings.TrimSpace(req.DownloadURL)

	if dlURL != "" {
		ok, extracted := ValidateReleaseDownloadURL("sentinel-core", dlURL)
		if !ok {
			return fail("invalid download URL for sentinel-core")
		}
		if tag == "" {
			tag = extracted
		}
	} else {
		releases, err := ListReleases(ListReleasesRequest{
			Target:            "sentinel-core",
			Channel:           req.Channel,
			IncludePrerelease: tag != "" || NormalizeChannel(req.Channel) == "beta",
			Limit:             30,
			Force:             req.Force,
			ProxyURL:          req.ProxyURL,
		})
		if err != nil || len(releases) == 0 {
			return fail("failed to find sentinel-core release")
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

	if dlURL == "" {
		return fail("no matching Android .so asset found in sentinel-core release")
	}

	client := newHTTPClient(req.ProxyURL, 45*time.Second)
	assetName := filepath.Base(strings.SplitN(dlURL, "?", 2)[0])
	baseURL := fmt.Sprintf("%s/blackalex1/sentinel-core/releases/download/%s", gitHubWebBase, tag)

	checksums := fetchReleaseChecksums(client, baseURL, req.BinDir, []string{"checksums.txt", "SHA256SUMS.txt"})

	targetLib := filepath.Join(req.BinDir, "libsentinel_core.so")
	libTmp := filepath.Join(req.BinDir, ".libsentinel_core.so.tmp")
	defer func() {
		_ = os.Remove(libTmp)
	}()

	SetProgress(taskKey, ProgressSnapshot{Active: true, Percent: 10, Stage: "Downloading " + assetName, Filename: assetName})
	if ok, err := downloadToFileWithProgress(client, expandMirrorURLs(dlURL), libTmp, taskKey, "Downloading "+assetName, assetName); !ok {
		return fail(fmt.Sprintf("failed to download %s: %v", assetName, err))
	}

	info, err := os.Stat(libTmp)
	if err != nil || info.Size() < 1000 {
		return fail("downloaded sentinel-core library is missing or corrupted")
	}

	wantSHA := checksums[assetName]
	if wantSHA == "" {
		wantSHA = resolveReleaseAssetSHA256("sentinel-core", tag, dlURL, req.ProxyURL, req.SHA256)
	}
	if err := verifyFileSHA256(libTmp, wantSHA, assetName); err != nil {
		return fail(err.Error())
	}

	if err := os.Chmod(libTmp, 0o700); err != nil {
		return fail(err.Error())
	}
	if err := common.ReplaceFileAtomic(libTmp, targetLib); err != nil {
		return fail(err.Error())
	}
	_ = os.Chmod(targetLib, 0o700)

	SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: "Installed", Filename: "libsentinel_core.so"})
	return DownloadArtifactResult{
		Success: true,
		Version: tag,
		LibPath: targetLib,
		Message: fmt.Sprintf("Sentinel-Core %s installed", tag),
	}
}
