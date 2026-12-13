package artifacts

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func downloadSentinelCorePair(req DownloadArtifactRequest, taskKey string) DownloadArtifactResult {
	fail := func(msg string) DownloadArtifactResult {
		SetProgress(taskKey, ProgressSnapshot{Active: false, Finished: true, Success: false, Error: msg})
		return DownloadArtifactResult{Success: false, Error: msg, Message: msg}
	}

	osName, arch, libExt, exeExt := PlatformStrings()
	tag := strings.TrimSpace(req.Version)
	if tag == "" {
		chk := CheckReleaseUpdate(ReleaseCheckRequest{
			Target:   "sentinel-core",
			Channel:  req.Channel,
			Force:    true,
			ProxyURL: req.ProxyURL,
		})
		if !chk.Success || len(chk.Releases) == 0 {
			return fail("failed to find sentinel-core release for channel")
		}
		tag = chk.Releases[0].Tag
	}

	baseURL := fmt.Sprintf("%s/blackalex1/sentinel-core/releases/download/%s", gitHubWebBase, tag)
	libAsset := fmt.Sprintf("libsentinel-core-%s-%s%s", osName, arch, libExt)
	cliAsset := fmt.Sprintf("sentinel-core-%s-%s%s", osName, arch, exeExt)
	headerAsset := "sentinel-core.h"

	targetLib := filepath.Join(req.BinDir, "libsentinel-core"+libExt)
	aliasLib := filepath.Join(req.BinDir, "sentinel-core"+libExt)
	targetCLI := filepath.Join(req.BinDir, "sentinel-core"+exeExt)
	targetHeader := filepath.Join(req.BinDir, headerAsset)

	client := newHTTPClient(req.ProxyURL, 45*time.Second)

	checksums := map[string]string{}
	if csURLs := expandMirrorURLs(baseURL + "/checksums.txt"); len(csURLs) > 0 {
		csTmp := filepath.Join(req.BinDir, ".checksums.tmp")
		if ok, _ := downloadToFileWithProgress(client, csURLs, csTmp, "", "Fetching checksums", "checksums.txt"); ok {
			if b, err := os.ReadFile(csTmp); err == nil {
				checksums = ParseChecksumsMap(string(b))
			}
			_ = os.Remove(csTmp)
		}
	}

	libTmp := filepath.Join(req.BinDir, ".lib_core.tmp")
	cliTmp := filepath.Join(req.BinDir, ".cli_core.tmp")
	hdrTmp := filepath.Join(req.BinDir, ".hdr_core.tmp")
	defer func() {
		_ = os.Remove(libTmp)
		_ = os.Remove(cliTmp)
		_ = os.Remove(hdrTmp)
	}()

	SetProgress(taskKey, ProgressSnapshot{Active: true, Percent: 10, Stage: "Downloading " + libAsset, Filename: libAsset})
	if ok, err := downloadToFileWithProgress(client, expandMirrorURLs(baseURL+"/"+libAsset), libTmp, taskKey, "Downloading "+libAsset, libAsset); !ok {
		return fail(fmt.Sprintf("failed to download %s: %v", libAsset, err))
	}
	if wantSHA, ok := checksums[libAsset]; ok {
		gotSHA, sErr := sha256FileHex(libTmp)
		if sErr != nil || gotSHA != wantSHA {
			return fail(fmt.Sprintf("SHA-256 mismatch for %s (got=%s want=%s)", libAsset, gotSHA, wantSHA))
		}
	}

	cliOK, _ := downloadToFileWithProgress(client, expandMirrorURLs(baseURL+"/"+cliAsset), cliTmp, taskKey, "Downloading "+cliAsset, cliAsset)
	if cliOK {
		if wantSHA, ok := checksums[cliAsset]; ok {
			gotSHA, sErr := sha256FileHex(cliTmp)
			if sErr != nil || gotSHA != wantSHA {
				return fail(fmt.Sprintf("SHA-256 mismatch for %s (got=%s want=%s)", cliAsset, gotSHA, wantSHA))
			}
		}
	}

	hdrOK, _ := downloadToFileWithProgress(client, expandMirrorURLs(baseURL+"/"+headerAsset), hdrTmp, "", "Downloading header", headerAsset)

	if err := replaceFileAtomic(libTmp, targetLib); err != nil {
		return fail(err.Error())
	}
	_ = copyFile(targetLib, aliasLib)
	if runtime.GOOS != "windows" {
		_ = os.Chmod(targetLib, 0o755)
		_ = os.Chmod(aliasLib, 0o755)
	}
	if cliOK {
		if err := replaceFileAtomic(cliTmp, targetCLI); err != nil {
			return fail(err.Error())
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(targetCLI, 0o755)
		}
	}
	if hdrOK {
		_ = replaceFileAtomic(hdrTmp, targetHeader)
	}

	SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: "Installed", Filename: libAsset})
	return DownloadArtifactResult{
		Success: true,
		Version: tag,
		BinPath: targetCLI,
		LibPath: targetLib,
		Message: fmt.Sprintf("Sentinel-Core %s installed", tag),
	}
}
