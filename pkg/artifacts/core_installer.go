//go:build !android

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

	archLib := filepath.Join(req.BinDir, libAsset)
	targetLib := filepath.Join(req.BinDir, "libsentinel-core"+libExt)
	aliasLib := filepath.Join(req.BinDir, "sentinel-core"+libExt)
	targetCLI := filepath.Join(req.BinDir, "sentinel-core"+exeExt)
	targetHeader := filepath.Join(req.BinDir, headerAsset)

	client := newHTTPClient(req.ProxyURL, 45*time.Second)

	checksums := fetchReleaseChecksums(client, baseURL, req.BinDir, []string{"checksums.txt", "SHA256SUMS.txt"})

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
	wantLibSHA := checksums[libAsset]
	if wantLibSHA == "" {
		wantLibSHA = resolveReleaseAssetSHA256("sentinel-core", tag, baseURL+"/"+libAsset, req.ProxyURL, req.SHA256)
	}
	if err := verifyFileSHA256(libTmp, wantLibSHA, libAsset); err != nil {
		return fail(err.Error())
	}

	cliOK, _ := downloadToFileWithProgress(client, expandMirrorURLs(baseURL+"/"+cliAsset), cliTmp, taskKey, "Downloading "+cliAsset, cliAsset)
	if cliOK {
		wantCLISHA := checksums[cliAsset]
		if wantCLISHA == "" {
			wantCLISHA = resolveReleaseAssetSHA256("sentinel-core", tag, baseURL+"/"+cliAsset, req.ProxyURL, "")
		}
		if err := verifyFileSHA256(cliTmp, wantCLISHA, cliAsset); err != nil {
			return fail(err.Error())
		}
	}

	hdrOK, _ := downloadToFileWithProgress(client, expandMirrorURLs(baseURL+"/"+headerAsset), hdrTmp, "", "Downloading header", headerAsset)

	var restartRequired bool
	installedLib := targetLib
	_, archExists := os.Stat(archLib)
	_, targetExists := os.Stat(targetLib)

	// On Windows desktop distributions (x-pc), only libsentinel-core-<os>-<arch>.dll exists on disk;
	// update that active file directly (or stage .pending_update when locked) without creating unused duplicates.
	if archLib != targetLib && archExists == nil && os.IsNotExist(targetExists) {
		staged, err := installOrStageFile(libTmp, archLib, true)
		if err != nil {
			return fail(err.Error())
		}
		restartRequired = staged
		installedLib = archLib
		if runtime.GOOS != "windows" {
			_ = os.Chmod(archLib, 0o755)
		}
	} else {
		stagedLib, err := installOrStageFile(libTmp, targetLib, true)
		if err != nil {
			return fail(err.Error())
		}
		if stagedLib {
			restartRequired = true
		}
		if aliasStaged, _ := installOrStageFile(libTmp, aliasLib, true); aliasStaged {
			restartRequired = true
		}
		if archLib != targetLib && archExists == nil {
			if archStaged, _ := installOrStageFile(libTmp, archLib, true); archStaged {
				restartRequired = true
			}
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(targetLib, 0o755)
			_ = os.Chmod(aliasLib, 0o755)
		}
	}
	if cliOK {
		cliStaged, err := installOrStageFile(cliTmp, targetCLI, true)
		if err != nil {
			return fail(err.Error())
		}
		if cliStaged {
			restartRequired = true
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(targetCLI, 0o755)
		}
	}
	if hdrOK {
		_, _ = installOrStageFile(hdrTmp, targetHeader, true)
	}

	msg := fmt.Sprintf("Sentinel-Core %s installed", tag)
	stageLabel := "Installed"
	if restartRequired {
		msg = fmt.Sprintf("Sentinel-Core %s staged for restart", tag)
		stageLabel = "Staged"
	}
	SetProgress(taskKey, ProgressSnapshot{Active: false, Percent: 100, Finished: true, Success: true, Stage: stageLabel, Filename: libAsset})
	return DownloadArtifactResult{
		Success:         true,
		Version:         tag,
		BinPath:         targetCLI,
		LibPath:         installedLib,
		RestartRequired: restartRequired,
		Message:         msg,
	}
}
