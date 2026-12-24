package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

func validateGeoURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid scheme %q: must be http or https", parsed.Scheme)
	}
	if !strings.HasSuffix(strings.ToLower(parsed.Path), ".dat") {
		return fmt.Errorf("URL path %q must point to a .dat file", parsed.Path)
	}
	return nil
}

// DownloadGeoFiles downloads geoip.dat and geosite.dat safely into BinDir with SHA-256 verification and atomic replacement.
func DownloadGeoFiles(req GeoDownloadRequest) GeoDownloadResult {
	res := GeoDownloadResult{Errors: []string{}}
	if strings.TrimSpace(req.BinDir) == "" {
		res.Errors = append(res.Errors, "binDir is required")
		return res
	}
	if err := os.MkdirAll(req.BinDir, 0o755); err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	geoipURL := strings.TrimSpace(req.GeoIPURL)
	if geoipURL == "" {
		geoipURL = DefaultGeoIPURL
	}
	geositeURL := strings.TrimSpace(req.GeositeURL)
	if geositeURL == "" {
		geositeURL = DefaultGeositeURL
	}

	client := newHTTPClient(req.ProxyURL, 60*time.Second)

	downloadOne := func(rawURL, destName string) bool {
		if err := validateGeoURL(rawURL); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", destName, err))
			return false
		}
		destPath := filepath.Join(req.BinDir, destName)
		tmpPath := filepath.Join(req.BinDir, "."+destName+".tmp")
		shaPath := filepath.Join(req.BinDir, "."+destName+".sha256sum.tmp")
		defer func() {
			_ = os.Remove(tmpPath)
			_ = os.Remove(shaPath)
		}()

		if ok, csErr := downloadToFileWithProgress(client, expandMirrorURLs(rawURL+".sha256sum"), shaPath, "", "Fetching checksum", destName+".sha256sum"); !ok {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: missing checksum file (%v)", destName, csErr))
			return false
		}
		shaBytes, err := os.ReadFile(shaPath)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: failed to read checksum file: %v", destName, err))
			return false
		}
		wantSHA := ParseDgstSHA256(string(shaBytes))
		if wantSHA == "" {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: invalid or empty .sha256sum content", destName))
			return false
		}

		if ok, dlErr := downloadToFileWithProgress(client, expandMirrorURLs(rawURL), tmpPath, "", "Downloading "+destName, destName); !ok {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", destName, dlErr))
			return false
		}

		info, err := os.Stat(tmpPath)
		if err != nil || info.Size() < 1024 {
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			res.Errors = append(res.Errors, fmt.Sprintf("%s: downloaded file too small (%d bytes)", destName, size))
			return false
		}
		if err := verifyFileSHA256(tmpPath, wantSHA, destName); err != nil {
			res.Errors = append(res.Errors, err.Error())
			return false
		}
		if err := common.ReplaceFileAtomic(tmpPath, destPath); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", destName, err))
			return false
		}
		return true
	}

	res.GeoIP = downloadOne(geoipURL, "geoip.dat")
	res.Geosite = downloadOne(geositeURL, "geosite.dat")
	res.Success = res.GeoIP && res.Geosite
	return res
}

// GetGeoFilesStatus returns size and mtime metadata for installed geoip.dat and geosite.dat.
func GetGeoFilesStatus(binDir, geoipURL, geositeURL string) GeoFilesStatus {
	inspectOne := func(name string) GeoFileMeta {
		p := filepath.Join(binDir, name)
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			return GeoFileMeta{Exists: false, SizeKB: 0, UpdatedAt: nil}
		}
		ts := fi.ModTime().UTC().Format("2006-01-02 15:04 UTC")
		kb := float64(int64(float64(fi.Size())/102.4+0.5)) / 10.0
		return GeoFileMeta{
			Exists:    true,
			SizeKB:    kb,
			UpdatedAt: &ts,
		}
	}
	gIP := strings.TrimSpace(geoipURL)
	if gIP == "" {
		gIP = DefaultGeoIPURL
	}
	gSite := strings.TrimSpace(geositeURL)
	if gSite == "" {
		gSite = DefaultGeositeURL
	}
	return GeoFilesStatus{
		GeoIP:      inspectOne("geoip.dat"),
		Geosite:    inspectOne("geosite.dat"),
		GeoIPURL:   gIP,
		GeositeURL: gSite,
	}
}

func sha256FileHex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return strings.ToLower(hex.EncodeToString(h.Sum(nil))), nil
}
