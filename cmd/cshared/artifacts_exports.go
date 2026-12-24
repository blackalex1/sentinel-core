package main

/*
#include <stdlib.h>
*/
import "C"
import "github.com/blackalex1/sentinel-core/pkg/artifacts"

//export SentinelListReleases
func SentinelListReleases(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[artifacts.ListReleasesRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	releases, err := artifacts.ListReleases(req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{"success": true, "releases": releases})
}

//export SentinelCheckReleaseUpdate
func SentinelCheckReleaseUpdate(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[artifacts.ReleaseCheckRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(artifacts.CheckReleaseUpdate(req))
}

//export SentinelDownloadCoreArtifact
func SentinelDownloadCoreArtifact(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[artifacts.DownloadArtifactRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(artifacts.DownloadCoreArtifact(req))
}

//export SentinelGetDownloadProgress
func SentinelGetDownloadProgress(taskKey *C.char) *C.char {
	return marshalJSONC(artifacts.GetProgress(safeGoString(taskKey)))
}

//export SentinelInvalidateReleaseCache
func SentinelInvalidateReleaseCache() *C.char {
	artifacts.InvalidateReleaseCache()
	return marshalSuccessC()
}

//export SentinelDownloadGeoFiles
func SentinelDownloadGeoFiles(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[artifacts.GeoDownloadRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(artifacts.DownloadGeoFiles(req))
}

//export SentinelGetGeoFilesStatus
func SentinelGetGeoFilesStatus(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[struct {
		BinDir     string `json:"binDir"`
		GeoIPURL   string `json:"geoipUrl"`
		GeositeURL string `json:"geositeUrl"`
	}](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(artifacts.GetGeoFilesStatus(req.BinDir, req.GeoIPURL, req.GeositeURL))
}

//export SentinelCompareVersions
func SentinelCompareVersions(versionA *C.char, versionB *C.char) *C.char {
	a, b := safeGoString(versionA), safeGoString(versionB)
	cmp := artifacts.CompareVersions(a, b)
	return marshalJSONC(map[string]any{
		"cmp":       cmp,
		"is_newer":  artifacts.IsNewerVersion(a, b),
		"valid_a":   artifacts.IsValidVersionTag(a),
		"valid_b":   artifacts.IsValidVersionTag(b),
	})
}

//export SentinelIsPrereleaseTag
func SentinelIsPrereleaseTag(tag *C.char, explicitFlag C.int) *C.char {
	return marshalJSONC(map[string]any{
		"prerelease": artifacts.IsPrereleaseTag(safeGoString(tag), explicitFlag != 0),
	})
}
