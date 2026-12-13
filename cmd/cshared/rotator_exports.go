package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/rotator"
)

//export SentinelRotatorStart
func SentinelRotatorStart(reqJSON *C.char) *C.char {
	var req rotator.StartRequest
	if s := safeGoString(reqJSON); s != "" {
		if err := json.Unmarshal([]byte(s), &req); err != nil {
			return marshalErrorC(err.Error())
		}
	}
	return marshalJSONC(rotator.GetManager().FindAndStart(req))
}

//export SentinelRotatorStartNode
func SentinelRotatorStartNode(reqJSON *C.char) *C.char {
	var req rotator.StartRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(rotator.GetManager().StartNode(req))
}

//export SentinelRotatorStop
func SentinelRotatorStop() *C.char {
	return marshalJSONC(rotator.GetManager().Stop())
}

//export SentinelRotatorStatus
func SentinelRotatorStatus() *C.char {
	return marshalJSONC(rotator.GetManager().Status())
}

//export SentinelRotatorRefreshCache
func SentinelRotatorRefreshCache(reqJSON *C.char) *C.char {
	var req struct {
		CacheFile       string `json:"cacheFile"`
		ExcludeProxyURI string `json:"excludeProxyUri"`
	}
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	saved := rotator.RefreshDiskCache(req.CacheFile, req.ExcludeProxyURI)
	return marshalJSONC(map[string]any{"success": true, "saved": saved})
}

//export SentinelRotatorProbeProxy
func SentinelRotatorProbeProxy(reqJSON *C.char) *C.char {
	var req struct {
		ProxyURL   string `json:"proxyUrl"`
		TargetHost string `json:"targetHost"`
		TargetPort int    `json:"targetPort"`
		TimeoutMs  int    `json:"timeoutMs"`
	}
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	timeout := 4 * time.Second
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	return marshalJSONC(rotator.GetManager().TestProxyAlive(req.ProxyURL, req.TargetHost, req.TargetPort, timeout))
}
