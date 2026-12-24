package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"time"

	"github.com/blackalex1/sentinel-core/pkg/rotator"
)

//export SentinelRotatorStart
func SentinelRotatorStart(reqJSON *C.char) *C.char {
	var req rotator.StartRequest
	if errPtr := unmarshalOptionalReqC(reqJSON, &req); errPtr != nil {
		return errPtr
	}
	return marshalJSONC(rotator.GetManager().FindAndStart(req))
}

//export SentinelRotatorStartNode
func SentinelRotatorStartNode(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[rotator.StartRequest](reqJSON)
	if errPtr != nil {
		return errPtr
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
	req, errPtr := unmarshalReqC[struct {
		CacheFile       string `json:"cacheFile"`
		ExcludeProxyURI string `json:"excludeProxyUri"`
	}](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	saved := rotator.RefreshDiskCache(req.CacheFile, req.ExcludeProxyURI)
	return marshalJSONC(map[string]any{"success": true, "saved": saved})
}

//export SentinelRotatorProbeProxy
func SentinelRotatorProbeProxy(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[struct {
		ProxyURL   string `json:"proxyUrl"`
		TargetHost string `json:"targetHost"`
		TargetPort int    `json:"targetPort"`
		TimeoutMs  int    `json:"timeoutMs"`
	}](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	timeout := 4 * time.Second
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	return marshalJSONC(rotator.GetManager().TestProxyAlive(req.ProxyURL, req.TargetHost, req.TargetPort, timeout))
}
