package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"time"

	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
	"github.com/blackalex1/sentinel-core/pkg/geo"
)

//export SentinelPing
func SentinelPing(host *C.char, port C.int, timeoutMs C.int) *C.char {
	return marshalJSONC(diagnostics.PingHostPort(safeGoString(host), int(port), time.Duration(timeoutMs)*time.Millisecond))
}

//export SentinelRunHealthCheck
func SentinelRunHealthCheck(socksPort C.int, httpPort C.int, secret *C.char) *C.char {
	return marshalJSONC(diagnostics.RunHealthCheck(int(socksPort), int(httpPort), "", safeGoString(secret)))
}

//export SentinelBatchPing
func SentinelBatchPing(targetsJSON *C.char, timeoutMs C.int) *C.char {
	targets, errPtr := unmarshalReqErrOnlyC[[]diagnostics.PingTarget](targetsJSON)
	if errPtr != nil {
		return errPtr
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	return marshalJSONC(diagnostics.BatchPing(targets, timeout, 16))
}

//export SentinelProxyPing
func SentinelProxyPing(socksPort C.int, authUser *C.char, authPass *C.char, targetURL *C.char, timeoutMs C.int) *C.char {
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3000 * time.Millisecond
	}
	return marshalJSONC(diagnostics.PingThroughProxy(int(socksPort), safeGoString(authUser), safeGoString(authPass), safeGoString(targetURL), timeout))
}

//export SentinelGetPublicIP
func SentinelGetPublicIP(socksPort C.int, authUser *C.char, authPass *C.char, timeoutMs C.int) *C.char {
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}
	info, err := diagnostics.GetPublicIP(int(socksPort), safeGoString(authUser), safeGoString(authPass), timeout)
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(info)
}

//export SentinelLookupGeoIP
func SentinelLookupGeoIP(ip *C.char, timeoutMs C.int) *C.char {
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3000 * time.Millisecond
	}
	return marshalJSONC(diagnostics.LookupGeoIP(safeGoString(ip), timeout))
}

//export SentinelPingICMP
func SentinelPingICMP(host *C.char, timeoutMs C.int) *C.char {
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3000 * time.Millisecond
	}
	return marshalJSONC(diagnostics.PingICMP(safeGoString(host), timeout))
}

//export SentinelInspectGeoFiles
func SentinelInspectGeoFiles(geositePath *C.char, geoipPath *C.char) *C.char {
	rep, _ := geo.InspectGeoFiles(safeGoString(geositePath), safeGoString(geoipPath))
	return marshalJSONC(rep)
}
