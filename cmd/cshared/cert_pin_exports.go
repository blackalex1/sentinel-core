package main

import "C"
import (
	"encoding/json"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
)

func marshalCertPinResult(res diagnostics.CertPinResult) *C.char {
	data, err := json.Marshal(res)
	if err != nil {
		return C.CString(`{"success":false,"error":"failed to marshal certificate pin result"}`)
	}
	return C.CString(string(data))
}

//export SentinelFetchCertPinSHA256
func SentinelFetchCertPinSHA256(address *C.char, port C.int, sni *C.char, timeoutMs C.int) *C.char {
	res := diagnostics.FetchTLSCertPinSHA256(
		safeGoString(address),
		int(port),
		safeGoString(sni),
		time.Duration(int(timeoutMs))*time.Millisecond,
	)
	return marshalCertPinResult(res)
}

//export SentinelCertPinFromPEM
func SentinelCertPinFromPEM(certPEM *C.char) *C.char {
	pin, err := diagnostics.CertPinSHA256FromPEM([]byte(safeGoString(certPEM)))
	if err != nil {
		return marshalCertPinResult(diagnostics.CertPinResult{
			Success: false,
			Error:   err.Error(),
		})
	}
	return marshalCertPinResult(diagnostics.CertPinResult{
		Success:   true,
		PinSHA256: pin,
	})
}
