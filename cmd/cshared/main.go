package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"unsafe"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
)

var Version = "0.0.32-beta"

func safeGoString(s *C.char) string {
	if s == nil {
		return ""
	}
	return C.GoString(s)
}

//export SentinelGetEngineVersion
func SentinelGetEngineVersion() *C.char {
	return C.CString(Version)
}

//export SentinelFreeString
func SentinelFreeString(str *C.char) {
	if str != nil {
		// nosemgrep: go.lang.security.audit.unsafe.use-of-unsafe-block
		C.free(unsafe.Pointer(str))
	}
}

func main() {}

var _ = adapter.IngestDBNode
