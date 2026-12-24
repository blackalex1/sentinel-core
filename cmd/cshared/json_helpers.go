package main

/*
#include <stdlib.h>
*/
import "C"

func marshalJSONC(v any) *C.char {
	return C.CString(marshalJSONString(v))
}

func marshalErrorC(msg string) *C.char {
	return C.CString(formatErrorJSON(msg))
}

func marshalErrOnlyC(msg string) *C.char {
	return C.CString(formatErrOnlyJSON(msg))
}

func marshalSuccessC() *C.char {
	return C.CString(successResponseJSON)
}

func unmarshalReqC[T any](raw *C.char) (T, *C.char) {
	req, errJSON, ok := unmarshalReqGo[T](safeGoString(raw))
	if !ok {
		return req, C.CString(errJSON)
	}
	return req, nil
}

func unmarshalReqErrOnlyC[T any](raw *C.char) (T, *C.char) {
	req, errJSON, ok := unmarshalReqErrOnlyGo[T](safeGoString(raw))
	if !ok {
		return req, C.CString(errJSON)
	}
	return req, nil
}

func unmarshalOptionalReqC[T any](raw *C.char, dst *T) *C.char {
	errJSON, ok := unmarshalOptionalReqGo(safeGoString(raw), dst)
	if !ok {
		return C.CString(errJSON)
	}
	return nil
}
