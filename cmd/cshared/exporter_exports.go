package main

/*
#include <stdlib.h>
*/
import "C"
import "github.com/blackalex1/sentinel-core/pkg/exporter/mihomo"

//export SentinelBuildClientShare
func SentinelBuildClientShare(reqJSON *C.char) *C.char {
	req, err := mihomo.DecodeClientShareRequest([]byte(safeGoString(reqJSON)))
	if err != nil {
		return marshalErrorC(err.Error())
	}
	res, err := mihomo.BuildClientShare(*req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(res)
}
