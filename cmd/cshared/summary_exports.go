package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"

	"github.com/blackalex1/sentinel-core/pkg/summary"
)

//export SentinelSummarizeCoreConfig
func SentinelSummarizeCoreConfig(core *C.char, configJSON *C.char, clientsJSON *C.char) *C.char {
	cfg, err := summary.DecodeJSONMap([]byte(safeGoString(configJSON)))
	if err != nil {
		return marshalErrorC(err.Error())
	}
	clients, err := summary.DecodeJSONClients([]byte(safeGoString(clientsJSON)))
	if err != nil {
		return marshalErrorC(err.Error())
	}
	res, err := summary.SummarizeCoreConfig(safeGoString(core), cfg, clients)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, err := json.Marshal(res)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return C.CString(string(b))
}
