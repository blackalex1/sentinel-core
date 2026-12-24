package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"github.com/blackalex1/sentinel-core/pkg/matrix"
	"github.com/blackalex1/sentinel-core/pkg/routing"
)

//export SentinelListPresets
func SentinelListPresets() *C.char {
	return marshalJSONC(routing.GetAvailablePresets())
}

//export SentinelGetPreset
func SentinelGetPreset(presetID *C.char) *C.char {
	p, err := routing.GetPresetManager().GetPreset(safeGoString(presetID))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(p)
}

//export SentinelGetConfigurationSchema
func SentinelGetConfigurationSchema(lang *C.char) *C.char {
	return marshalJSONC(matrix.GetConfigurationSchema(safeGoString(lang)))
}

//export SentinelOptimizeRules
func SentinelOptimizeRules(rulesJSON *C.char) *C.char {
	rules, errPtr := unmarshalReqErrOnlyC[[]routing.RoutingRuleRow](rulesJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(routing.OptimizeRules(rules))
}
