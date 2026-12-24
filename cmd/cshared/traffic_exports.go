package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

//export SentinelGetUnifiedTraffic
func SentinelGetUnifiedTraffic() *C.char {
	traffic, err := supervisor.GetController().GetUnifiedTraffic()
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(traffic)
}

//export SentinelGetRealtimeTraffic
func SentinelGetRealtimeTraffic(clashAddr *C.char) *C.char {
	return marshalJSONC(supervisor.GetController().GetRealtimeTraffic(safeGoString(clashAddr)))
}

//export SentinelResetRealtimeTraffic
func SentinelResetRealtimeTraffic() *C.char {
	supervisor.ResetRealtimeTraffic()
	return marshalSuccessC()
}

//export SentinelKickClient
func SentinelKickClient(clientEmail *C.char) *C.char {
	if err := supervisor.GetController().KickClient(safeGoString(clientEmail)); err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelGetUnifiedTrafficDeltas
func SentinelGetUnifiedTrafficDeltas() *C.char {
	res, err := supervisor.GetController().GetUnifiedTrafficDeltas()
	if err != nil && res == nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(res)
}

//export SentinelResetTrafficBaseline
func SentinelResetTrafficBaseline() *C.char {
	supervisor.GetController().ResetTrafficBaseline()
	return marshalSuccessC()
}

//export SentinelSyncClientTrafficBaseline
func SentinelSyncClientTrafficBaseline(clientKey *C.char) *C.char {
	supervisor.GetController().SyncClientTrafficBaseline(safeGoString(clientKey))
	return marshalSuccessC()
}

//export SentinelComputeTrafficDeltas
func SentinelComputeTrafficDeltas(snapshotJson *C.char) *C.char {
	raw := safeGoString(snapshotJson)
	var snapshot map[string]supervisor.ClientTraffic
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
			return marshalErrorC("invalid snapshot JSON: " + err.Error())
		}
	}
	ctrl := supervisor.GetController()
	sessions := supervisor.GetSessionTracker().GetActiveSessions()
	return marshalJSONC(ctrl.ComputeTrafficDeltas(snapshot, sessions))
}
