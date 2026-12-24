package main

/*
#include <stdlib.h>
*/
import "C"
import "github.com/blackalex1/sentinel-core/pkg/supervisor"

//export SentinelGetActiveSessions
func SentinelGetActiveSessions() *C.char {
	return C.CString(supervisor.GetSessionTracker().GetActiveSessionsJSON())
}

//export SentinelGetOnlineEmails
func SentinelGetOnlineEmails() *C.char {
	return marshalJSONC(supervisor.GetSessionTracker().GetOnlineEmails())
}

//export SentinelGetRecentSessionEvents
func SentinelGetRecentSessionEvents(sinceTimestamp C.longlong, limit C.int) *C.char {
	return C.CString(supervisor.GetSessionTracker().GetRecentEventsJSON(int64(sinceTimestamp), int(limit)))
}

//export SentinelRegisterExternalConnect
func SentinelRegisterExternalConnect(core *C.char, email *C.char, ip *C.char) *C.char {
	supervisor.GetSessionTracker().RegisterExternalConnect(safeGoString(core), safeGoString(email), safeGoString(ip))
	return marshalSuccessC()
}
