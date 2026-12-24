package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"regexp"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/platform/android"
	androidSec "github.com/blackalex1/sentinel-core/pkg/platform/android/security"
	"github.com/blackalex1/sentinel-core/pkg/security"
)

//export SentinelAndroidWritePcap
func SentinelAndroidWritePcap(filePath *C.char, rawHex *C.char, timestampMs C.longlong) *C.char {
	goPath := safeGoString(filePath)
	goHex := safeGoString(rawHex)

	var pktBytes []byte
	if goHex != "" {
		var err error
		pktBytes, err = hexDecode(goHex)
		if err != nil {
			return marshalErrorC(err.Error())
		}
	}

	if err := androidSec.WritePacketToPcap(goPath, pktBytes, int64(timestampMs)); err != nil {
		return marshalErrorC(err.Error())
	}

	return marshalSuccessC()
}

//export SentinelAndroidSynthesizeAndWritePcap
func SentinelAndroidSynthesizeAndWritePcap(
	filePath *C.char,
	proto *C.char,
	srcIP *C.char,
	srcPort C.int,
	dstIP *C.char,
	dstPort C.int,
	tcpFlags C.int,
	seq C.uint,
	ack C.uint,
	window C.int,
	payloadHex *C.char,
	timestampMs C.longlong,
) *C.char {
	goPayloadHex := safeGoString(payloadHex)
	var payload []byte
	if goPayloadHex != "" {
		var err error
		payload, err = hexDecode(goPayloadHex)
		if err != nil {
			return marshalErrorC(err.Error())
		}
	}

	pkt := androidSec.SynthesizeRawIPv4Packet(
		safeGoString(proto),
		safeGoString(srcIP),
		int(srcPort),
		safeGoString(dstIP),
		int(dstPort),
		byte(tcpFlags),
		uint32(seq),
		uint32(ack),
		uint16(window),
		payload,
	)

	if err := androidSec.WritePacketToPcap(safeGoString(filePath), pkt, int64(timestampMs)); err != nil {
		return marshalErrorC(err.Error())
	}

	return marshalSuccessC()
}

//export SentinelAndroidDissectPacket
func SentinelAndroidDissectPacket(rawHex *C.char) *C.char {
	pktBytes, err := hexDecode(safeGoString(rawHex))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}

	dissected, err := androidSec.DissectPacket(pktBytes)
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}

	return marshalJSONC(dissected)
}

//export SentinelAndroidBlockApp
func SentinelAndroidBlockApp(pkgName *C.char) *C.char {
	if goPkg := safeGoString(pkgName); goPkg != "" {
		androidSec.GetDefaultEngine().BlockApp(goPkg)
		security.GetDefaultSecurityEngine().BanEntity(goPkg, security.ThreatCoreBlocked, "Quarantined by Android manager")
	}
	return marshalSuccessC()
}

//export SentinelAndroidUnblockApp
func SentinelAndroidUnblockApp(pkgName *C.char) *C.char {
	if goPkg := safeGoString(pkgName); goPkg != "" {
		androidSec.GetDefaultEngine().UnblockApp(goPkg)
		security.GetDefaultSecurityEngine().UnblockEntity(goPkg)
	}
	return marshalSuccessC()
}

//export SentinelAndroidIsAppBlocked
func SentinelAndroidIsAppBlocked(pkgName *C.char) *C.char {
	goPkg := safeGoString(pkgName)
	blocked := false
	if goPkg != "" {
		blocked = androidSec.GetDefaultEngine().IsAppBlocked(goPkg) || security.GetDefaultSecurityEngine().IsEntityBlocked(goPkg)
	}
	return marshalJSONC(map[string]bool{"blocked": blocked})
}

//export SentinelAndroidGetBlockedApps
func SentinelAndroidGetBlockedApps() *C.char {
	eng := androidSec.GetDefaultEngine()
	return marshalJSONC(map[string]any{
		"blocked_apps":         eng.GetBlockedApps(),
		"blocked_destinations": eng.GetBlockedDestinations(),
		"blocked_ports":        eng.GetBlockedPorts(),
	})
}

//export SentinelAndroidClearThreats
func SentinelAndroidClearThreats() *C.char {
	androidSec.GetDefaultEngine().ClearAll()
	security.GetDefaultSecurityEngine().UnblockAllEntities()
	return marshalSuccessC()
}

//export SentinelAndroidPushLog
func SentinelAndroidPushLog(logJSON *C.char) *C.char {
	entry, errPtr := unmarshalReqErrOnlyC[androidSec.AndroidLogEntry](logJSON)
	if errPtr != nil {
		return errPtr
	}
	androidSec.GetGlobalLogBuffer().Push(entry)
	return marshalSuccessC()
}

//export SentinelAndroidGetLogs
func SentinelAndroidGetLogs(limit C.int, offset C.int, portFilter C.int, query *C.char) *C.char {
	return marshalJSONC(androidSec.GetGlobalLogBuffer().GetLogs(int(limit), int(offset), int(portFilter), safeGoString(query)))
}

//export SentinelAndroidGetLogStats
func SentinelAndroidGetLogStats() *C.char {
	return marshalJSONC(androidSec.GetGlobalLogBuffer().GetStats())
}

//export SentinelAndroidClearLogs
func SentinelAndroidClearLogs() *C.char {
	androidSec.GetGlobalLogBuffer().Clear()
	return marshalSuccessC()
}

var xrayConnRegex = regexp.MustCompile(`(?i)(?:from\s+)?(tcp|udp):(\[[a-fA-F0-9:]+\]|[^\s:]+):(\d+)\s+accepted\s+(?:tcp|udp):(\[[a-fA-F0-9:]+\]|[^\s:]+):(\d+)`)

//export SentinelAndroidParseConnectionLog
func SentinelAndroidParseConnectionLog(logLine *C.char) *C.char {
	line := safeGoString(logLine)
	matches := xrayConnRegex.FindStringSubmatch(line)
	if len(matches) < 6 {
		return C.CString("")
	}
	srcPort, _ := strconv.Atoi(matches[3])
	destPort, _ := strconv.Atoi(matches[5])
	srcIP := strings.Trim(matches[2], "[]")
	destIP := strings.Trim(matches[4], "[]")

	isHotspot, sourceType := android.ClassifySource(srcIP)

	return marshalJSONC(map[string]any{
		"protocol":    strings.ToUpper(matches[1]),
		"src_ip":      srcIP,
		"src_port":    srcPort,
		"dest_ip":     destIP,
		"dest_port":   destPort,
		"is_hotspot":  isHotspot,
		"source_type": sourceType,
	})
}

