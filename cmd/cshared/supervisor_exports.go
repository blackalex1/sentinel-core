package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

//export SentinelGetCoresStatus
func SentinelGetCoresStatus() *C.char {
	return marshalJSONC(supervisor.GetController().GetStatus())
}

//export SentinelRegisterHysteriaPort
func SentinelRegisterHysteriaPort(port C.int) *C.char {
	p := int(port)
	if p <= 0 || p > 65535 {
		return marshalErrorC("invalid hysteria port")
	}
	supervisor.GetController().RegisterHysteriaPort(p)
	return marshalSuccessC()
}

//export SentinelConfigureSupervisor
func SentinelConfigureSupervisor(configJSON *C.char) *C.char {
	cfg, errPtr := unmarshalReqC[supervisor.SupervisorConfig](configJSON)
	if errPtr != nil {
		return errPtr
	}
	if !validateHostPortAddr(cfg.ClashAddr) || !validateHostPortAddr(cfg.XrayAPIAddr) {
		return marshalErrorC("invalid clashAddr or xrayApiAddr host:port")
	}
	supervisor.GetController().Configure(cfg)
	return marshalSuccessC()
}

//export SentinelGetCoreLogs
func SentinelGetCoreLogs(logPath *C.char, maxLines C.int) *C.char {
	lines, err := supervisor.ReadCoreLogs(safeGoString(logPath), int(maxLines))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(lines)
}

//export SentinelStartCore
func SentinelStartCore(core *C.char, bin *C.char, config *C.char) *C.char {
	if err := supervisor.GetProcessManager().StartCore(safeGoString(core), safeGoString(bin), safeGoString(config)); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelStopCore
func SentinelStopCore(core *C.char) *C.char {
	if err := supervisor.GetProcessManager().StopCore(safeGoString(core)); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelRestartCore
func SentinelRestartCore(core *C.char, bin *C.char, config *C.char) *C.char {
	if err := supervisor.GetProcessManager().RestartCore(safeGoString(core), safeGoString(bin), safeGoString(config)); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelValidateCore
func SentinelValidateCore(core *C.char, bin *C.char, config *C.char) *C.char {
	valid, out, err := supervisor.GetProcessManager().ValidateCoreConfig(safeGoString(core), safeGoString(bin), safeGoString(config))
	res := map[string]any{
		"valid":  valid,
		"output": out,
	}
	if err != nil {
		res["error"] = err.Error()
	}
	return marshalJSONC(res)
}

//export SentinelGetCoreVersion
func SentinelGetCoreVersion(core *C.char, bin *C.char) *C.char {
	return C.CString(supervisor.GetProcessManager().DetectCoreVersion(safeGoString(core), safeGoString(bin)))
}

//export SentinelPopLogLine
func SentinelPopLogLine(core *C.char, timeoutMs C.int) *C.char {
	return C.CString(supervisor.GetProcessManager().PopLogLine(safeGoString(core), time.Duration(timeoutMs)*time.Millisecond))
}

//export SentinelGetInMemoryLogs
func SentinelGetInMemoryLogs(core *C.char, limit C.int) *C.char {
	return marshalJSONC(supervisor.GetProcessManager().GetInMemoryLogs(safeGoString(core), int(limit)))
}

//export SentinelClearInMemoryLogs
func SentinelClearInMemoryLogs(core *C.char) *C.char {
	supervisor.GetProcessManager().ClearInMemoryLogs(safeGoString(core))
	return marshalSuccessC()
}

//export SentinelPushLogLine
func SentinelPushLogLine(core *C.char, line *C.char) *C.char {
	supervisor.GetLogBroadcaster().PushLine(safeGoString(core), safeGoString(line))
	return marshalSuccessC()
}

//export SentinelConfigureSingBoxFailover
func SentinelConfigureSingBoxFailover(clashAddr *C.char, groupsJSON *C.char) *C.char {
	raw := safeGoString(groupsJSON)
	var groups []supervisor.SingBoxFailoverGroup
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &groups); err != nil {
			return marshalErrorC(err.Error())
		}
	}
	supervisor.GetController().ConfigureSingBoxFailover(safeGoString(clashAddr), groups)
	return marshalSuccessC()
}

//export SentinelEnsureSingBoxFailover
func SentinelEnsureSingBoxFailover(clashAddr *C.char) *C.char {
	addr := safeGoString(clashAddr)
	ctrl := supervisor.GetController()
	if addr != "" {
		ctrl.Configure(supervisor.SupervisorConfig{ClashAddr: addr})
	}
	ctrl.StartSingBoxFailoverWatcher()
	return marshalSuccessC()
}

//export SentinelStepSingBoxFailover
func SentinelStepSingBoxFailover() *C.char {
	if err := supervisor.GetController().StepSingBoxFailover(); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelPrepareSingboxRules
func SentinelPrepareSingboxRules(configPath *C.char, workDir *C.char, prefetch C.int) *C.char {
	count := supervisor.PrepareSingboxRules(safeGoString(configPath), safeGoString(workDir), prefetch != 0)
	return marshalJSONC(map[string]any{
		"success":     true,
		"initialized": count,
	})
}
