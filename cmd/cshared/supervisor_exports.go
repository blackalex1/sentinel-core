package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

//export SentinelGetCoresStatus
func SentinelGetCoresStatus() *C.char {
	ctrl := supervisor.GetController()
	status := ctrl.GetStatus()
	jsonBytes, _ := json.Marshal(status)
	return C.CString(string(jsonBytes))
}

//export SentinelRegisterHysteriaPort
func SentinelRegisterHysteriaPort(port C.int) *C.char {
	p := int(port)
	if p <= 0 || p > 65535 {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": "invalid hysteria port"})
		return C.CString(string(errResp))
	}
	supervisor.GetController().RegisterHysteriaPort(p)
	return C.CString(`{"success": true}`)
}

func validateHostPortAddr(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	if strings.ContainsAny(raw, "\x00\r\n`|;&$") {
		return false
	}
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p > 0 && p <= 65535
}

//export SentinelConfigureSupervisor
func SentinelConfigureSupervisor(configJSON *C.char) *C.char {
	raw := safeGoString(configJSON)
	var cfg supervisor.SupervisorConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	if !validateHostPortAddr(cfg.ClashAddr) || !validateHostPortAddr(cfg.XrayAPIAddr) {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": "invalid clashAddr or xrayApiAddr host:port"})
		return C.CString(string(errResp))
	}
	supervisor.GetController().Configure(cfg)
	return C.CString(`{"success": true}`)
}

//export SentinelGetCoreLogs
func SentinelGetCoreLogs(logPath *C.char, maxLines C.int) *C.char {
	path := safeGoString(logPath)
	lines, err := supervisor.ReadCoreLogs(path, int(maxLines))
	if err != nil {
		errResp, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(errResp))
	}
	jsonBytes, _ := json.Marshal(lines)
	return C.CString(string(jsonBytes))
}

//export SentinelStartCore
func SentinelStartCore(core *C.char, bin *C.char, config *C.char) *C.char {
	goCore := safeGoString(core)
	goBin := safeGoString(bin)
	goConfig := safeGoString(config)
	pm := supervisor.GetProcessManager()
	if err := pm.StartCore(goCore, goBin, goConfig); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	return C.CString(`{"success": true}`)
}

//export SentinelStopCore
func SentinelStopCore(core *C.char) *C.char {
	goCore := safeGoString(core)
	pm := supervisor.GetProcessManager()
	if err := pm.StopCore(goCore); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	return C.CString(`{"success": true}`)
}

//export SentinelRestartCore
func SentinelRestartCore(core *C.char, bin *C.char, config *C.char) *C.char {
	goCore := safeGoString(core)
	goBin := safeGoString(bin)
	goConfig := safeGoString(config)
	pm := supervisor.GetProcessManager()
	if err := pm.RestartCore(goCore, goBin, goConfig); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	return C.CString(`{"success": true}`)
}

//export SentinelValidateCore
func SentinelValidateCore(core *C.char, bin *C.char, config *C.char) *C.char {
	goCore := safeGoString(core)
	goBin := safeGoString(bin)
	goConfig := safeGoString(config)
	pm := supervisor.GetProcessManager()
	valid, out, err := pm.ValidateCoreConfig(goCore, goBin, goConfig)
	res := map[string]any{
		"valid":  valid,
		"output": out,
	}
	if err != nil {
		res["error"] = err.Error()
	}
	bytes, _ := json.Marshal(res)
	return C.CString(string(bytes))
}

//export SentinelGetCoreVersion
func SentinelGetCoreVersion(core *C.char, bin *C.char) *C.char {
	goCore := safeGoString(core)
	goBin := safeGoString(bin)
	pm := supervisor.GetProcessManager()
	v := pm.DetectCoreVersion(goCore, goBin)
	return C.CString(v)
}

//export SentinelPopLogLine
func SentinelPopLogLine(core *C.char, timeoutMs C.int) *C.char {
	goCore := safeGoString(core)
	pm := supervisor.GetProcessManager()
	line := pm.PopLogLine(goCore, time.Duration(timeoutMs)*time.Millisecond)
	return C.CString(line)
}

//export SentinelGetInMemoryLogs
func SentinelGetInMemoryLogs(core *C.char, limit C.int) *C.char {
	goCore := safeGoString(core)
	pm := supervisor.GetProcessManager()
	lines := pm.GetInMemoryLogs(goCore, int(limit))
	bytes, _ := json.Marshal(lines)
	return C.CString(string(bytes))
}

//export SentinelClearInMemoryLogs
func SentinelClearInMemoryLogs(core *C.char) *C.char {
	goCore := safeGoString(core)
	pm := supervisor.GetProcessManager()
	pm.ClearInMemoryLogs(goCore)
	return C.CString(`{"success": true}`)
}

//export SentinelPushLogLine
func SentinelPushLogLine(core *C.char, line *C.char) *C.char {
	goCore := safeGoString(core)
	l := safeGoString(line)
	supervisor.GetLogBroadcaster().PushLine(goCore, l)
	return C.CString(`{"success": true}`)
}

//export SentinelConfigureSingBoxFailover
func SentinelConfigureSingBoxFailover(clashAddr *C.char, groupsJSON *C.char) *C.char {
	addr := safeGoString(clashAddr)
	raw := safeGoString(groupsJSON)
	var groups []supervisor.SingBoxFailoverGroup
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &groups); err != nil {
			errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
			return C.CString(string(errResp))
		}
	}
	supervisor.GetController().ConfigureSingBoxFailover(addr, groups)
	return C.CString(`{"success": true}`)
}

//export SentinelEnsureSingBoxFailover
func SentinelEnsureSingBoxFailover(clashAddr *C.char) *C.char {
	addr := safeGoString(clashAddr)
	ctrl := supervisor.GetController()
	if addr != "" {
		ctrl.Configure(supervisor.SupervisorConfig{ClashAddr: addr})
	}
	ctrl.StartSingBoxFailoverWatcher()
	return C.CString(`{"success": true}`)
}

//export SentinelStepSingBoxFailover
func SentinelStepSingBoxFailover() *C.char {
	if err := supervisor.GetController().StepSingBoxFailover(); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	return C.CString(`{"success": true}`)
}

//export SentinelPrepareSingboxRules
func SentinelPrepareSingboxRules(configPath *C.char, workDir *C.char, prefetch C.int) *C.char {
	count := supervisor.PrepareSingboxRules(safeGoString(configPath), safeGoString(workDir), prefetch != 0)
	respBytes, _ := json.Marshal(map[string]any{
		"success":     true,
		"initialized": count,
	})
	return C.CString(string(respBytes))
}
