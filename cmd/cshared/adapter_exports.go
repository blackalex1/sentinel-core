package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
)

func marshalErrorC(msg string) *C.char {
	b, _ := json.Marshal(map[string]any{"success": false, "error": msg})
	return C.CString(string(b))
}

//export SentinelDetectBestEngine
func SentinelDetectBestEngine(protocol *C.char, explicitCore *C.char) *C.char {
	res := adapter.DetectBestEngine(safeGoString(protocol), safeGoString(explicitCore))
	b, _ := json.Marshal(map[string]any{"engine": res})
	return C.CString(string(b))
}

//export SentinelDetectInboundCore
func SentinelDetectInboundCore(protocol *C.char, explicitCore *C.char) *C.char {
	res := adapter.DetectInboundCore(safeGoString(protocol), safeGoString(explicitCore))
	b, _ := json.Marshal(map[string]any{"core": res})
	return C.CString(string(b))
}

//export SentinelResolveDNSSpec
func SentinelResolveDNSSpec(reqJSON *C.char) *C.char {
	var req adapter.ResolveDNSRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	spec := adapter.ResolveDNSSpec(req)
	b, _ := json.Marshal(spec)
	return C.CString(string(b))
}

//export SentinelIngestPanelOutbound
func SentinelIngestPanelOutbound(reqJSON *C.char) *C.char {
	var req struct {
		Protocol       string                 `json:"protocol"`
		Settings       interface{}            `json:"settings"`
		StreamSettings interface{}            `json:"streamSettings"`
		Name           string                 `json:"name"`
		FlatValues     map[string]interface{} `json:"flatValues,omitempty"`
		CommonParams   bool                   `json:"commonParams,omitempty"`
	}
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	if req.CommonParams {
		params, err := adapter.ExtractCommonOutboundParams(req.Settings, req.StreamSettings)
		if err != nil {
			return marshalErrorC(err.Error())
		}
		b, _ := json.Marshal(params)
		return C.CString(string(b))
	}
	if len(req.FlatValues) > 0 {
		st, ss, prof, err := adapter.BuildCanonicalDBOutboundFromFlat(req.Protocol, req.FlatValues, nil, nil)
		if err != nil {
			return marshalErrorC(err.Error())
		}
		b, _ := json.Marshal(map[string]any{
			"success":        true,
			"settings":       st,
			"streamSettings": ss,
			"profile":        prof,
		})
		return C.CString(string(b))
	}
	prof, err := adapter.IngestPanelOutbound(req.Protocol, req.Settings, req.StreamSettings, req.Name)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, _ := json.Marshal(prof)
	return C.CString(string(b))
}

//export SentinelCompilePanelOutbound
func SentinelCompilePanelOutbound(reqJSON *C.char) *C.char {
	var req struct {
		Engine         string      `json:"engine"`
		Protocol       string      `json:"protocol"`
		Settings       interface{} `json:"settings"`
		StreamSettings interface{} `json:"streamSettings"`
		Tag            string      `json:"tag"`
	}
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	entry, err := adapter.CompilePanelOutbound(req.Engine, req.Protocol, req.Settings, req.StreamSettings, req.Tag)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, _ := json.Marshal(map[string]any{"success": true, "outbound": entry})
	return C.CString(string(b))
}

//export SentinelCompilePanelServerConfig
func SentinelCompilePanelServerConfig(snapshotJSON *C.char) *C.char {
	var snap adapter.PanelSnapshot
	if err := json.Unmarshal([]byte(safeGoString(snapshotJSON)), &snap); err != nil {
		return marshalErrorC(err.Error())
	}
	cfg, err := adapter.CompilePanelServerConfig(snap)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, _ := json.Marshal(map[string]any{"config": cfg})
	return C.CString(string(b))
}

//export SentinelExtractSingBoxFailoverGroups
func SentinelExtractSingBoxFailoverGroups(reqJSON *C.char) *C.char {
	var req adapter.FailoverExtractRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	resp, err := adapter.ExtractSingBoxFailoverGroups(req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, _ := json.Marshal(resp)
	return C.CString(string(b))
}

//export SentinelSyncCustomXrayConfig
func SentinelSyncCustomXrayConfig(reqJSON *C.char) *C.char {
	var req struct {
		RawJSON  string                       `json:"rawJson"`
		Inbounds []adapter.PanelInboundRecord `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	updated, changed, err := adapter.SyncCustomXrayHysteriaBridges(req.RawJSON, req.Inbounds)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, _ := json.Marshal(map[string]any{"success": true, "changed": changed, "config": updated})
	return C.CString(string(b))
}

//export SentinelValidateInbound
func SentinelValidateInbound(reqJSON *C.char) *C.char {
	var req adapter.ValidateInboundRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		b, _ := json.Marshal(adapter.ValidationResult{Valid: false, Error: err.Error()})
		return C.CString(string(b))
	}
	res := adapter.ValidateInbound(req)
	b, _ := json.Marshal(res)
	return C.CString(string(b))
}

//export SentinelValidateOutbound
func SentinelValidateOutbound(reqJSON *C.char) *C.char {
	var req adapter.ValidateOutboundRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		b, _ := json.Marshal(adapter.ValidationResult{Valid: false, Error: err.Error()})
		return C.CString(string(b))
	}
	res := adapter.ValidateOutbound(req)
	b, _ := json.Marshal(res)
	return C.CString(string(b))
}

//export SentinelPickFreePort
func SentinelPickFreePort(reqJSON *C.char) *C.char {
	var req adapter.PickFreePortRequest
	if s := safeGoString(reqJSON); s != "" {
		if err := json.Unmarshal([]byte(s), &req); err != nil {
			return marshalErrorC(err.Error())
		}
	}
	port, err := adapter.PickFreePort(req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	b, _ := json.Marshal(map[string]any{"success": true, "port": port})
	return C.CString(string(b))
}

//export SentinelParseHopPorts
func SentinelParseHopPorts(hopStr *C.char) *C.char {
	ports := adapter.ParseHopPorts(safeGoString(hopStr))
	if ports == nil {
		ports = []int{}
	}
	b, _ := json.Marshal(map[string]any{"ports": ports})
	return C.CString(string(b))
}

//export SentinelTestOutboundTransit
func SentinelTestOutboundTransit(reqJSON *C.char) *C.char {
	var req adapter.TransitTestRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	res := adapter.TestOutboundTransit(req)
	b, _ := json.Marshal(res)
	return C.CString(string(b))
}

//export SentinelPlanPanelReconcile
func SentinelPlanPanelReconcile(reqJSON *C.char) *C.char {
	var snap adapter.PanelSnapshot
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &snap); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(adapter.PlanPanelReconcile(snap))
}

//export SentinelValidateRoutingRule
func SentinelValidateRoutingRule(reqJSON *C.char) *C.char {
	var req adapter.RoutingRuleValidationRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(adapter.ValidateRoutingRule(req))
}
