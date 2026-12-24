package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"github.com/blackalex1/sentinel-core/pkg/adapter"
)

func unmarshalValidationC[T any](raw *C.char) (T, *C.char) {
	req, errJSON, ok := unmarshalValidationGo[T](safeGoString(raw))
	if !ok {
		return req, C.CString(errJSON)
	}
	return req, nil
}

//export SentinelDetectBestEngine
func SentinelDetectBestEngine(protocol *C.char, explicitCore *C.char) *C.char {
	res := adapter.DetectBestEngine(safeGoString(protocol), safeGoString(explicitCore))
	return marshalJSONC(map[string]any{"engine": res})
}

//export SentinelDetectInboundCore
func SentinelDetectInboundCore(protocol *C.char, explicitCore *C.char) *C.char {
	res := adapter.DetectInboundCore(safeGoString(protocol), safeGoString(explicitCore))
	return marshalJSONC(map[string]any{"core": res})
}

//export SentinelResolveDNSSpec
func SentinelResolveDNSSpec(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[adapter.ResolveDNSRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(adapter.ResolveDNSSpec(req))
}

//export SentinelIngestPanelOutbound
func SentinelIngestPanelOutbound(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[struct {
		Protocol       string                 `json:"protocol"`
		Settings       interface{}            `json:"settings"`
		StreamSettings interface{}            `json:"streamSettings"`
		Name           string                 `json:"name"`
		FlatValues     map[string]interface{} `json:"flatValues,omitempty"`
		CommonParams   bool                   `json:"commonParams,omitempty"`
	}](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	if req.CommonParams {
		params, err := adapter.ExtractCommonOutboundParams(req.Settings, req.StreamSettings)
		if err != nil {
			return marshalErrorC(err.Error())
		}
		return marshalJSONC(params)
	}
	if len(req.FlatValues) > 0 {
		st, ss, prof, err := adapter.BuildCanonicalDBOutboundFromFlat(req.Protocol, req.FlatValues, nil, nil)
		if err != nil {
			return marshalErrorC(err.Error())
		}
		return marshalJSONC(map[string]any{
			"success":        true,
			"settings":       st,
			"streamSettings": ss,
			"profile":        prof,
		})
	}
	prof, err := adapter.IngestPanelOutbound(req.Protocol, req.Settings, req.StreamSettings, req.Name)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(prof)
}

//export SentinelCompilePanelOutbound
func SentinelCompilePanelOutbound(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[struct {
		Engine         string      `json:"engine"`
		Protocol       string      `json:"protocol"`
		Settings       interface{} `json:"settings"`
		StreamSettings interface{} `json:"streamSettings"`
		Tag            string      `json:"tag"`
	}](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	entry, err := adapter.CompilePanelOutbound(req.Engine, req.Protocol, req.Settings, req.StreamSettings, req.Tag)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{"success": true, "outbound": entry})
}

//export SentinelCompilePanelServerConfig
func SentinelCompilePanelServerConfig(snapshotJSON *C.char) *C.char {
	snap, errPtr := unmarshalReqC[adapter.PanelSnapshot](snapshotJSON)
	if errPtr != nil {
		return errPtr
	}
	cfg, err := adapter.CompilePanelServerConfig(snap)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{"config": cfg})
}

//export SentinelExtractSingBoxFailoverGroups
func SentinelExtractSingBoxFailoverGroups(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[adapter.FailoverExtractRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	resp, err := adapter.ExtractSingBoxFailoverGroups(req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(resp)
}

//export SentinelSyncCustomXrayConfig
func SentinelSyncCustomXrayConfig(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[struct {
		RawJSON  string                       `json:"rawJson"`
		Inbounds []adapter.PanelInboundRecord `json:"inbounds"`
	}](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	updated, changed, err := adapter.SyncCustomXrayHysteriaBridges(req.RawJSON, req.Inbounds)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{"success": true, "changed": changed, "config": updated})
}

//export SentinelValidateInbound
func SentinelValidateInbound(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalValidationC[adapter.ValidateInboundRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(adapter.ValidateInbound(req))
}

//export SentinelValidateOutbound
func SentinelValidateOutbound(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalValidationC[adapter.ValidateOutboundRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(adapter.ValidateOutbound(req))
}

//export SentinelPickFreePort
func SentinelPickFreePort(reqJSON *C.char) *C.char {
	var req adapter.PickFreePortRequest
	if errPtr := unmarshalOptionalReqC(reqJSON, &req); errPtr != nil {
		return errPtr
	}
	port, err := adapter.PickFreePort(req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{"success": true, "port": port})
}

//export SentinelParseHopPorts
func SentinelParseHopPorts(hopStr *C.char) *C.char {
	ports := adapter.ParseHopPorts(safeGoString(hopStr))
	if ports == nil {
		ports = []int{}
	}
	return marshalJSONC(map[string]any{"ports": ports})
}

//export SentinelTestOutboundTransit
func SentinelTestOutboundTransit(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[adapter.TransitTestRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(adapter.TestOutboundTransit(req))
}

//export SentinelPlanPanelReconcile
func SentinelPlanPanelReconcile(reqJSON *C.char) *C.char {
	snap, errPtr := unmarshalReqC[adapter.PanelSnapshot](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(adapter.PlanPanelReconcile(snap))
}

//export SentinelValidateRoutingRule
func SentinelValidateRoutingRule(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[adapter.RoutingRuleValidationRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(adapter.ValidateRoutingRule(req))
}
