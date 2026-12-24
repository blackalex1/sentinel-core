package main

import (
	"encoding/json"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
)

func handlePanelCompile() {
	var snap adapter.PanelSnapshot
	if err := json.Unmarshal(readFlagOrStdin(""), &snap); err != nil {
		printErrOnlyJSON(err.Error())
		return
	}
	cfg, err := adapter.CompilePanelServerConfig(snap)
	if err != nil {
		printErrOnlyJSON(err.Error())
		return
	}
	printJSON(map[string]any{"config": cfg})
}

func handlePanelValidateInbound() {
	var req adapter.ValidateInboundRequest
	if err := json.Unmarshal(readFlagOrStdin(""), &req); err != nil {
		printJSONFail(adapter.ValidationResult{Valid: false, Error: err.Error()})
		return
	}
	printJSON(adapter.ValidateInbound(req))
}

func handlePanelValidateOutbound() {
	var req adapter.ValidateOutboundRequest
	if err := json.Unmarshal(readFlagOrStdin(""), &req); err != nil {
		printJSONFail(adapter.ValidationResult{Valid: false, Error: err.Error()})
		return
	}
	printJSON(adapter.ValidateOutbound(req))
}

func handlePanelPickPort() {
	var req adapter.PickFreePortRequest
	if raw := readFlagOrStdin(""); len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	port, err := adapter.PickFreePort(req)
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSON(map[string]any{"success": true, "port": port})
}

func handlePanelReconcile() {
	var snap adapter.PanelSnapshot
	if err := json.Unmarshal(readFlagOrStdin(""), &snap); err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSON(adapter.PlanPanelReconcile(snap))
}

func handlePanelValidateRouting() {
	var req adapter.RoutingRuleValidationRequest
	if err := json.Unmarshal(readFlagOrStdin(""), &req); err != nil {
		printJSONFail(adapter.RoutingRuleValidationResult{Valid: false, Error: err.Error()})
		return
	}
	printJSON(adapter.ValidateRoutingRule(req))
}
