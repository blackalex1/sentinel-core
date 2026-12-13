package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
)

func readStdinJSONOrArg(arg string) []byte {
	if arg != "" {
		return []byte(arg)
	}
	b, _ := io.ReadAll(os.Stdin)
	return b
}

func handlePanelCompile() {
	var snap adapter.PanelSnapshot
	raw := readStdinJSONOrArg("")
	if err := json.Unmarshal(raw, &snap); err != nil {
		out, _ := json.Marshal(map[string]any{"error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	cfg, err := adapter.CompilePanelServerConfig(snap)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.Marshal(map[string]any{"config": cfg})
	fmt.Println(string(out))
}

func handlePanelValidateInbound() {
	var req adapter.ValidateInboundRequest
	raw := readStdinJSONOrArg("")
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(adapter.ValidationResult{Valid: false, Error: err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	res := adapter.ValidateInbound(req)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func handlePanelValidateOutbound() {
	var req adapter.ValidateOutboundRequest
	raw := readStdinJSONOrArg("")
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(adapter.ValidationResult{Valid: false, Error: err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	res := adapter.ValidateOutbound(req)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func handlePanelPickPort() {
	var req adapter.PickFreePortRequest
	raw := readStdinJSONOrArg("")
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	port, err := adapter.PickFreePort(req)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.Marshal(map[string]any{"success": true, "port": port})
	fmt.Println(string(out))
}

func handlePanelReconcile() {
	var snap adapter.PanelSnapshot
	raw := readStdinJSONOrArg("")
	if err := json.Unmarshal(raw, &snap); err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	plan := adapter.PlanPanelReconcile(snap)
	out, _ := json.Marshal(plan)
	fmt.Println(string(out))
}

func handlePanelValidateRouting() {
	var req adapter.RoutingRuleValidationRequest
	raw := readStdinJSONOrArg("")
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(adapter.RoutingRuleValidationResult{Valid: false, Error: err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	res := adapter.ValidateRoutingRule(req)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
