package main

import (
	"encoding/json"
	"flag"
	"os"

	"github.com/blackalex1/sentinel-core/pkg/summary"
)

func handleSummarize() {
	fs := flag.NewFlagSet("summarize", flag.ExitOnError)
	core := fs.String("core", "xray", "Core type (xray|singbox|hysteria2)")
	_ = fs.Parse(os.Args[2:])

	var req struct {
		Core    string           `json:"core"`
		Config  json.RawMessage  `json:"config"`
		Clients []map[string]any `json:"clients"`
	}
	raw := readFlagOrStdin("")
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	targetCore := *core
	if req.Core != "" {
		targetCore = req.Core
	}
	cfgBytes := raw
	if len(req.Config) > 0 {
		cfgBytes = req.Config
	}
	cfg, err := summary.DecodeJSONMap(cfgBytes)
	if err != nil {
		printErrOnlyJSON(err.Error())
		return
	}
	res, err := summary.SummarizeCoreConfig(targetCore, cfg, req.Clients)
	if err != nil {
		printErrOnlyJSON(err.Error())
		return
	}
	printJSON(res)
}
