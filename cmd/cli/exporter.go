package main

import (
	"encoding/json"
	"fmt"

	"github.com/blackalex1/sentinel-core/pkg/exporter/mihomo"
)

func handleBuildShare() {
	raw := readStdinJSONOrArg("")
	req, err := mihomo.DecodeClientShareRequest(raw)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	res, err := mihomo.BuildClientShare(*req)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
