package main

import "github.com/blackalex1/sentinel-core/pkg/exporter/mihomo"

func handleBuildShare() {
	req, err := mihomo.DecodeClientShareRequest(readFlagOrStdin(""))
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	res, err := mihomo.BuildClientShare(*req)
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSON(res)
}
