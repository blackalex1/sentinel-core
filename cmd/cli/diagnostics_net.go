package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/adapter"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
	"github.com/blackalex1/sentinel-core/pkg/geo"
)

func handleGeoIPLookup() {
	fs := flag.NewFlagSet("geoip", flag.ExitOnError)
	ip := fs.String("ip", "", "Target IP address")
	timeoutMs := fs.Int("timeout-ms", 3000, "Lookup timeout in ms")
	_ = fs.Parse(os.Args[2:])

	res := diagnostics.LookupGeoIP(*ip, time.Duration(*timeoutMs)*time.Millisecond)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func handlePingICMP() {
	fs := flag.NewFlagSet("ping-icmp", flag.ExitOnError)
	host := fs.String("host", "", "Target hostname or IP")
	timeoutMs := fs.Int("timeout-ms", 3000, "Timeout in ms")
	_ = fs.Parse(os.Args[2:])

	res := diagnostics.PingICMP(*host, time.Duration(*timeoutMs)*time.Millisecond)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func handleInspectGeo() {
	fs := flag.NewFlagSet("inspect-geo", flag.ExitOnError)
	geosite := fs.String("geosite", "", "Path to geosite.dat")
	geoip := fs.String("geoip", "", "Path to geoip.dat")
	_ = fs.Parse(os.Args[2:])

	rep, err := geo.InspectGeoFiles(*geosite, *geoip)
	out, _ := json.Marshal(rep)
	fmt.Println(string(out))
	if err != nil {
		exitFunc(1)
	}
}

func handleTransitTest() {
	raw := readStdinJSONOrArg("")
	var req adapter.TransitTestRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(diagnostics.TransitTestResult{Success: false, FailureKind: "config_error", Error: err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	res := adapter.TestOutboundTransit(req)
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
