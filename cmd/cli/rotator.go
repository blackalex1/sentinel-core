package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/rotator"
)

func handleRotator() {
	fs := flag.NewFlagSet("rotator", flag.ExitOnError)
	findAndStart := fs.Bool("find-and-start", false, "Discover failover proxies across cache/tiers and start tunnel")
	nodeURI := fs.String("node", "", "Start tunnel directly for a single proxy URI")
	refreshCache := fs.Bool("refresh-cache", false, "Passively refresh cached failover URIs on disk")
	probeURI := fs.String("probe", "", "Probe reachability of an existing proxy URL")
	binDir := fs.String("bin-dir", "", "Directory containing sing-box/xray binary")
	cacheFile := fs.String("cache-file", "", "Path to cached_vpn_nodes.json")
	workDir := fs.String("work-dir", "", "Temp working directory for generated tunnel config/logs")
	port := fs.Int("port", 10818, "Local SOCKS5 port for tunnel")
	targetHost := fs.String("target-host", rotator.DefaultTargetHost, "Probe target hostname")
	targetPort := fs.Int("target-port", 443, "Probe target port")
	excludeProxy := fs.String("exclude-proxy", "", "Primary/env proxy URI to exclude from cache")
	daemonMode := fs.Bool("daemon", false, "Print single JSON readiness line and hold tunnel alive until SIGINT/SIGTERM")
	_ = fs.Parse(os.Args[2:])

	mgr := rotator.GetManager()
	if *probeURI != "" {
		res := mgr.TestProxyAlive(*probeURI, *targetHost, *targetPort, 4*time.Second)
		printJSONAndExit(res, res.Success)
		return
	}
	if *refreshCache {
		saved := rotator.RefreshDiskCache(*cacheFile, *excludeProxy)
		printJSONAndExit(map[string]any{"success": true, "saved": saved}, true)
		return
	}

	req := rotator.StartRequest{
		NodeURI:         *nodeURI,
		BinDir:          *binDir,
		CacheFile:       *cacheFile,
		WorkDir:         *workDir,
		Port:            *port,
		TargetHost:      *targetHost,
		ExcludeProxyURI: *excludeProxy,
	}

	var res rotator.StatusResult
	switch {
	case *nodeURI != "":
		res = mgr.StartNode(req)
	case *findAndStart || *daemonMode:
		res = mgr.FindAndStart(req)
	default:
		res = mgr.Status()
		printJSONAndExit(res, res.Success)
		return
	}

	if !*daemonMode {
		if res.Success {
			// When invoked one-shot without --daemon, emit result immediately.
			b, _ := json.Marshal(res)
			fmt.Println(string(b))
			return
		}
		printJSONAndExit(res, false)
		return
	}

	b, _ := json.Marshal(res)
	fmt.Println(string(b))
	if !res.Success {
		exitFunc(1)
		return
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	_ = mgr.Stop()
}
