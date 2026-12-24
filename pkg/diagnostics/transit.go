package diagnostics

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// TransitRunRequest describes a temporary core subprocess + HTTP 204 probe run.
type TransitRunRequest struct {
	CoreName   string   // Display core name: "Xray" or "Sing-box"
	BinaryPath string   // Full path or executable name
	RunArgs    []string // Flag(s) before config path (e.g. ["run", "-config"] or ["run", "-c"])
	ConfigJSON string   // Compiled client JSON config
	WorkDir    string   // Optional pre-created temp working dir (removed automatically if OwnedWorkDir)
	ListenPort int      // Local HTTP inbound port exposed by ConfigJSON
	TimeoutMs  int      // Per-request timeout (defaults to 5000ms)
	WaitMs     int      // Startup wait timeout (defaults to 4000ms)
	TestURLs   []string // Health probe URLs (defaults to generate_204 endpoints)
}

// TransitTestResult reports the outcome of testing outbound transit through a compiled client config.
type TransitTestResult struct {
	Success     bool    `json:"success"`
	Ping        float64 `json:"ping,omitempty"`
	Core        string  `json:"core,omitempty"`
	StatusCode  int     `json:"statusCode,omitempty"`
	FailureKind string  `json:"failureKind,omitempty"`
	Detail      string  `json:"detail,omitempty"`
	Error       string  `json:"error,omitempty"`
}

var ansiEscapeRegex = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]|\[\d+m|\[\d+;\d+;\d+m`)

// PickLoopbackPort binds an ephemeral 127.0.0.1 TCP port, reads the port number, and closes immediately.
func PickLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func waitForLocalPort(port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func extractTransitLogDetail(lines []string) string {
	keywords := []string{"fatal", "error", "fail", "refused", "timeout", "bad certificate", "auth", "rejected", "closed pipe"}
	for i := len(lines) - 1; i >= 0; i-- {
		lower := strings.ToLower(lines[i])
		for _, kw := range keywords {
			if strings.Contains(lower, kw) {
				clean := strings.TrimSpace(ansiEscapeRegex.ReplaceAllString(lines[i], ""))
				if clean != "" {
					return clean
				}
			}
		}
	}
	return ""
}

// RunCoreHTTPTransitTest spawns a temporary core process with the provided config and measures HTTP 204 transit latency.
func RunCoreHTTPTransitTest(req TransitRunRequest) TransitTestResult {
	workDir := req.WorkDir
	if workDir == "" {
		var err error
		workDir, err = os.MkdirTemp("", "sentinel_test_")
		if err != nil {
			return TransitTestResult{Success: false, Core: req.CoreName, FailureKind: "config_error", Error: err.Error()}
		}
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	cfgPath := filepath.Join(workDir, fmt.Sprintf("temp_test_config_%d.json", req.ListenPort))
	if err := os.WriteFile(cfgPath, []byte(req.ConfigJSON), 0o600); err != nil {
		return TransitTestResult{Success: false, Core: req.CoreName, FailureKind: "config_error", Error: err.Error()}
	}

	args := append([]string{}, req.RunArgs...)
	args = append(args, cfgPath)
	cmd := exec.Command(req.BinaryPath, args...)
	sysproc.HideWindow(cmd)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return TransitTestResult{Success: false, Core: req.CoreName, FailureKind: "launch_failed", Error: err.Error()}
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return TransitTestResult{Success: false, Core: req.CoreName, FailureKind: "launch_failed", Error: err.Error()}
	}

	var logMu sync.Mutex
	capturedLogs := make([]string, 0, 50)
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		scanner := bufio.NewScanner(stdoutPipe)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			logMu.Lock()
			if len(capturedLogs) >= 50 {
				capturedLogs = append(capturedLogs[1:], line)
			} else {
				capturedLogs = append(capturedLogs, line)
			}
			logMu.Unlock()
		}
	}()

	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
		<-logDone
	}()

	waitDur := 4 * time.Second
	if req.WaitMs > 0 {
		waitDur = time.Duration(req.WaitMs) * time.Millisecond
	}
	if !waitForLocalPort(req.ListenPort, waitDur) {
		logMu.Lock()
		detail := extractTransitLogDetail(capturedLogs)
		logMu.Unlock()
		return TransitTestResult{
			Success:     false,
			Core:        req.CoreName,
			FailureKind: "launch_failed",
			Detail:      detail,
			Error:       "local test proxy port did not become ready",
		}
	}

	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", req.ListenPort))
	if err != nil {
		return TransitTestResult{Success: false, Core: req.CoreName, FailureKind: "config_error", Error: err.Error()}
	}

	reqTimeout := 5 * time.Second
	if req.TimeoutMs > 0 {
		reqTimeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	client := &http.Client{
		Timeout: reqTimeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyURL(proxyURL),
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:     false,
			ResponseHeaderTimeout: reqTimeout,
		},
	}

	urls := req.TestURLs
	if len(urls) == 0 {
		urls = []string{
			"https://cp.cloudflare.com/generate_204",
			"https://www.gstatic.com/generate_204",
			"https://www.google.com/generate_204",
		}
	}

	var lastError string
	var lastStatus int

	for _, targetURL := range urls {
		// 1. Warm-up request to establish tunnel & TLS handshake
		warmStart := time.Now()
		wResp, wErr := client.Get(targetURL)
		warmLatency := float64(time.Since(warmStart).Microseconds()) / 1000.0
		if wErr != nil {
			lastError = wErr.Error()
			continue
		}
		_ = wResp.Body.Close()
		if wResp.StatusCode != 200 && wResp.StatusCode != 204 {
			lastStatus = wResp.StatusCode
			continue
		}

		// 2. Precise measurement over active warm tunnel
		start := time.Now()
		resp, rErr := client.Get(targetURL)
		if rErr != nil {
			return TransitTestResult{
				Success: true,
				Ping:    math.Round(warmLatency*100) / 100,
				Core:    req.CoreName,
			}
		}
		latency := float64(time.Since(start).Microseconds()) / 1000.0
		_ = resp.Body.Close()
		if resp.StatusCode == 200 || resp.StatusCode == 204 {
			return TransitTestResult{
				Success: true,
				Ping:    math.Round(latency*100) / 100,
				Core:    req.CoreName,
			}
		}
		lastStatus = resp.StatusCode
	}

	logMu.Lock()
	detail := extractTransitLogDetail(capturedLogs)
	logMu.Unlock()

	if lastStatus == 502 {
		return TransitTestResult{Success: false, Core: req.CoreName, StatusCode: 502, FailureKind: "http_502", Detail: detail}
	}
	if lastStatus == 504 {
		return TransitTestResult{Success: false, Core: req.CoreName, StatusCode: 504, FailureKind: "http_504", Detail: detail}
	}
	if lastStatus != 0 {
		return TransitTestResult{Success: false, Core: req.CoreName, StatusCode: lastStatus, FailureKind: "unexpected_status", Detail: detail}
	}
	if lastError == "" {
		lastError = "Connection timeout"
	}
	return TransitTestResult{Success: false, Core: req.CoreName, FailureKind: "connect_error", Detail: detail, Error: lastError}
}
