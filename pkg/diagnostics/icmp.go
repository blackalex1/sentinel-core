package diagnostics

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// ICMPResult represents the result of a single OS ICMP ping invocation.
type ICMPResult struct {
	Success     bool    `json:"success"`
	Ping        float64 `json:"ping,omitempty"`
	FailureKind string  `json:"failureKind,omitempty"`
	Error       string  `json:"error,omitempty"`
}

var icmpLatencyRegex = regexp.MustCompile(`(?i)(?:time|время)[=<]([\d.]+)\s*(?:ms|мс)?`)

// PingICMP safely validates the host against flag/command injection and executes one ICMP probe.
func PingICMP(host string, timeout time.Duration) ICMPResult {
	if host == "" {
		return ICMPResult{Success: false, FailureKind: "address_not_specified", Error: "address not specified"}
	}
	if strings.HasPrefix(host, "-") || strings.ContainsAny(host, ";|&`$\n\r\t ") {
		return ICMPResult{Success: false, FailureKind: "cannot_determine_address", Error: "invalid host characters"}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	var args []string
	if runtime.GOOS == "windows" {
		args = []string{"-n", "1", "-w", strconv.Itoa(int(timeout.Milliseconds())), host}
	} else {
		sec := int(math.Ceil(timeout.Seconds()))
		if sec < 1 {
			sec = 1
		}
		args = []string{"-c", "1", "-W", strconv.Itoa(sec), host}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ping", args...)
	sysproc.HideWindow(cmd)

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	start := time.Now()
	err := cmd.Run()
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

	if ctx.Err() == context.DeadlineExceeded {
		return ICMPResult{Success: false, FailureKind: "timeout", Error: "timeout"}
	}

	stdoutStr := stdoutBuf.String()
	stderrStr := strings.TrimSpace(stderrBuf.String())
	if err == nil {
		latency := elapsedMs
		if m := icmpLatencyRegex.FindStringSubmatch(stdoutStr); len(m) >= 2 {
			if parsed, perr := strconv.ParseFloat(m[1], 64); perr == nil {
				latency = parsed
			}
		}
		return ICMPResult{
			Success: true,
			Ping:    math.Round(latency*100) / 100,
		}
	}

	var exitErr *exec.ExitError
	errMsg := stderrStr
	if errMsg == "" {
		errMsg = strings.TrimSpace(stdoutStr)
	}
	if errMsg == "" {
		errMsg = err.Error()
	}
	if errors.Is(err, exec.ErrNotFound) ||
		strings.Contains(errMsg, "not found") ||
		strings.Contains(errMsg, "not recognized") ||
		strings.Contains(errMsg, "не является внутренней") {
		return ICMPResult{Success: false, FailureKind: "ping_not_installed", Error: errMsg}
	}
	if errors.As(err, &exitErr) {
		return ICMPResult{Success: false, FailureKind: "host_unreachable", Error: errMsg}
	}
	return ICMPResult{Success: false, FailureKind: "ping_error", Error: errMsg}
}
