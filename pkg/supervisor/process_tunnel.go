package supervisor

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type tunnelEntry struct {
	cmd  *exec.Cmd
	done chan struct{}
}

var (
	tunnelsMu sync.Mutex
	tunnels   = make(map[string]*tunnelEntry)
)

// FindTunnelEngineBinary searches binDir and system PATH for sing-box or xray executable.
func FindTunnelEngineBinary(binDir string) (string, string) {
	exeExt := ""
	if runtime.GOOS == "windows" {
		exeExt = ".exe"
	}

	sbNames := []string{"sing-box" + exeExt, "singbox" + exeExt}
	xrNames := []string{"xray" + exeExt}

	tryCandidates := func(names []string, engine string) (string, string) {
		if strings.TrimSpace(binDir) != "" {
			for _, n := range names {
				p := filepath.Join(binDir, n)
				if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
					ensureExecutablePermissions(p)
					return p, engine
				}
			}
		}
		for _, n := range names {
			if p, err := exec.LookPath(n); err == nil {
				ensureExecutablePermissions(p)
				return p, engine
			}
		}
		for _, sysDir := range []string{"/usr/local/bin", "/usr/bin"} {
			for _, n := range names {
				p := filepath.Join(sysDir, n)
				if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
					ensureExecutablePermissions(p)
					return p, engine
				}
			}
		}
		return "", ""
	}

	if p, eng := tryCandidates(sbNames, "singbox"); p != "" {
		return p, eng
	}
	return tryCandidates(xrNames, "xray")
}

// StartDetachedTunnel launches an isolated auxiliary sing-box/xray tunnel without disturbing server core slots.
func StartDetachedTunnel(slotName, engineType, binPath, configPath, logPath string) error {
	cleanSlot := strings.TrimSpace(slotName)
	if cleanSlot == "" {
		cleanSlot = "rotator"
	}
	if _, err := os.Stat(configPath); err != nil {
		return fmt.Errorf("tunnel config not found: %w", err)
	}

	eng := strings.ToLower(strings.TrimSpace(engineType))
	if eng == "" {
		base := strings.ToLower(filepath.Base(binPath))
		if strings.Contains(base, "xray") {
			eng = "xray"
		} else {
			eng = "singbox"
		}
	}

	normCore := "sing-box"
	if eng == "xray" {
		normCore = "xray"
	}
	resolvedBin, err := resolveCoreBinaryPath(normCore, binPath)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBinaryNotFound, binPath)
	}
	cleanBin := filepath.Clean(resolvedBin)
	if strings.ContainsAny(cleanBin, "\x00\r\n`|;&$") || !isAllowedCoreBinary(cleanBin) {
		return fmt.Errorf("unauthorized tunnel binary path: %q", binPath)
	}

	_ = StopDetachedTunnel(cleanSlot)

	binDir := filepath.Dir(cleanBin)
	workDir := filepath.Dir(configPath)
	var args []string
	if eng == "xray" {
		args = []string{"run", "-config", configPath}
	} else {
		workDir = resolveSingboxWorkDir(configPath, binDir)
		args = []string{"run", "-D", workDir, "-c", configPath}
	}

	cmd, stdoutPipe, stderrPipe, errOut, errErr, err := startCoreCommand(cleanBin, args, workDir, binDir, false)
	if err != nil {
		return fmt.Errorf("failed to start detached tunnel %s: %w", cleanSlot, err)
	}

	entry := &tunnelEntry{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	tunnelsMu.Lock()
	tunnels[cleanSlot] = entry
	tunnelsMu.Unlock()

	var logFile *os.File
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		logFile, _ = os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	}

	var pipeMu sync.Mutex
	drain := func(r io.ReadCloser) {
		if r == nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			n, rErr := r.Read(buf)
			if n > 0 && logFile != nil {
				pipeMu.Lock()
				_, _ = logFile.Write(buf[:n])
				pipeMu.Unlock()
			}
			if rErr != nil {
				_ = r.Close()
				return
			}
		}
	}
	if errOut == nil && stdoutPipe != nil {
		go drain(stdoutPipe)
	}
	if errErr == nil && stderrPipe != nil {
		go drain(stderrPipe)
	}

	go func(slot string, ent *tunnelEntry, lf *os.File) {
		_ = ent.cmd.Wait()
		releaseProcessCleanup(ent.cmd)
		if lf != nil {
			pipeMu.Lock()
			_ = lf.Close()
			pipeMu.Unlock()
		}
		close(ent.done)
		tunnelsMu.Lock()
		if cur, ok := tunnels[slot]; ok && cur == ent {
			delete(tunnels, slot)
		}
		tunnelsMu.Unlock()
	}(cleanSlot, entry, logFile)

	return nil
}

// StopDetachedTunnel terminates the tracked auxiliary tunnel cleanly without touching main server cores.
func StopDetachedTunnel(slotName string) error {
	cleanSlot := strings.TrimSpace(slotName)
	if cleanSlot == "" {
		cleanSlot = "rotator"
	}

	tunnelsMu.Lock()
	entry, ok := tunnels[cleanSlot]
	if ok {
		delete(tunnels, cleanSlot)
	}
	tunnelsMu.Unlock()

	if !ok || entry == nil || entry.cmd == nil || entry.cmd.Process == nil {
		return nil
	}

	_ = entry.cmd.Process.Kill()
	select {
	case <-entry.done:
	case <-time.After(1500 * time.Millisecond):
	}
	return nil
}

// IsDetachedTunnelRunning reports whether the named auxiliary tunnel process is still alive.
func IsDetachedTunnelRunning(slotName string) bool {
	cleanSlot := strings.TrimSpace(slotName)
	if cleanSlot == "" {
		cleanSlot = "rotator"
	}
	tunnelsMu.Lock()
	entry, ok := tunnels[cleanSlot]
	tunnelsMu.Unlock()
	if !ok || entry == nil || entry.cmd == nil || entry.cmd.Process == nil {
		return false
	}
	return entry.cmd.ProcessState == nil || !entry.cmd.ProcessState.Exited()
}
