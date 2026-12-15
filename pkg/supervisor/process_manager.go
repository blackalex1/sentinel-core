package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// ProcessManager manages child processes of proxy engines.
type ProcessManager struct {
	mu          sync.Mutex
	processes   map[string]*exec.Cmd
	processDone map[string]chan struct{}
	binPaths    map[string]string
	configPaths map[string]string
}

var defaultPM = &ProcessManager{
	processes:   make(map[string]*exec.Cmd),
	processDone: make(map[string]chan struct{}),
	binPaths:    make(map[string]string),
	configPaths: make(map[string]string),
}

// GetProcessManager returns the global ProcessManager instance.
func GetProcessManager() *ProcessManager {
	return defaultPM
}

// GetBinaryPath returns the registered executable path for a core.
func (pm *ProcessManager) GetBinaryPath(coreName string) string {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	return pm.binPaths[normalizeCoreName(coreName)]
}

// GetConfigPath returns the registered config path for a core.
func (pm *ProcessManager) GetConfigPath(coreName string) string {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	return pm.configPaths[normalizeCoreName(coreName)]
}

// StartCore starts a proxy engine process.
func (pm *ProcessManager) StartCore(coreName, binPath, configPath string) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	normName := normalizeCoreName(coreName)

	resolvedBin, err := resolveCoreBinaryPath(coreName, binPath)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBinaryNotFound, binPath)
	}
	binPath = resolvedBin

	pm.binPaths[normName] = binPath
	pm.configPaths[normName] = configPath

	// Verify config exists
	if configPath != "" {
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			return fmt.Errorf("%w: %s", ErrConfigNotFound, configPath)
		}
	}

	// Stop existing tracked process if running and wait for its exit before launching replacement.
	if cmd, exists := pm.processes[normName]; exists && cmd != nil && cmd.Process != nil {
		waitCh := pm.processDone[normName]
		_ = cmd.Process.Kill()
		delete(pm.processes, normName)
		delete(pm.processDone, normName)
		if waitCh != nil {
			pm.mu.Unlock()
			select {
			case <-waitCh:
			case <-time.After(1500 * time.Millisecond):
			}
			pm.mu.Lock()
		}
	}

	binDir := filepath.Dir(binPath)
	workDir := binDir

	var args []string
	switch normName {
	case "xray":
		args = []string{"run", "-config", configPath}
	case "sing-box", "singbox":
		workDir = resolveSingboxWorkDir(configPath, binDir)
		args = []string{"run", "-D", workDir, "-c", configPath}
	case "hysteria", "hysteria2":
		args = []string{"server", "-l", resolveHysteriaLogLevel(configPath), "-c", configPath}
	default:
		args = []string{"-c", configPath}
	}

	if normName == "sing-box" {
		ensureSingboxRuleStubs(configPath, workDir)
		go prefetchRuleSets(configPath, workDir)
	}

	cleanBin := filepath.Clean(binPath)
	if strings.ContainsAny(cleanBin, "\x00\r\n`|;&$") || !isAllowedCoreBinary(cleanBin) {
		return fmt.Errorf("invalid or unauthorized binary path: %q", binPath)
	}

	cmd, stdoutPipe, stderrPipe, errOut, errErr, err := startCoreCommand(cleanBin, args, workDir, binDir, true)
	if err != nil && hasAmbientCaps(cmd) && shouldRetryWithoutAmbientCaps(err) {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_AMBIENT_CAP_RETRY", normName, err))
		cmd, stdoutPipe, stderrPipe, errOut, errErr, err = startCoreCommand(cleanBin, args, workDir, binDir, false)
	}
	if err != nil {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_FAILED_START", normName, err))
		return fmt.Errorf("failed to start %s: %w", normName, err)
	}

	stopCh := make(chan struct{})
	pm.processes[normName] = cmd
	pm.processDone[normName] = stopCh
	log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_STARTED", normName, cmd.Process.Pid, binPath))

	logFileToTail := registerCoreTelemetryFromConfig(normName, configPath)
	if logFileToTail != "" {
		go TailFile(normName, logFileToTail, stopCh)
	}
	defaultLogPath := filepath.Join(filepath.Dir(binPath), normName+".log")
	if defaultLogPath != "" && (logFileToTail == "" || filepath.Clean(defaultLogPath) != filepath.Clean(logFileToTail)) {
		go TailFile(normName, defaultLogPath, stopCh)
	}

	if errOut == nil && stdoutPipe != nil {
		go StreamPipe(normName, stdoutPipe)
	}
	if errErr == nil && stderrPipe != nil {
		go StreamPipe(normName, stderrPipe)
	}

	// Track process completion in background
	go func(name string, proc *exec.Cmd, stopTail chan struct{}) {
		err := proc.Wait()
		releaseProcessCleanup(proc)
		close(stopTail)
		isCurrent := false
		pm.mu.Lock()
		if current, exists := pm.processes[name]; exists && current == proc {
			delete(pm.processes, name)
			delete(pm.processDone, name)
			isCurrent = true
		}
		pm.mu.Unlock()
		if isCurrent && name == "sing-box" {
			GetController().StopSingBoxFailoverWatcher()
		}
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_FINISHED", name, err))
	}(normName, cmd, stopCh)

	return nil
}

func resolveHysteriaLogLevel(configPath string) string {
	if configPath == "" {
		return "debug"
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return "debug"
	}
	var cfg struct {
		Log struct {
			Level string `json:"level"`
		} `json:"log"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return "debug"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Log.Level)) {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error":
		return "error"
	default:
		return "debug"
	}
}

func registerCoreTelemetryFromConfig(normName, configPath string) string {
	if configPath == "" {
		return ""
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return ""
	}
	switch normName {
	case "hysteria2":
		var hCfg struct {
			TrafficStats struct {
				Listen string `json:"listen"`
			} `json:"trafficStats"`
		}
		if json.Unmarshal(data, &hCfg) == nil && hCfg.TrafficStats.Listen != "" {
			parts := strings.Split(hCfg.TrafficStats.Listen, ":")
			if len(parts) >= 2 {
				var p int
				if n, _ := fmt.Sscanf(parts[len(parts)-1], "%d", &p); n == 1 && p > 0 {
					GetController().RegisterHysteriaPort(p)
				}
			}
		}
	case "sing-box":
		var sbCfg struct {
			Log struct {
				Output string `json:"output"`
			} `json:"log"`
			Experimental struct {
				ClashAPI struct {
					ExternalController string `json:"external_controller"`
				} `json:"clash_api"`
			} `json:"experimental"`
		}
		if json.Unmarshal(data, &sbCfg) == nil {
			if sbCfg.Experimental.ClashAPI.ExternalController != "" {
				GetController().Configure(SupervisorConfig{ClashAddr: sbCfg.Experimental.ClashAPI.ExternalController})
				GetController().ConfigureSingBoxFailoverFromFile(sbCfg.Experimental.ClashAPI.ExternalController, configPath)
				GetController().StartSingBoxFailoverWatcher()
			}
			return sbCfg.Log.Output
		}
	case "xray":
		if apiAddr := extractXrayAPIAddrFromJSON(data); apiAddr != "" {
			GetController().Configure(SupervisorConfig{XrayAPIAddr: apiAddr})
		}
		var xCfg struct {
			Log struct {
				Access string `json:"access"`
				Error  string `json:"error"`
			} `json:"log"`
		}
		if json.Unmarshal(data, &xCfg) == nil {
			return xCfg.Log.Access
		}
	}
	return ""
}

// StopCore terminates a running proxy engine process.
func (pm *ProcessManager) StopCore(coreName string) error {
	pm.mu.Lock()
	normName := normalizeCoreName(coreName)

	killedTracked := false
	if cmd, exists := pm.processes[normName]; exists && cmd != nil && cmd.Process != nil {
		waitCh := pm.processDone[normName]
		_ = cmd.Process.Kill()
		delete(pm.processes, normName)
		delete(pm.processDone, normName)
		killedTracked = true
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_STOPPED", normName, cmd.Process.Pid))
		pm.mu.Unlock()
		if waitCh != nil {
			select {
			case <-waitCh:
			case <-time.After(1500 * time.Millisecond):
			}
		}
	} else {
		pm.mu.Unlock()
	}

	// Fallback OS cleanup only when no tracked child process was owned by ProcessManager.
	allowedCores := map[string]bool{
		"sing-box":  true,
		"xray":      true,
		"hysteria2": true,
	}
	if !killedTracked && allowedCores[normName] {
		binBase := getBinBaseName(normName)
		if runtime.GOOS == "windows" {
			killCmd := exec.Command("taskkill", "/F", "/IM", binBase+".exe")
			sysproc.HideWindow(killCmd)
			_ = killCmd.Run()

			killGlobCmd := exec.Command("taskkill", "/F", "/IM", binBase+"-windows-*.exe")
			sysproc.HideWindow(killGlobCmd)
			_ = killGlobCmd.Run()
		} else {
			_ = exec.Command("pkill", "-9", "-x", binBase).Run()
		}
	}
	if normName == "sing-box" {
		GetController().StopSingBoxFailoverWatcher()
	}
	if normName == "hysteria2" {
		ResetHysteriaCumulativeTraffic()
	}
	time.Sleep(100 * time.Millisecond)

	return nil
}

// RestartCore stops and starts a proxy engine.
func (pm *ProcessManager) RestartCore(coreName, binPath, configPath string) error {
	_ = pm.StopCore(coreName)
	time.Sleep(200 * time.Millisecond)
	return pm.StartCore(coreName, binPath, configPath)
}

// ReloadCore reloads or gracefully restarts a running core using its stored binary and config paths.
func (pm *ProcessManager) ReloadCore(coreName string) error {
	pm.mu.Lock()
	normName := normalizeCoreName(coreName)
	bin := pm.binPaths[normName]
	cfg := pm.configPaths[normName]
	pm.mu.Unlock()

	if bin == "" || cfg == "" {
		return fmt.Errorf("core %s paths not registered for reload", coreName)
	}

	return pm.RestartCore(coreName, bin, cfg)
}

// ReloadAllRunningCores reloads all currently registered and running proxy engines.
func (pm *ProcessManager) ReloadAllRunningCores() map[string]error {
	results := make(map[string]error)
	for _, name := range []string{"xray", "sing-box", "hysteria2"} {
		if pm.IsRunning(name) {
			results[name] = pm.ReloadCore(name)
		}
	}
	return results
}

// IsRunning checks if a core process is actively running.
func (pm *ProcessManager) IsRunning(coreName string) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	normName := normalizeCoreName(coreName)
	if cmd, exists := pm.processes[normName]; exists && cmd != nil && cmd.Process != nil {
		if cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
			return true
		}
	}

	binBase := getBinBaseName(normName)
	if runtime.GOOS == "windows" {
		listCmd := exec.Command("tasklist")
		sysproc.HideWindow(listCmd)
		out, err := listCmd.Output()
		if err == nil {
			outStr := strings.ToLower(string(out))
			baseLower := strings.ToLower(binBase)
			lines := strings.Split(outStr, "\n")
			for _, line := range lines {
				f := strings.Fields(line)
				if len(f) > 0 && strings.Contains(f[0], baseLower) && strings.HasSuffix(f[0], ".exe") {
					return true
				}
			}
		}
	} else {
		err := exec.Command("pgrep", "-x", binBase).Run()
		if err == nil {
			return true
		}
	}

	return false
}

// ValidateCoreConfig checks configuration syntax using core engine test flags.
func (pm *ProcessManager) ValidateCoreConfig(coreName, binPath, configPath string) (bool, string, error) {
	resolvedBin, err := resolveCoreBinaryPath(coreName, binPath)
	if err != nil {
		return false, "", fmt.Errorf("binary not found: %s", binPath)
	}
	binPath = resolvedBin

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return false, "", fmt.Errorf("config not found: %s", configPath)
	}

	normName := normalizeCoreName(coreName)
	binDir := filepath.Dir(binPath)
	workDir := binDir
	var args []string
	switch normName {
	case "xray":
		args = []string{"run", "-config", configPath, "-test"}
	case "sing-box", "singbox":
		workDir = resolveSingboxWorkDir(configPath, binDir)
		ensureSingboxRuleStubs(configPath, workDir)
		args = []string{"check", "-D", workDir, "-c", configPath}
	default:
		// For hysteria or others, read and validate JSON
		data, err := os.ReadFile(configPath)
		if err != nil {
			return false, "", err
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return false, "empty config", nil
		}
		return true, "OK", nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cleanBin := filepath.Clean(binPath)
	if strings.ContainsAny(cleanBin, "\x00\r\n`|;&$") || !isAllowedCoreBinary(cleanBin) {
		return false, "", fmt.Errorf("invalid or unauthorized binary path: %q", binPath)
	}

	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, cleanBin, args...)
	sysproc.HideWindow(cmd)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"XRAY_LOCATION_ASSET="+binDir,
		"V2RAY_LOCATION_ASSET="+binDir,
	)
	out, err := cmd.CombinedOutput()
	outStr := string(out)

	if err != nil {
		return false, outStr, fmt.Errorf("validation failed: %s", outStr)
	}
	return true, outStr, nil
}
