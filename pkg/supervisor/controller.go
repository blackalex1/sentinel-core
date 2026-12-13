package supervisor

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// SupervisorConfig configures runtime API endpoints, log paths, and optional panel locale settings.
type SupervisorConfig struct {
	ClashAddr     string            `json:"clashAddr"`
	ClashSecret   string            `json:"clashSecret,omitempty"`
	XrayAPIAddr   string            `json:"xrayApiAddr"`
	HysteriaPorts []int             `json:"hysteriaPorts"`
	LogPaths      map[string]string `json:"logPaths"`
	Language      string            `json:"language,omitempty"`
	LocalesDir    string            `json:"localesDir,omitempty"`
}

// Controller manages core processes, telemetry, and operations
type Controller struct {
	mu                  sync.RWMutex
	startTime           time.Time
	clashAPIAddr        string
	clashAddrExplicit   bool
	clashSecret         string
	clashSecretExplicit bool
	xrayAPIAddr         string
	xrayAddrExplicit    bool
	hysteriaPorts       []int
	logPaths            map[string]string
	failover            *SingBoxFailoverController
	trafficDeltaMu      sync.Mutex
	lastTrafficBaseline map[string][2]int64
}

var (
	defaultController *Controller
	once              sync.Once
)

// GetController returns the singleton supervisor Controller
func GetController() *Controller {
	once.Do(func() {
		defaultController = &Controller{
			startTime:     time.Now(),
			clashAPIAddr:  "127.0.0.1:9090",
			xrayAPIAddr:   "127.0.0.1:10085",
			hysteriaPorts: []int{10100, 10101, 10102},
			logPaths:      make(map[string]string),
		}
	})
	return defaultController
}

// RegisterHysteriaPort adds a new Hysteria 2 admin port to monitor
func (c *Controller) RegisterHysteriaPort(port int) {
	if port <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.hysteriaPorts {
		if p == port {
			return
		}
	}
	c.hysteriaPorts = append(c.hysteriaPorts, port)
}

// Configure sets API endpoints, Hysteria admin ports, log paths, and optional locale overrides.
func (c *Controller) Configure(cfg SupervisorConfig) {
	if localesDir := strings.TrimSpace(cfg.LocalesDir); localesDir != "" {
		_ = i18n.LoadLocalesDir(localesDir)
	}
	if lang := strings.TrimSpace(cfg.Language); lang != "" {
		i18n.SetLocale(i18n.Locale(lang))
	}

	c.mu.Lock()
	if clashAddr := strings.TrimSpace(cfg.ClashAddr); clashAddr != "" {
		c.clashAPIAddr = clashAddr
		c.clashAddrExplicit = true
	}
	if clashSecret := strings.TrimSpace(cfg.ClashSecret); clashSecret != "" {
		c.clashSecret = clashSecret
		c.clashSecretExplicit = true
	}
	if xrayAddr := strings.TrimSpace(cfg.XrayAPIAddr); xrayAddr != "" {
		c.xrayAPIAddr = xrayAddr
		c.xrayAddrExplicit = true
	}
	if len(cfg.HysteriaPorts) > 0 {
		c.hysteriaPorts = cfg.HysteriaPorts
	}
	for k, v := range cfg.LogPaths {
		c.logPaths[k] = v
	}
	fc := c.failover
	c.mu.Unlock()

	if fc != nil && strings.TrimSpace(cfg.ClashSecret) != "" {
		fc.SetClashSecret(strings.TrimSpace(cfg.ClashSecret))
	}
}

func configSearchDirs() []string {
	var dirs []string
	if envBin := strings.TrimSpace(os.Getenv("SENTINEL_BIN_DIR")); envBin != "" {
		dirs = append(dirs, envBin)
	}
	return append(dirs,
		".", "bin", "config", "../bin", "../config",
		"backend/bin", "../backend/bin", "../../backend/bin",
		"/opt/sentinel/backend/bin", "/app/backend/bin", "/var/lib/sentinel/bin",
	)
}

func (c *Controller) getActiveHysteriaPorts() []int {
	c.mu.RLock()
	ports := make([]int, len(c.hysteriaPorts))
	copy(ports, c.hysteriaPorts)
	c.mu.RUnlock()

	portSet := make(map[int]bool)
	for _, p := range ports {
		if p > 0 {
			portSet[p] = true
		}
	}

	// Also scan for hysteria_*.json config files in common locations
	for _, dir := range configSearchDirs() {
		matches, err := filepath.Glob(filepath.Join(dir, "hysteria*.json"))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if data, err := os.ReadFile(m); err == nil {
				var cfg struct {
					TrafficStats struct {
						Listen string `json:"listen"`
					} `json:"trafficStats"`
				}
				if err := json.Unmarshal(data, &cfg); err == nil && cfg.TrafficStats.Listen != "" {
					parts := strings.Split(cfg.TrafficStats.Listen, ":")
					if len(parts) >= 2 {
						var p int
						if n, _ := fmt.Sscanf(parts[len(parts)-1], "%d", &p); n == 1 && p > 0 {
							portSet[p] = true
						}
					}
				}
			}
		}
	}

	var result []int
	for p := range portSet {
		result = append(result, p)
	}
	return result
}

func normalizeClashAddrHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}

func readClashSettingsFromConfigs() (string, string) {
	var foundAddr, foundSecret string
	for _, dir := range configSearchDirs() {
		matches, err := filepath.Glob(filepath.Join(dir, "singbox*.json"))
		if err != nil {
			continue
		}
		for _, m := range matches {
			data, err := os.ReadFile(m)
			if err != nil {
				continue
			}
			var cfg struct {
				Experimental struct {
					ClashAPI struct {
						ExternalController string `json:"external_controller"`
						Secret             string `json:"secret"`
					} `json:"clash_api"`
				} `json:"experimental"`
			}
			if err := json.Unmarshal(data, &cfg); err != nil {
				continue
			}
			if foundAddr == "" && cfg.Experimental.ClashAPI.ExternalController != "" {
				foundAddr = normalizeClashAddrHost(cfg.Experimental.ClashAPI.ExternalController)
			}
			if foundSecret == "" && cfg.Experimental.ClashAPI.Secret != "" {
				foundSecret = strings.TrimSpace(cfg.Experimental.ClashAPI.Secret)
			}
			if foundAddr != "" {
				return foundAddr, foundSecret
			}
		}
	}
	return foundAddr, foundSecret
}

func (c *Controller) getActiveClashAddrAndSecret() (string, string) {
	c.mu.RLock()
	clashAddr := c.clashAPIAddr
	addrExplicit := c.clashAddrExplicit
	clashSecret := c.clashSecret
	secretExplicit := c.clashSecretExplicit
	c.mu.RUnlock()

	if addrExplicit && strings.TrimSpace(clashAddr) != "" {
		if secretExplicit {
			return normalizeClashAddrHost(clashAddr), clashSecret
		}
		_, diskSecret := readClashSettingsFromConfigs()
		return normalizeClashAddrHost(clashAddr), firstNonEmpty(clashSecret, diskSecret)
	}

	diskAddr, diskSecret := readClashSettingsFromConfigs()
	if diskAddr != "" {
		return diskAddr, firstNonEmpty(clashSecret, diskSecret)
	}
	if clashAddr != "" {
		return normalizeClashAddrHost(clashAddr), firstNonEmpty(clashSecret, diskSecret)
	}
	return "127.0.0.1:9090", firstNonEmpty(clashSecret, diskSecret)
}

func (c *Controller) getActiveClashAddr() string {
	addr, _ := c.getActiveClashAddrAndSecret()
	return addr
}

func (c *Controller) getActiveClashSecret() string {
	_, secret := c.getActiveClashAddrAndSecret()
	return secret
}

func extractXrayAPIAddrFromJSON(data []byte) string {
	var cfg struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Listen   string `json:"listen"`
			Port     int    `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ""
	}
	for _, ib := range cfg.Inbounds {
		if strings.EqualFold(ib.Tag, "api") && ib.Port > 0 && ib.Port <= 65535 {
			host := strings.TrimSpace(ib.Listen)
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			return fmt.Sprintf("%s:%d", strings.Trim(host, "[]"), ib.Port)
		}
	}
	return ""
}

func (c *Controller) getActiveXrayAddr() string {
	c.mu.RLock()
	xrayAddr := c.xrayAPIAddr
	explicit := c.xrayAddrExplicit
	c.mu.RUnlock()

	if explicit && strings.TrimSpace(xrayAddr) != "" {
		return normalizeClashAddrHost(xrayAddr)
	}

	for _, dir := range configSearchDirs() {
		matches, err := filepath.Glob(filepath.Join(dir, "xray*.json"))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if data, err := os.ReadFile(m); err == nil {
				if addr := extractXrayAPIAddrFromJSON(data); addr != "" {
					return addr
				}
			}
		}
	}

	if strings.TrimSpace(xrayAddr) != "" {
		return normalizeClashAddrHost(xrayAddr)
	}
	return "127.0.0.1:10085"
}

// GetStatus returns the operational status of all core engines
func (c *Controller) GetStatus() map[string]CoreStatus {
	clashAddr, clashSecret := c.getActiveClashAddrAndSecret()

	status := make(map[string]CoreStatus)
	pm := GetProcessManager()

	// Check Sing-box
	sbRunning := pm.IsRunning("sing-box")
	if !sbRunning {
		sbRunning = CheckSingBoxStatusWithSecret(clashAddr, clashSecret)
	}
	status["sing-box"] = CoreStatus{
		Name:    "sing-box",
		Running: sbRunning,
	}

	// Check Hysteria 2
	hyRunning := pm.IsRunning("hysteria2")
	hyPorts := c.getActiveHysteriaPorts()
	if !hyRunning {
		for _, port := range hyPorts {
			if resp, err := localHTTPClient.Get(fmt.Sprintf("http://127.0.0.1:%d/traffic", port)); err == nil {
				_ = resp.Body.Close()
				hyRunning = true
				break
			}
		}
	}
	status["hysteria2"] = CoreStatus{
		Name:    "hysteria2",
		Running: hyRunning,
	}

	// Check Xray
	xrayRunning := pm.IsRunning("xray")
	status["xray"] = CoreStatus{
		Name:    "xray",
		Running: xrayRunning,
	}

	return status
}

// GetUnifiedTraffic collects and aggregates traffic from all active engines
func (c *Controller) GetUnifiedTraffic() (map[string]ClientTraffic, error) {
	clashAddr, clashSecret := c.getActiveClashAddrAndSecret()
	hyPorts := c.getActiveHysteriaPorts()

	aggregated := make(map[string]ClientTraffic)

	// 1. Sing-box
	if sbTraffic, err := FetchSingBoxTrafficWithSecret(clashAddr, clashSecret); err == nil {
		for email, t := range sbTraffic {
			aggregated[email] = t
		}
	}

	// 2. Hysteria 2 (iterate all ports)
	for _, port := range hyPorts {
		if hyTraffic, err := FetchHysteriaTraffic(port); err == nil {
			for email, t := range hyTraffic {
				entry := aggregated[email]
				entry.Email = email
				entry.UpBytes += t.UpBytes
				entry.DownBytes += t.DownBytes
				entry.Connections += t.Connections
				if t.Online {
					entry.Online = true
				}
				for _, ip := range t.ActiveIPs {
					if !containsString(entry.ActiveIPs, ip) {
						entry.ActiveIPs = append(entry.ActiveIPs, ip)
					}
				}
				aggregated[email] = entry
			}
		}
	}

	// 3. Xray
	xrayAddr := c.getActiveXrayAddr()
	if xrTraffic, err := FetchXrayTraffic(xrayAddr); err == nil {
		for email, t := range xrTraffic {
			entry := aggregated[email]
			entry.Email = email
			entry.UpBytes += t.UpBytes
			entry.DownBytes += t.DownBytes
			entry.Connections += t.Connections
			if t.Online {
				entry.Online = true
			}
			for _, ip := range t.ActiveIPs {
				if !containsString(entry.ActiveIPs, ip) {
					entry.ActiveIPs = append(entry.ActiveIPs, ip)
				}
			}
			aggregated[email] = entry
		}
	}

	return aggregated, nil
}

// KickClient terminates sessions for a given client email across all cores
func (c *Controller) KickClient(email string) error {
	clashAddr, clashSecret := c.getActiveClashAddrAndSecret()
	xrayAddr := c.getActiveXrayAddr()

	hyPorts := c.getActiveHysteriaPorts()

	var wg sync.WaitGroup

	// 1. Kick from Sing-box (concurrent)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = CloseSingBoxConnectionsWithSecret(clashAddr, clashSecret, email)
	}()

	// 2. Kick from Hysteria 2 instances (concurrent)
	for _, port := range hyPorts {
		p := port
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = KickHysteriaClient(p, email)
		}()
	}

	// 3. Kick from Xray-core (concurrent)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = KickXrayClient(xrayAddr, nil, email)
	}()

	wg.Wait()
	if email == "" {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_DROPPED_ALL"))
	} else {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_DROPPED_USER", email))
	}
	return nil
}

// GetLogs reads lines from in-memory buffer or log path of the specified core
func (c *Controller) GetLogs(coreName string, lines int) ([]string, error) {
	inMem := GetProcessManager().GetInMemoryLogs(coreName, lines)
	if len(inMem) > 0 {
		return inMem, nil
	}

	c.mu.RLock()
	path, ok := c.logPaths[coreName]
	c.mu.RUnlock()

	if !ok || path == "" {
		return []string{}, nil
	}

	return ReadCoreLogs(path, lines)
}

// RealtimeTrafficStats holds instantaneous speed (B/s), total volume, and active connection count
type RealtimeTrafficStats struct {
	UploadSpeed   int64 `json:"uploadSpeed"`   // Bytes per second
	DownloadSpeed int64 `json:"downloadSpeed"` // Bytes per second
	UploadTotal   int64 `json:"uploadTotal"`   // Cumulative bytes
	DownloadTotal int64 `json:"downloadTotal"` // Cumulative bytes
	Connections   int   `json:"connections"`
}

var (
	rtMu         sync.Mutex
	lastDownTot  int64
	lastUpTot    int64
	lastSampleAt time.Time
)

// ResetRealtimeTraffic clears in-memory delta counters
func ResetRealtimeTraffic() {
	rtMu.Lock()
	defer rtMu.Unlock()
	lastDownTot = 0
	lastUpTot = 0
	lastSampleAt = time.Time{}
}

// GetRealtimeTraffic queries core endpoints and calculates instantaneous speed and cumulative volume
func (c *Controller) GetRealtimeTraffic(clashAddr string) RealtimeTrafficStats {
	activeAddr, clashSecret := c.getActiveClashAddrAndSecret()
	if clashAddr == "" {
		clashAddr = activeAddr
	}
	if clashAddr == "" {
		clashAddr = "127.0.0.1:9090"
	}

	stats := RealtimeTrafficStats{}

	reqURL := fmt.Sprintf("http://%s/connections", clashAddr)
	resp, err := clashHTTPRequest(localHTTPClient, http.MethodGet, reqURL, clashSecret, nil, nil)
	if err == nil {
		defer closeQuietly(resp.Body)
		if resp.StatusCode == 200 {
		var data struct {
			DownloadTotal int64 `json:"downloadTotal"`
			UploadTotal   int64 `json:"uploadTotal"`
			Connections   []any `json:"connections"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&data); err == nil {
			stats.DownloadTotal = data.DownloadTotal
			stats.UploadTotal = data.UploadTotal
			stats.Connections = len(data.Connections)

			rtMu.Lock()
			now := time.Now()
			if !lastSampleAt.IsZero() {
				deltaSec := now.Sub(lastSampleAt).Seconds()
				if deltaSec > 0.1 {
					downDelta := data.DownloadTotal - lastDownTot
					upDelta := data.UploadTotal - lastUpTot
					if downDelta >= 0 {
						stats.DownloadSpeed = int64(float64(downDelta) / deltaSec)
					}
					if upDelta >= 0 {
						stats.UploadSpeed = int64(float64(upDelta) / deltaSec)
					}
				}
			}
			lastDownTot = data.DownloadTotal
			lastUpTot = data.UploadTotal
			lastSampleAt = now
			rtMu.Unlock()
		}
	}
	}

	return stats
}

func closeQuietly(c io.Closer) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_SUPERVISOR_CLOSE_ERR", err))
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
