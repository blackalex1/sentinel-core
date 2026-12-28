package rotator

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
	"github.com/blackalex1/sentinel-core/pkg/parser"
	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

const rotatorSlotName = "rotator"

// Manager coordinates failover proxy discovery, config generation, and supervised tunnel lifecycle.
type Manager struct {
	mu          sync.RWMutex
	proxyURL    string
	engine      string
	tier        string
	latencyMs   float64
	lastConfigs string
	httpClient  *http.Client
}

var defaultManager = &Manager{
	httpClient: &http.Client{Timeout: 4 * time.Second},
}

// GetManager returns the singleton rotator Manager instance.
func GetManager() *Manager {
	return defaultManager
}

// TestProxyAlive checks proxy reachability via diagnostics.BatchCheckProxies.
func (m *Manager) TestProxyAlive(proxyURL, targetHost string, targetPort int, timeout time.Duration) ProbeResult {
	host := strings.TrimSpace(targetHost)
	if host == "" {
		host = DefaultTargetHost
	}
	port := targetPort
	if port <= 0 {
		port = 443
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	results := diagnostics.BatchCheckProxies([]string{proxyURL}, host, port, true, timeout, 1)
	if len(results) > 0 && results[0].Success {
		return ProbeResult{
			Success:   true,
			ProxyURL:  proxyURL,
			LatencyMs: results[0].LatencyMs,
		}
	}
	errMsg := "proxy check failed"
	if len(results) > 0 && results[0].Error != "" {
		errMsg = results[0].Error
	}
	return ProbeResult{
		Success:   false,
		ProxyURL:  proxyURL,
		LatencyMs: 999999.0,
		Error:     errMsg,
	}
}

// StartFailoverJSON writes configJSON and launches an isolated supervised tunnel waiting for SOCKS5 readiness.
func (m *Manager) StartFailoverJSON(req StartRequest) StatusResult {
	port := req.Port
	if port <= 0 {
		port = 10818
	}
	targetHost := strings.TrimSpace(req.TargetHost)
	if targetHost == "" {
		targetHost = DefaultTargetHost
	}

	binPath, detectedEngine := supervisor.FindTunnelEngineBinary(req.BinDir)
	if binPath == "" {
		return StatusResult{Success: false, Error: "neither sing-box nor xray binary found"}
	}
	engine := strings.TrimSpace(req.EngineType)
	if detectedEngine != "" {
		engine = detectedEngine
	}
	if engine == "" {
		engine = "singbox"
	}

	workDir, err := resolveRotatorWorkDir(req, binPath, port)
	if err != nil {
		return StatusResult{Success: false, Error: err.Error()}
	}

	cfgPath := filepath.Join(workDir, fmt.Sprintf("%s_failover.json", engine))
	logPath := filepath.Join(workDir, fmt.Sprintf("%s_rotator.log", engine))
	if err := os.WriteFile(cfgPath, []byte(req.ConfigJSON), 0o644); err != nil {
		return StatusResult{Success: false, Error: err.Error()}
	}

	if err := supervisor.StartDetachedTunnel(rotatorSlotName, engine, binPath, cfgPath, logPath); err != nil {
		return StatusResult{Success: false, Error: err.Error()}
	}

	localProxy := fmt.Sprintf("socks5://127.0.0.1:%d", port)
	time.Sleep(1200 * time.Millisecond)

	for attempt := 0; attempt < 6; attempt++ {
		if !supervisor.IsDetachedTunnelRunning(rotatorSlotName) {
			return StatusResult{Success: false, Error: fmt.Sprintf("%s rotator exited early", engine)}
		}
		probe := m.TestProxyAlive(localProxy, targetHost, 443, 2000*time.Millisecond)
		if probe.Success {
			m.mu.Lock()
			m.proxyURL = localProxy
			m.engine = engine
			m.latencyMs = probe.LatencyMs
			m.lastConfigs = cfgPath
			m.mu.Unlock()
			return StatusResult{
				Success:   true,
				Running:   true,
				ProxyURL:  localProxy,
				Engine:    engine,
				Tier:      m.Status().Tier,
				LatencyMs: probe.LatencyMs,
			}
		}
		time.Sleep(400 * time.Millisecond)
	}

	_ = supervisor.StopDetachedTunnel(rotatorSlotName)
	return StatusResult{Success: false, Error: fmt.Sprintf("%s tunnel started on %d but failed probe to %s", engine, port, targetHost)}
}

func resolveRotatorWorkDir(req StartRequest, binPath string, port int) (string, error) {
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		// Isolate rotator cache.db/configs from binDir so live server cores never block bbolt on flock().
		if port <= 0 {
			port = 10818
		}
		workDir = filepath.Join(os.TempDir(), fmt.Sprintf("sentinel-rotator-%d", port))
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return "", err
	}
	return workDir, nil
}

// StartNode launches a local failover tunnel dedicated to req.NodeURI.
func (m *Manager) StartNode(req StartRequest) StatusResult {
	profiles, err := parser.ParseSubscription(req.NodeURI)
	if err != nil || len(profiles) == 0 {
		return StatusResult{Success: false, Error: "failed to parse node URI"}
	}
	res, err := buildFailoverConfig(profiles[:1], req.BinDir, req.Port, req.TargetHost)
	if err != nil {
		return StatusResult{Success: false, Error: err.Error()}
	}

	req.ConfigJSON = res.ConfigJSON
	req.EngineType = res.EngineType
	startRes := m.StartFailoverJSON(req)
	if startRes.Success && req.CacheFile != "" {
		_ = SaveCachedNodes(req.CacheFile, []string{req.NodeURI}, req.ExcludeProxyURI)
	}
	return startRes
}

type builtFailover struct {
	ConfigJSON string
	EngineType string
}

func buildFailoverConfig(profiles []*ast.ServerProfile, binDir string, port int, targetHost string) (builtFailover, error) {
	if port <= 0 {
		port = 10818
	}
	if strings.TrimSpace(targetHost) == "" {
		targetHost = DefaultTargetHost
	}
	_, detectedEngine := supervisor.FindTunnelEngineBinary(binDir)
	coreTarget := ast.CoreSingBox
	if detectedEngine == "xray" {
		coreTarget = ast.CoreXray
	}
	buildRes, err := builder.BuildFailoverClientConfig(profiles, coreTarget, port, port+1, "https://"+targetHost)
	if err != nil || buildRes == nil || strings.TrimSpace(buildRes.ConfigJSON) == "" {
		return builtFailover{}, fmt.Errorf("failed to build failover config: %v", err)
	}
	return builtFailover{ConfigJSON: buildRes.ConfigJSON, EngineType: detectedEngine}, nil
}

func (m *Manager) testAndActivateURIs(uris []string, tierName string, req StartRequest) StatusResult {
	maxCandidates := 60
	if tierName == "Tier 3" {
		maxCandidates = 150
	}
	seen := make(map[string]struct{})
	var candidates []string
	for _, u := range uris {
		clean := strings.TrimSpace(u)
		if !isAllowedFailoverURI(clean) {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		candidates = append(candidates, clean)
		if len(candidates) >= maxCandidates {
			break
		}
	}
	if len(candidates) == 0 {
		log.Printf("[rotator] %s: no valid proxy candidates", tierName)
		return StatusResult{Success: false, Error: "no valid proxy candidates"}
	}

	targetHost := strings.TrimSpace(req.TargetHost)
	if targetHost == "" {
		targetHost = DefaultTargetHost
	}
	log.Printf("[rotator] %s: probing %d candidates...", tierName, len(candidates))
	checked := diagnostics.BatchCheckProxies(candidates, targetHost, 443, true, 2500*time.Millisecond, 64)
	var working []diagnostics.ProxyBatchResult
	for _, r := range checked {
		if r.Success {
			working = append(working, r)
		}
	}
	if len(working) == 0 {
		log.Printf("[rotator] %s: 0/%d candidates reachable", tierName, len(candidates))
		return StatusResult{Success: false, Error: fmt.Sprintf("%s: 0/%d nodes alive", tierName, len(candidates))}
	}

	sort.Slice(working, func(i, j int) bool { return working[i].LatencyMs < working[j].LatencyMs })
	if len(working) > 10 {
		working = working[:10]
	}
	log.Printf("[rotator] %s: testing failover tunnel (%d nodes) -> %s...", tierName, len(working), targetHost)

	var parsedProfiles []*ast.ServerProfile
	var workingURIs []string
	for _, w := range working {
		profList, err := parser.ParseSubscription(w.ProxyURL)
		if err == nil && len(profList) > 0 {
			parsedProfiles = append(parsedProfiles, profList[0])
			workingURIs = append(workingURIs, w.ProxyURL)
		}
	}
	if len(parsedProfiles) == 0 {
		return StatusResult{Success: false, Error: "failed to parse working proxies"}
	}

	built, err := buildFailoverConfig(parsedProfiles, req.BinDir, req.Port, req.TargetHost)
	if err != nil {
		return StatusResult{Success: false, Error: err.Error()}
	}

	req.ConfigJSON = built.ConfigJSON
	req.EngineType = built.EngineType
	res := m.StartFailoverJSON(req)
	if res.Success {
		m.mu.Lock()
		m.tier = tierName
		m.mu.Unlock()
		res.Tier = tierName
		if req.CacheFile != "" {
			_ = SaveCachedNodes(req.CacheFile, workingURIs, req.ExcludeProxyURI)
		}
	} else {
		log.Printf("[rotator] %s: %s", tierName, res.Error)
	}
	return res
}

// FindAndStart executes the 3-tier + disk cache failover search and starts a managed tunnel.
func (m *Manager) FindAndStart(req StartRequest) StatusResult {
	if cached := LoadCachedNodes(req.CacheFile, req.ExcludeProxyURI); len(cached) > 0 {
		if res := m.testAndActivateURIs(cached, "Disk Cache", req); res.Success {
			return res
		}
	}
	tiers := []struct {
		name    string
		sources []string
	}{
		{"Tier 1", BlackListSources},
		{"Tier 2", WhiteListSources},
		{"Tier 3", Socks5FallbackSources},
	}
	if len(req.CustomSources) > 0 {
		tiers = []struct {
			name    string
			sources []string
		}{{"Custom", req.CustomSources}}
	}
	for _, tier := range tiers {
		log.Printf("[rotator] Fetching %s proxy lists (%d sources)...", tier.name, len(tier.sources))
		uris := FetchTierURIs(m.httpClient, tier.sources)
		if res := m.testAndActivateURIs(uris, tier.name, req); res.Success {
			return res
		}
	}
	return StatusResult{Success: false, Error: "no working failover proxies found across all tiers"}
}

// Stop terminates the managed rotator tunnel cleanly.
func (m *Manager) Stop() StatusResult {
	err := supervisor.StopDetachedTunnel(rotatorSlotName)
	m.mu.Lock()
	m.proxyURL = ""
	m.engine = ""
	m.latencyMs = 0
	m.mu.Unlock()
	if err != nil {
		return StatusResult{Success: false, Error: err.Error()}
	}
	return StatusResult{Success: true, Running: false}
}

// Status returns the live state of the managed rotator tunnel.
func (m *Manager) Status() StatusResult {
	running := supervisor.IsDetachedTunnelRunning(rotatorSlotName)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !running {
		return StatusResult{Success: true, Running: false}
	}
	return StatusResult{
		Success:   true,
		Running:   true,
		ProxyURL:  m.proxyURL,
		Engine:    m.engine,
		Tier:      m.tier,
		LatencyMs: m.latencyMs,
	}
}
