package security

import (
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/security/detector"
)

// UnifiedSecurityEngine provides cross-platform threat detection and port shielding.
type UnifiedSecurityEngine struct {
	mu               sync.RWMutex
	profiles         map[string]*entitySecurityProfile
	bannedEntities   map[string]*BannedEntity
	pcapActiveUntil  time.Time
	pcapActiveReason string
	pcapActiveFile   string
	singboxParser    *detector.SingboxParser
	decayTicker      *time.Ticker
	stopChan         chan struct{}
	stopOnce         sync.Once
	policy           SecurityPolicyConfig
}

var (
	defaultUnifiedEngine *UnifiedSecurityEngine
	unifiedEngineOnce    sync.Once
)

// GetDefaultSecurityEngine returns the global singleton unified security engine.
func GetDefaultSecurityEngine() *UnifiedSecurityEngine {
	unifiedEngineOnce.Do(func() {
		defaultUnifiedEngine = NewUnifiedSecurityEngine(3 * time.Minute)
	})
	return defaultUnifiedEngine
}

// NewUnifiedSecurityEngine creates a new cross-platform threat engine.
func NewUnifiedSecurityEngine(decayInterval time.Duration) *UnifiedSecurityEngine {
	if decayInterval <= 0 {
		decayInterval = 3 * time.Minute
	}

	engine := &UnifiedSecurityEngine{
		profiles:       make(map[string]*entitySecurityProfile),
		bannedEntities: make(map[string]*BannedEntity),
		singboxParser:  detector.NewSingboxParser(),
		decayTicker:    time.NewTicker(decayInterval),
		stopChan:       make(chan struct{}),
		policy:         DefaultSecurityPolicy(),
	}

	go engine.decayWorker()
	return engine
}

// ConfigurePolicy dynamically updates the engine's security and shielding policy.
func (e *UnifiedSecurityEngine) ConfigurePolicy(cfg SecurityPolicyConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if cfg.Mode == "" {
		cfg.Mode = ModeThresholdBlock
	}
	if cfg.BlockThreshold <= 0 {
		cfg.BlockThreshold = 3
	}
	if cfg.PcapThreshold <= 0 {
		cfg.PcapThreshold = 3
	}
	if cfg.PortScanThreshold <= 0 {
		cfg.PortScanThreshold = 5
	}
	if cfg.WindowSeconds <= 0 {
		cfg.WindowSeconds = 30
	}
	if cfg.PcapDirectory == "" {
		cfg.PcapDirectory = "data/pcaps"
	}
	if len(cfg.ProtectedPorts) == 0 {
		cfg.ProtectedPorts = []int{445, 135, 139, 3389, 22, 23, 5353}
	}
	e.policy = cfg
}

// GetPolicy returns the current active security policy.
func (e *UnifiedSecurityEngine) GetPolicy() SecurityPolicyConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

// SetPcapConfig configures automated PCAP packet recording.
func (e *UnifiedSecurityEngine) SetPcapConfig(dir string, threshold int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policy.PcapDirectory = dir
	if threshold > 0 {
		e.policy.PcapThreshold = threshold
	}
	e.policy.AutoPcapCapture = true
}
