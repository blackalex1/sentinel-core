package security

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	ruleGeoTagRE    = regexp.MustCompile(`^(geoip|geosite):!?[a-zA-Z0-9_.-]+(?:[!@][a-zA-Z0-9_-]+)*$`)
	ruleExtGeoTagRE = regexp.MustCompile(`^ext:[a-zA-Z0-9][a-zA-Z0-9_.-]*:!?[a-zA-Z0-9_.-]+(?:[!@][a-zA-Z0-9_-]+)*$`)
	ruleDomainRE    = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
)

// PortAction defines the reaction when a connection to a sensitive port is detected.
type PortAction string

const (
	PortActionAlert PortAction = "alert"
	PortActionBlock PortAction = "block"
	PortActionKill  PortAction = "kill"
)

// SecurityConfig holds all configurable parameters for Sentinel-Core security subsystems.
type SecurityConfig struct {
	Enabled     bool              `json:"enabled"`
	PortGuard   PortGuardConfig   `json:"port_guard"`
	RateLimiter RateLimiterConfig `json:"rate_limiter"`
	KillSwitch  KillSwitchConfig  `json:"kill_switch"`
	Integrity   IntegrityConfig   `json:"integrity"`
	Filter      FilterConfig      `json:"filter"`
	Whitelist   WhitelistConfig   `json:"whitelist"`
}

// PortGuardConfig defines rules for protecting sensitive system/network ports.
type PortGuardConfig struct {
	Enabled           bool       `json:"enabled"`
	SensitivePorts    []int      `json:"sensitive_ports"`
	Action            PortAction `json:"action"`
	ScanThreshold     int        `json:"scan_threshold"`      // Max unique port probes before flagged as scan
	ScanWindowSeconds int        `json:"scan_window_seconds"` // Time window for scan detection
	AutoBanScanner    bool       `json:"auto_ban_scanner"`
}

// RateLimiterConfig defines token-bucket traffic and request rate limiting.
type RateLimiterConfig struct {
	Enabled                bool    `json:"enabled"`
	RequestsPerSecond      float64 `json:"requests_per_second"`
	Burst                  int     `json:"burst"`
	BanThresholdViolations int     `json:"ban_threshold_violations"`
	BanDurationSeconds     int     `json:"ban_duration_seconds"`
}

// KillSwitchConfig defines fail-safe network isolation and leak prevention.
type KillSwitchConfig struct {
	Enabled        bool     `json:"enabled"`
	BlockIPv6      bool     `json:"block_ipv6"`
	AllowLocalLAN  bool     `json:"allow_local_lan"`
	StrictDNS      bool     `json:"strict_dns"`
	AllowedSubnets []string `json:"allowed_subnets"`
}

// IntegrityConfig defines cryptographic validation and config sanitization.
type IntegrityConfig struct {
	SanitizeConfigs    bool `json:"sanitize_configs"`
	BlockCloudMetadata bool `json:"block_cloud_metadata"` // Blocks 169.254.169.254 AWS/GCP/Azure metadata
	VerifySignatures   bool `json:"verify_signatures"`
	ZeroizeOnDrop      bool `json:"zeroize_on_drop"` // Securely wipe keys from memory after use
}

// FilterConfig defines Threat Intelligence and domain/IP content filtering.
type FilterConfig struct {
	Enabled              bool     `json:"enabled"`
	BlockMalware         bool     `json:"block_malware"`
	BlockPhishing        bool     `json:"block_phishing"`
	BlockMiners          bool     `json:"block_miners"`
	BlockAds             bool     `json:"block_ads"`
	CustomBlockedDomains []string `json:"custom_blocked_domains"`
	CustomAllowedDomains []string `json:"custom_allowed_domains"`
	CustomBlockedIPs     []string `json:"custom_blocked_ips"`
}

// WhitelistConfig defines protected processes and IP ranges for self-protection.
type WhitelistConfig struct {
	Processes []string `json:"processes"`
	IPs       []string `json:"ips"`
}

// DefaultSecurityConfig returns production-ready secure default parameters.
func DefaultSecurityConfig() SecurityConfig {
	return SecurityConfig{
		Enabled: true,
		PortGuard: PortGuardConfig{
			Enabled: true,
			SensitivePorts: []int{
				22,    // SSH
				3389,  // RDP
				8006,  // Proxmox VE Web API
				5432,  // PostgreSQL
				3306,  // MySQL / MariaDB
				27017, // MongoDB
				6379,  // Redis
				2375,  // Docker daemon unencrypted
				2376,  // Docker daemon TLS
			},
			Action:            PortActionBlock,
			ScanThreshold:     5,
			ScanWindowSeconds: 10,
			AutoBanScanner:    true,
		},
		RateLimiter: RateLimiterConfig{
			Enabled:                true,
			RequestsPerSecond:      50.0,
			Burst:                  100,
			BanThresholdViolations: 20,
			BanDurationSeconds:     300, // 5 minutes
		},
		KillSwitch: KillSwitchConfig{
			Enabled:       true,
			BlockIPv6:     true,
			AllowLocalLAN: true,
			StrictDNS:     true,
			AllowedSubnets: []string{
				"10.0.0.0/8",
				"172.16.0.0/12",
				"192.168.0.0/16",
				"127.0.0.0/8",
			},
		},
		Integrity: IntegrityConfig{
			SanitizeConfigs:    true,
			BlockCloudMetadata: true,
			VerifySignatures:   false,
			ZeroizeOnDrop:      true,
		},
		Filter: FilterConfig{
			Enabled:              true,
			BlockMalware:         true,
			BlockPhishing:        true,
			BlockMiners:          true,
			BlockAds:             false,
			CustomBlockedDomains: make([]string, 0),
			CustomAllowedDomains: make([]string, 0),
			CustomBlockedIPs:     make([]string, 0),
		},
		Whitelist: WhitelistConfig{
			Processes: []string{
				"sentinel-core",
				"sentinel-core.exe",
				"sing-box",
				"sing-box.exe",
				"xray",
				"xray.exe",
				"hysteria",
				"hysteria.exe",
				"ansible",
				"ansible-playbook",
				"pveproxy",
				"sshd",
				"dockerd",
			},
			IPs: []string{
				"127.0.0.1",
				"::1",
			},
		},
	}
}

// Validate ensures that all provided configuration values are valid.
func (c *SecurityConfig) Validate() error {
	if c.RateLimiter.RequestsPerSecond <= 0 {
		return fmt.Errorf("rate_limiter.requests_per_second must be > 0, got %f", c.RateLimiter.RequestsPerSecond)
	}
	if c.RateLimiter.Burst <= 0 {
		return fmt.Errorf("rate_limiter.burst must be > 0, got %d", c.RateLimiter.Burst)
	}
	if c.PortGuard.ScanThreshold <= 0 {
		return fmt.Errorf("port_guard.scan_threshold must be > 0, got %d", c.PortGuard.ScanThreshold)
	}
	switch c.PortGuard.Action {
	case PortActionAlert, PortActionBlock, PortActionKill:
	case "":
		c.PortGuard.Action = PortActionBlock
	default:
		return fmt.Errorf("invalid port_guard.action: %s (must be alert, block, or kill)", c.PortGuard.Action)
	}
	return nil
}

// ToJSON serializes the config to a formatted JSON string.
func (c *SecurityConfig) ToJSON() (string, error) {
	bytes, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// FromJSON parses a JSON string into the SecurityConfig, filling missing fields with defaults.
func FromJSON(jsonStr string) (*SecurityConfig, error) {
	cfg := DefaultSecurityConfig()
	if strings.TrimSpace(jsonStr) == "" {
		return &cfg, nil
	}
	if err := json.Unmarshal([]byte(jsonStr), &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse security config JSON: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateRuleOrConfig validates either a full JSON SecurityConfig or a single domain/IP/CIDR/geosite rule matcher.
func ValidateRuleOrConfig(raw string) (bool, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, "Rule cannot be empty"
	}
	if strings.HasPrefix(trimmed, "{") {
		if _, err := FromJSON(trimmed); err != nil {
			return false, "Invalid security configuration syntax"
		}
		return true, "Valid configuration"
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false, "Invalid domain, IP or geosite format"
	}
	if !strings.Contains(trimmed, "..") && (ruleGeoTagRE.MatchString(trimmed) || ruleExtGeoTagRE.MatchString(trimmed)) {
		return true, "Rule syntax valid"
	}
	for _, rxPrefix := range []string{"regexp:", "regex:"} {
		if strings.HasPrefix(trimmed, rxPrefix) {
			pattern := strings.TrimPrefix(trimmed, rxPrefix)
			if pattern == "" {
				return false, "Invalid domain, IP or geosite format"
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return false, "Invalid regexp pattern"
			}
			return true, "Rule syntax valid"
		}
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			if net.ParseIP(host) != nil || ruleDomainRE.MatchString(host) {
				return true, "Rule syntax valid"
			}
		}
		return false, "Invalid domain, IP or geosite format"
	}
	if strings.Contains(trimmed, "/") {
		if _, _, err := net.ParseCIDR(trimmed); err == nil {
			return true, "Rule syntax valid"
		}
		return false, "Invalid CIDR format"
	}
	if net.ParseIP(strings.Trim(trimmed, "[]")) != nil {
		return true, "Rule syntax valid"
	}
	cleanDomain := trimmed
	for _, prefix := range []string{"domain:", "full:", "keyword:"} {
		if strings.HasPrefix(cleanDomain, prefix) {
			cleanDomain = strings.TrimPrefix(cleanDomain, prefix)
			break
		}
	}
	cleanDomain = strings.TrimPrefix(cleanDomain, "*.")
	cleanDomain = strings.TrimPrefix(cleanDomain, ".")
	if cleanDomain == "" || !ruleDomainRE.MatchString(cleanDomain) {
		return false, "Invalid domain, IP or geosite format"
	}
	return true, "Rule syntax valid"
}
