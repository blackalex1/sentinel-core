package ast

import "strings"

// RouteAction defines the outcome of matching a routing rule
type RouteAction string

const (
	ActionProxy  RouteAction = "proxy"
	ActionDirect RouteAction = "direct"
	ActionBlock  RouteAction = "block"
)

// RoutingRule defines a single traffic-routing matcher
type RoutingRule struct {
	Action      RouteAction `json:"action"`                // proxy, direct, block
	OutboundTag string      `json:"outboundTag,omitempty"`
	Enable      *bool       `json:"enable,omitempty"`
	Enabled     *bool       `json:"enabled,omitempty"` // alias for enable

	// Matchers
	Domains          []string `json:"domains,omitempty"`          // e.g. ["domain:google.com", "geosite:category-ads-all"]
	IPs              []string `json:"ips,omitempty"`              // e.g. ["geoip:private", "geoip:ru", "192.168.0.0/16"]
	Ports            []string `json:"ports,omitempty"`            // e.g. ["80", "443", "1000-2000"]
	Protocols        []string `json:"protocols,omitempty"`        // "bittorrent", "quic", "tcp", "udp"
	NetworkProtocols []string `json:"networkProtocols,omitempty"` // alias
	Users            []string `json:"users,omitempty"`            // Client emails or user IDs
	PackageUIDs      []string `json:"packageUids,omitempty"`      // Android user UIDs
	ProcessNames     []string `json:"processNames,omitempty"`     // Windows/Linux process binaries e.g. ["discord.exe"]
	InboundTags      []string `json:"inboundTags,omitempty"`
	IPVersion        int      `json:"ipVersion,omitempty"`
}

// IsEnabled returns true if the rule is not explicitly disabled
func (r *RoutingRule) IsEnabled() bool {
	if r.Enable != nil && !*r.Enable {
		return false
	}
	if r.Enabled != nil && !*r.Enabled {
		return false
	}
	return true
}

// ClassifyProtocols combines Protocols and NetworkProtocols and splits them into transport networks,
// all application protocols, non-BitTorrent application protocols, and a BitTorrent presence flag.
func (r *RoutingRule) ClassifyProtocols() (networks, allApps, nonBTApps []string, hasBT bool) {
	if r == nil {
		return nil, nil, nil, false
	}
	combined := r.Protocols
	if len(r.NetworkProtocols) > 0 {
		combined = make([]string, 0, len(r.Protocols)+len(r.NetworkProtocols))
		combined = append(combined, r.Protocols...)
		combined = append(combined, r.NetworkProtocols...)
	}
	for _, p := range combined {
		pLower := strings.ToLower(p)
		if pLower == "tcp" || pLower == "udp" {
			networks = append(networks, pLower)
			continue
		}
		allApps = append(allApps, pLower)
		if pLower == "bittorrent" {
			hasBT = true
		} else {
			nonBTApps = append(nonBTApps, pLower)
		}
	}
	return networks, allApps, nonBTApps, hasBT
}

// RoutingSpec contains the full collection of routing rules and global route switches
type RoutingSpec struct {
	DefaultAction       RouteAction              `json:"defaultAction"` // Default outbound: proxy or direct
	DomainStrategy      string                   `json:"domainStrategy,omitempty"`
	Rules               []RoutingRule            `json:"rules"`
	Outbounds           []map[string]interface{} `json:"outbounds,omitempty"`
	AutoDetectInterface bool                     `json:"autoDetectInterface"`
	OverrideDNS         bool                     `json:"overrideDns"`
	RuleSets            []string                 `json:"ruleSets,omitempty"` // Remote rule-sets for Sing-box 1.12+
}

// HasOutboundTag reports whether a custom outbound with tag exists in Outbounds.
func (r *RoutingSpec) HasOutboundTag(tag string) bool {
	if r == nil || tag == "" {
		return false
	}
	for _, ob := range r.Outbounds {
		if t, _ := ob["tag"].(string); t == tag {
			return true
		}
	}
	return false
}

// ShouldRouteRussianDNSDirect reports whether Russian domains/GeoSite rules justify direct RU DNS resolution.
func (r *RoutingSpec) ShouldRouteRussianDNSDirect() bool {
	if r == nil {
		return true
	}
	if r.DefaultAction == ActionDirect {
		return true
	}
	for _, rule := range r.Rules {
		if !rule.IsEnabled() {
			continue
		}
		isDirectRule := rule.OutboundTag == "direct" || (rule.OutboundTag == "" && rule.Action == ActionDirect)
		if !isDirectRule {
			continue
		}
		for _, d := range rule.Domains {
			dl := strings.ToLower(strings.TrimSpace(d))
			if strings.Contains(dl, "geosite:ru") || dl == "ru" || strings.HasSuffix(dl, ".ru") ||
				dl == "su" || strings.HasSuffix(dl, ".su") ||
				strings.HasSuffix(dl, ".рф") || strings.Contains(dl, "xn--p1ai") {
				return true
			}
		}
	}
	return false
}
