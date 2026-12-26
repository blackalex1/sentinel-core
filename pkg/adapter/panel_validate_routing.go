package adapter

import (
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/routing"
	"github.com/blackalex1/sentinel-core/pkg/security"
)

// RoutingRuleValidationRequest represents a routing rule create/update payload for canonical Go validation.
type RoutingRuleValidationRequest struct {
	OutboundTag string   `json:"outbound_tag"`
	InboundTags []string `json:"inbound_tags,omitempty"`
	Users       []string `json:"users,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	IPs         []string `json:"ips,omitempty"`
	Ports       []string `json:"ports,omitempty"`
	Protocols   []string `json:"protocols,omitempty"`
	Lang        string   `json:"lang,omitempty"`
}

// RoutingRuleValidationResult contains validation verdict plus normalized matchers ready for DB persistence.
type RoutingRuleValidationResult struct {
	Valid             bool     `json:"valid"`
	Error             string   `json:"error,omitempty"`
	Field             string   `json:"field,omitempty"`
	NormalizedDomains []string `json:"normalized_domains"`
	NormalizedIPs     []string `json:"normalized_ips"`
}

func compactNonEmptyStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func allTagsAreHysteriaSocksBridges(tags []string) bool {
	if len(tags) == 0 {
		return false
	}
	for _, tag := range tags {
		if !strings.HasSuffix(tag, "-socks") {
			return false
		}
	}
	return true
}

// ValidateRoutingRule verifies required fields, rejects invalid per-user *-socks combinations, and normalizes matchers.
func ValidateRoutingRule(req RoutingRuleValidationRequest) RoutingRuleValidationResult {
	outTag := strings.TrimSpace(req.OutboundTag)
	if outTag == "" {
		return RoutingRuleValidationResult{
			Valid: false,
			Error: tLang(req.Lang, "VAL_ROUTING_OUTBOUND_REQUIRED"),
			Field: "outbound_tag",
		}
	}

	inboundTags := compactNonEmptyStrings(req.InboundTags)
	users := compactNonEmptyStrings(req.Users)
	domains := compactNonEmptyStrings(req.Domains)
	ips := compactNonEmptyStrings(req.IPs)
	ports := compactNonEmptyStrings(req.Ports)
	protocols := compactNonEmptyStrings(req.Protocols)

	if len(inboundTags) == 0 && len(users) == 0 && len(domains) == 0 && len(ips) == 0 && len(ports) == 0 && len(protocols) == 0 {
		return RoutingRuleValidationResult{
			Valid: false,
			Error: tLang(req.Lang, "VAL_ROUTING_CONDITION_REQUIRED"),
			Field: "domains",
		}
	}

	if len(users) > 0 && allTagsAreHysteriaSocksBridges(inboundTags) {
		return RoutingRuleValidationResult{
			Valid: false,
			Error: tLang(req.Lang, "VAL_ROUTING_HYSTERIA_PER_USER_UNSUPPORTED"),
			Field: "users",
		}
	}

	var normDomains []string
	if len(domains) > 0 {
		cleanedDomains := routing.CleanDomainList(domains)
		if len(cleanedDomains) == 0 {
			return RoutingRuleValidationResult{
				Valid: false,
				Error: "Invalid domain, IP or geosite format",
				Field: "domains",
			}
		}
		for _, d := range cleanedDomains {
			if ok, errMsg := security.ValidateRuleOrConfig(d); !ok {
				return RoutingRuleValidationResult{
					Valid: false,
					Error: errMsg,
					Field: "domains",
				}
			}
		}
		normDomains = routing.OptimizeDomains(cleanedDomains)
	}
	if normDomains == nil {
		normDomains = []string{}
	}

	var normIPs []string
	if len(ips) > 0 {
		for _, rawIP := range ips {
			tr := strings.TrimSpace(strings.TrimPrefix(rawIP, "ip:"))
			if tr == "" {
				continue
			}
			if strings.HasPrefix(tr, "geoip:") || strings.HasPrefix(tr, "ext:") {
				if ok, errMsg := security.ValidateRuleOrConfig(tr); !ok {
					return RoutingRuleValidationResult{Valid: false, Error: errMsg, Field: "ips"}
				}
				continue
			}
			if strings.Contains(tr, "/") {
				if _, _, err := net.ParseCIDR(tr); err != nil {
					return RoutingRuleValidationResult{Valid: false, Error: "Invalid CIDR format", Field: "ips"}
				}
			} else if net.ParseIP(strings.Trim(tr, "[]")) == nil {
				return RoutingRuleValidationResult{Valid: false, Error: "Invalid IP or CIDR format", Field: "ips"}
			}
		}
		normIPs = routing.OptimizeCIDRs(ips)
	}
	if normIPs == nil {
		normIPs = []string{}
	}

	return RoutingRuleValidationResult{
		Valid:             true,
		NormalizedDomains: normDomains,
		NormalizedIPs:     normIPs,
	}
}
