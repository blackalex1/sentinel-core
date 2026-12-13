package dns

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// ParseHostPort splits a DNS endpoint into host and port, defaulting when missing or invalid.
func ParseHostPort(raw string, defaultPort int) (string, int) {
	trimmed := strings.TrimSpace(raw)
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		cleanHost := strings.Trim(host, "[]")
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
			return cleanHost, p
		}
		return cleanHost, defaultPort
	}
	return strings.Trim(trimmed, "[]"), defaultPort
}

func shouldRouteRussianDNSDirect(spec *ast.ConfigSpec) bool {
	if spec == nil || spec.Routing == nil {
		return true
	}
	if spec.Routing.DefaultAction == ast.ActionDirect {
		return true
	}
	for _, r := range spec.Routing.Rules {
		if !r.IsEnabled() {
			continue
		}
		isDirectRule := r.OutboundTag == "direct" || (r.OutboundTag == "" && r.Action == ast.ActionDirect)
		if !isDirectRule {
			continue
		}
		for _, d := range r.Domains {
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

func parseServer(tag string, serverURL string, detour string) map[string]interface{} {
	obj := map[string]interface{}{
		"tag": tag,
	}
	if detour != "" {
		obj["detour"] = detour
	}

	if strings.HasPrefix(serverURL, "https://") {
		obj["type"] = "https"
		trimmed := strings.TrimPrefix(serverURL, "https://")
		parts := strings.SplitN(trimmed, "/", 2)
		host, port := ParseHostPort(parts[0], 443)
		if len(parts) > 1 && parts[1] != "" {
			obj["path"] = "/" + parts[1]
		}
		obj["server_port"] = port

		knownIPs := map[string]string{
			"dns.google":                "8.8.8.8",
			"cloudflare-dns.com":        "1.1.1.1",
			"one.one.one.one":           "1.1.1.1",
			"dns.adguard-dns.com":       "94.140.14.14",
			"dns.yandex.ru":             "77.88.8.8",
			"common.dot.dns.yandex.net": "77.88.8.8",
		}
		knownDomainsForIP := map[string]string{
			"8.8.8.8":      "dns.google",
			"8.8.4.4":      "dns.google",
			"1.1.1.1":      "cloudflare-dns.com",
			"1.0.0.1":      "cloudflare-dns.com",
			"94.140.14.14": "dns.adguard-dns.com",
			"77.88.8.8":    "dns.yandex.ru",
		}
		if ip, ok := knownIPs[host]; ok {
			obj["server"] = ip
			obj["tls"] = map[string]interface{}{
				"enabled":     true,
				"server_name": host,
			}
		} else if sni, ok := knownDomainsForIP[host]; ok {
			obj["server"] = host
			obj["tls"] = map[string]interface{}{
				"enabled":     true,
				"server_name": sni,
			}
		} else {
			obj["server"] = host
		}
	} else if strings.HasPrefix(serverURL, "tls://") {
		obj["type"] = "tls"
		host, port := ParseHostPort(strings.TrimPrefix(serverURL, "tls://"), 853)
		obj["server"] = host
		obj["server_port"] = port
	} else if strings.HasPrefix(serverURL, "tcp://") {
		obj["type"] = "tcp"
		host, port := ParseHostPort(strings.TrimPrefix(serverURL, "tcp://"), 53)
		obj["server"] = host
		obj["server_port"] = port
	} else if strings.HasPrefix(serverURL, "udp://") {
		obj["type"] = "udp"
		host, port := ParseHostPort(strings.TrimPrefix(serverURL, "udp://"), 53)
		obj["server"] = host
		obj["server_port"] = port
	} else {
		// Plain IP or host without scheme
		obj["type"] = "udp"
		host, port := ParseHostPort(serverURL, 53)
		obj["server"] = host
		obj["server_port"] = port
	}
	return obj
}

func buildFakeIPServer(fakeIPRange string) (map[string]interface{}, bool) {
	srv := map[string]interface{}{
		"tag":  "dns-fakeip",
		"type": "fakeip",
	}
	hasIPv6 := false
	hasIPv4 := false
	for _, raw := range strings.Split(fakeIPRange, ",") {
		cidr := strings.TrimSpace(raw)
		if cidr == "" {
			continue
		}
		if strings.Contains(cidr, ":") {
			srv["inet6_range"] = cidr
			hasIPv6 = true
		} else {
			srv["inet4_range"] = cidr
			hasIPv4 = true
		}
	}
	if !hasIPv4 && !hasIPv6 {
		srv["inet4_range"] = "198.18.0.0/15"
	}
	return srv, hasIPv6
}

// Build constructs the Sing-box DNS configuration block (Sing-box 1.12+ format).
func Build(spec *ast.ConfigSpec) map[string]interface{} {
	remoteDNS := "https://1.1.1.1/dns-query"
	directDNS := "8.8.8.8"
	strategy := "ipv4_only"

	if spec.DNS != nil {
		if len(spec.DNS.Servers) > 0 {
			remoteDNS = spec.DNS.Servers[0]
			if len(spec.DNS.Servers) > 1 {
				directDNS = spec.DNS.Servers[1]
			}
		}
		if spec.DNS.RemoteServer != "" {
			remoteDNS = spec.DNS.RemoteServer
		}
		if spec.DNS.DirectServer != "" {
			directDNS = spec.DNS.DirectServer
		}
		if spec.DNS.Strategy != "" {
			strategy = spec.DNS.Strategy
		}
	}

	// Direct DNS for local resolution should never use HTTPS DoH without a proxy (causes timeouts in restricted networks).
	// Normalize common public resolvers specified as DoH back to fast UDP port 53.
	if strings.HasPrefix(directDNS, "https://8.8.8.8") || strings.HasPrefix(directDNS, "https://dns.google") {
		directDNS = "8.8.8.8"
	} else if strings.HasPrefix(directDNS, "https://77.88.8.8") || strings.HasPrefix(directDNS, "https://dns.yandex") {
		directDNS = "77.88.8.8"
	}

	directServerObj := parseServer("dns-direct", directDNS, "")
	servers := []map[string]interface{}{directServerObj}

	finalDNS := "dns-direct"
	dnsRules := []map[string]interface{}{}

	detourTag := ""
	if len(spec.ChainNodes) >= 2 {
		lastNode := spec.ChainNodes[len(spec.ChainNodes)-1]
		detourTag = fmt.Sprintf("chain-hop-%d", len(spec.ChainNodes))
		if lastNode.Name != "" {
			detourTag = fmt.Sprintf("chain-%d-%s", len(spec.ChainNodes), lastNode.Name)
		}
	} else if spec.ServerNode != nil {
		if spec.ServerNode.Name != "" {
			detourTag = spec.ServerNode.Name
		} else {
			detourTag = "proxy"
		}
	} else if spec.Routing != nil && len(spec.Routing.Outbounds) > 0 {
		for _, ob := range spec.Routing.Outbounds {
			t, _ := ob["tag"].(string)
			if t == "" || t == "direct" || t == "block" || t == "custom-direct" || t == "custom-block" {
				continue
			}
			obType, _ := ob["type"].(string)
			sMap := common.ParseMapOrJSON(ob["settings"])
			validBackups, _, _, _ := common.ExtractFallbackSettings(sMap, t)
			if obType == "urltest" || obType == "selector" || len(validBackups) > 0 {
				detourTag = t
				break
			}
		}
		if detourTag == "" {
			for _, ob := range spec.Routing.Outbounds {
				t, _ := ob["tag"].(string)
				if t != "" && t != "direct" && t != "block" && t != "custom-direct" && t != "custom-block" {
					detourTag = t
					break
				}
			}
		}
	}

	if detourTag != "" {
		remoteServerObj := parseServer("dns-remote", remoteDNS, detourTag)
		servers = append([]map[string]interface{}{remoteServerObj}, directServerObj)
		finalDNS = "dns-remote"

		if shouldRouteRussianDNSDirect(spec) {
			dnsRules = append(dnsRules, map[string]interface{}{
				"domain_suffix": []string{".ru", ".su", ".рф", ".xn--p1ai"},
				"server":        "dns-direct",
			})
		}
	} else if spec.DNS != nil && spec.DNS.DirectServer == "" && spec.DNS.RemoteServer != "" {
		directDNS = spec.DNS.RemoteServer
		directServerObj = parseServer("dns-direct", directDNS, "")
		servers = []map[string]interface{}{directServerObj}
	}

	if spec.DNS != nil && spec.DNS.FinalServer != "" {
		finalDNS = spec.DNS.FinalServer
	}

	// Validate that finalDNS exists in servers list to prevent Sing-box startup panic
	hasFinal := false
	for _, s := range servers {
		if tag, ok := s["tag"].(string); ok && tag == finalDNS {
			hasFinal = true
			break
		}
	}
	if !hasFinal && len(servers) > 0 {
		if tag, ok := servers[0]["tag"].(string); ok {
			finalDNS = tag
		}
	}

	fakeIPEnabled := spec.DNS != nil && spec.DNS.FakeIP
	if fakeIPEnabled {
		fakeIPSrv, hasFakeIPv6 := buildFakeIPServer(spec.DNS.FakeIPRange)
		servers = append(servers, fakeIPSrv)
		queryTypes := []string{"A"}
		if hasFakeIPv6 || strategy != "ipv4_only" {
			queryTypes = []string{"A", "AAAA"}
		}
		dnsRules = append(dnsRules, map[string]interface{}{
			"query_type": queryTypes,
			"server":     "dns-fakeip",
		})
	}

	return map[string]interface{}{
		"servers":  servers,
		"rules":    dnsRules,
		"final":    finalDNS,
		"strategy": strategy,
	}
}
