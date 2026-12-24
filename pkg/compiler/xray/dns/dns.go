package dns

import (
	"net"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// extractBootstrapDomain returns the direct entry server hostname if it requires local DNS bootstrap resolution.
func extractBootstrapDomain(spec *ast.ConfigSpec) string {
	if spec == nil {
		return ""
	}
	var rawAddr string
	if len(spec.ChainNodes) >= 2 && spec.ChainNodes[0] != nil {
		rawAddr = spec.ChainNodes[0].Address
	} else if spec.ServerNode != nil {
		rawAddr = spec.ServerNode.Address
	}
	host := strings.TrimSpace(rawAddr)
	if host == "" || strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// Build constructs the Xray DNS configuration object.
func Build(spec *ast.ConfigSpec) map[string]interface{} {
	directDNS := "https://8.8.8.8/dns-query"
	if spec.DNS != nil && spec.DNS.DirectServer != "" {
		directDNS = spec.DNS.DirectServer
	}
	remoteDNS := "https://1.1.1.1/dns-query"
	if spec.DNS != nil && spec.DNS.RemoteServer != "" {
		remoteDNS = spec.DNS.RemoteServer
	} else if spec.DNS != nil && len(spec.DNS.Servers) > 0 {
		remoteDNS = spec.DNS.Servers[0]
	}

	var dnsServers []interface{}
	if entryHost := extractBootstrapDomain(spec); entryHost != "" && remoteDNS != "" && !strings.EqualFold(remoteDNS, "localhost") {
		dnsServers = append(dnsServers, map[string]interface{}{
			"address": "localhost",
			"domains": []string{"full:" + entryHost},
		})
	}
	if spec.ShouldRouteRussianDNSDirect() {
		dnsServers = append(dnsServers, map[string]interface{}{
			"address": directDNS,
			"domains": []string{"domain:ru", "domain:su", "domain:xn--p1ai"},
		})
	}
	if remoteDNS != "" && (len(dnsServers) == 0 || remoteDNS != directDNS) {
		dnsServers = append(dnsServers, remoteDNS)
	}
	if spec.DNS != nil {
		for _, s := range spec.DNS.Servers {
			if s != "" && s != directDNS && s != remoteDNS {
				dnsServers = append(dnsServers, s)
			}
		}
	}
	dnsServers = append(dnsServers, "localhost")

	qStrategy := "UseIPv4"
	if spec.DNS != nil && (spec.DNS.Strategy == "ipv6_only" || spec.DNS.Strategy == "prefer_ipv6") {
		qStrategy = "UseIPv6"
	}
	return map[string]interface{}{
		"servers":       dnsServers,
		"queryStrategy": qStrategy,
	}
}
