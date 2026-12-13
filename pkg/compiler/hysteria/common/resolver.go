package common

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// BuildResolver creates a native Hysteria 2 resolver block for encrypted DoH / DoT / TCP / UDP.
func BuildResolver(dns *ast.DNSSpec) map[string]interface{} {
	targetURL := "https://8.8.8.8/dns-query"
	if dns != nil {
		if dns.DirectServer != "" {
			targetURL = dns.DirectServer
		} else if dns.RemoteServer != "" {
			targetURL = dns.RemoteServer
		} else if len(dns.Servers) > 0 {
			targetURL = dns.Servers[0]
		}
	}

	if strings.HasPrefix(targetURL, "https://") {
		trimmed := strings.TrimPrefix(targetURL, "https://")
		parts := strings.SplitN(trimmed, "/", 2)
		hostPart := parts[0]
		addr := hostPart
		sni := ""

		knownIPs := map[string]string{
			"dns.google":                "8.8.8.8",
			"cloudflare-dns.com":        "1.1.1.1",
			"one.one.one.one":           "1.1.1.1",
			"dns.adguard-dns.com":       "94.140.14.14",
			"dns.yandex.ru":             "77.88.8.8",
			"common.dot.dns.yandex.net": "77.88.8.8",
		}

		if ip, ok := knownIPs[hostPart]; ok {
			addr = ip + ":443"
			sni = hostPart
		} else if hostPart == "8.8.8.8" || hostPart == "8.8.4.4" {
			addr = hostPart + ":443"
			sni = "dns.google"
		} else if hostPart == "1.1.1.1" || hostPart == "1.0.0.1" {
			addr = hostPart + ":443"
			sni = "cloudflare-dns.com"
		} else if hostPart == "94.140.14.14" || hostPart == "94.140.15.15" {
			addr = hostPart + ":443"
			sni = "dns.adguard-dns.com"
		} else if hostPart == "77.88.8.8" || hostPart == "77.88.8.1" {
			addr = hostPart + ":443"
			sni = "dns.yandex.ru"
		} else if _, _, splitErr := net.SplitHostPort(hostPart); splitErr != nil {
			cleanHost := strings.Trim(hostPart, "[]")
			addr = net.JoinHostPort(cleanHost, "443")
		}

		httpsObj := map[string]interface{}{
			"addr":    addr,
			"timeout": "4s",
		}
		if sni != "" {
			httpsObj["sni"] = sni
		}
		return map[string]interface{}{
			"type":  "https",
			"https": httpsObj,
		}
	} else if strings.HasPrefix(targetURL, "tls://") {
		hostPart := strings.TrimPrefix(targetURL, "tls://")
		addr := hostPart
		if _, _, err := net.SplitHostPort(hostPart); err != nil {
			addr = net.JoinHostPort(strings.Trim(hostPart, "[]"), "853")
		}
		tlsObj := map[string]interface{}{
			"addr":    addr,
			"timeout": "4s",
		}
		if h, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(h) == nil {
			tlsObj["sni"] = h
		}
		return map[string]interface{}{
			"type": "tls",
			"tls":  tlsObj,
		}
	} else if strings.HasPrefix(targetURL, "tcp://") {
		addr := strings.TrimPrefix(targetURL, "tcp://")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
		}
		return map[string]interface{}{
			"type": "tcp",
			"tcp": map[string]interface{}{
				"addr":    addr,
				"timeout": "4s",
			},
		}
	}

	addr := strings.TrimPrefix(targetURL, "udp://")
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	return map[string]interface{}{
		"type": "udp",
		"udp": map[string]interface{}{
			"addr":    addr,
			"timeout": "4s",
		},
	}
}

// MapStr returns the first trimmed non-empty string value matching keys in m.
func MapStr(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				if tr := strings.TrimSpace(s); tr != "" {
					return tr
				}
			}
		}
	}
	return ""
}

// MapBool returns the boolean value of key in m, or false if missing/non-bool.
func MapBool(m map[string]interface{}, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// MapInt extracts an integer from int, int64, float64, or numeric string value in m.
func MapInt(m map[string]interface{}, key string) int {
	if v, ok := m[key]; ok {
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		case string:
			if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
				return i
			}
		}
	}
	return 0
}

// MapBandwidthStr normalizes numeric or string bandwidth fields into Hysteria Mbps strings.
func MapBandwidthStr(raw interface{}) string {
	if raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case int:
		if v > 0 {
			return fmt.Sprintf("%d mbps", v)
		}
	case int64:
		if v > 0 {
			return fmt.Sprintf("%d mbps", v)
		}
	case float64:
		if int(v) > 0 {
			return fmt.Sprintf("%d mbps", int(v))
		}
	case string:
		tr := strings.TrimSpace(v)
		if tr == "" {
			return ""
		}
		if i, err := strconv.Atoi(tr); err == nil {
			if i > 0 {
				return fmt.Sprintf("%d mbps", i)
			}
			return ""
		}
		return tr
	}
	return ""
}

// MapStrSlice extracts non-empty trimmed string items from []string or []interface{}.
func MapStrSlice(raw interface{}) []string {
	var res []string
	switch v := raw.(type) {
	case []string:
		for _, s := range v {
			if tr := strings.TrimSpace(s); tr != "" {
				res = append(res, tr)
			}
		}
	case []interface{}:
		for _, item := range v {
			if tr := strings.TrimSpace(fmt.Sprintf("%v", item)); tr != "" {
				res = append(res, tr)
			}
		}
	}
	return res
}
