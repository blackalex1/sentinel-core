package mihomo

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var preferredProxyKeyOrder = []string{
	"name", "type", "server", "port", "ports", "uuid", "password", "auth-str",
	"cipher", "alterId", "flow", "encryption", "udp", "tls", "servername", "sni",
	"disable-sni", "client-fingerprint", "skip-cert-verify", "ca-sha256",
	"reality-opts", "network", "ws-opts", "grpc-opts", "h2-opts", "httpupgrade-opts",
	"obfs", "obfs-password", "up", "down", "tfo",
	"congestion-controller", "udp-relay-mode", "alpn", "reduce-rtt",
	"version", "private-key", "public-key", "pre-shared-key", "ip", "mtu", "reserved",
	"protocol", "username",
}

// MarshalProxiesYAML serializes Mihomo proxy entries under a `proxies:` root list using stdlib.
func MarshalProxiesYAML(proxies []map[string]any) string {
	if len(proxies) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, p := range proxies {
		if len(p) == 0 {
			continue
		}
		writeYAMLMap(&b, p, "  ", true)
	}
	return b.String()
}

func orderedKeys(m map[string]any) []string {
	seen := make(map[string]bool, len(m))
	keys := make([]string, 0, len(m))
	for _, k := range preferredProxyKeyOrder {
		if _, exists := m[k]; exists {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	var rest []string
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(keys, rest...)
}

func writeYAMLMap(b *strings.Builder, m map[string]any, indent string, asListItem bool) {
	keys := orderedKeys(m)
	for i, k := range keys {
		val := m[k]
		prefix := indent
		if asListItem && i == 0 {
			prefix = indent[:len(indent)-2] + "- "
		}
		keyOut := formatYAMLKey(k)
		switch typed := val.(type) {
		case map[string]any:
			if len(typed) == 0 {
				fmt.Fprintf(b, "%s%s: {}\n", prefix, keyOut)
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, keyOut)
				writeYAMLMap(b, typed, indent+"  ", false)
			}
		case []string:
			if len(typed) == 0 {
				fmt.Fprintf(b, "%s%s: []\n", prefix, keyOut)
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, keyOut)
				for _, item := range typed {
					fmt.Fprintf(b, "%s  - %s\n", indent, formatYAMLScalar(item))
				}
			}
		case []int:
			if len(typed) == 0 {
				fmt.Fprintf(b, "%s%s: []\n", prefix, keyOut)
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, keyOut)
				for _, item := range typed {
					fmt.Fprintf(b, "%s  - %d\n", indent, item)
				}
			}
		case []any:
			if len(typed) == 0 {
				fmt.Fprintf(b, "%s%s: []\n", prefix, keyOut)
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, keyOut)
				for _, item := range typed {
					fmt.Fprintf(b, "%s  - %s\n", indent, formatYAMLScalar(item))
				}
			}
		default:
			fmt.Fprintf(b, "%s%s: %s\n", prefix, keyOut, formatYAMLScalar(val))
		}
	}
}

func formatYAMLKey(k string) string {
	for i := 0; i < len(k); i++ {
		c := k[i]
		isSafe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !isSafe {
			return strconv.Quote(k)
		}
	}
	if k == "" {
		return "''"
	}
	return k
}

func formatYAMLScalar(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case bool:
		if val {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case json.Number:
		return val.String()
	case string:
		return formatYAMLString(val)
	default:
		return formatYAMLString(toStr(val))
	}
}

func needsYAMLQuotes(s string) bool {
	if s == "" {
		return true
	}
	lower := strings.ToLower(s)
	switch lower {
	case "true", "false", "yes", "no", "on", "off", "null", "~", ".inf", "-.inf", ".nan":
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	if strings.TrimSpace(s) != s {
		return true
	}
	first := s[0]
	switch first {
	case '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`', ' ':
		return true
	}
	if strings.Contains(s, ":") || strings.Contains(s, "#") || strings.ContainsAny(s, "\r\n\t\"'\\") {
		return true
	}
	return false
}

func formatYAMLString(s string) string {
	if !needsYAMLQuotes(s) {
		return s
	}
	if !strings.ContainsAny(s, "\r\n'\\") {
		return "'" + s + "'"
	}
	return strconv.Quote(s)
}
