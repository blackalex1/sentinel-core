package common

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

// ParseMapOrJSON safely parses a map or JSON string into map[string]interface{}.
func ParseMapOrJSON(val interface{}) map[string]interface{} {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case map[string]interface{}:
		return v
	case string:
		vTrim := strings.TrimSpace(v)
		if vTrim == "" || vTrim == "{}" {
			return nil
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(vTrim), &m); err == nil {
			return m
		}
	}
	return nil
}

// FirstMapStr returns the first non-empty string value matching keys in m.
func FirstMapStr(m map[string]interface{}, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// FirstMapVal returns the first value present for keys in m.
func FirstMapVal(m map[string]interface{}, keys ...string) interface{} {
	if m == nil {
		return nil
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

// ExtractStringList extracts a trimmed non-empty string slice from a slice or delimited string.
func ExtractStringList(raw interface{}) []string {
	if raw == nil {
		return nil
	}
	var out []string
	switch v := raw.(type) {
	case []string:
		for _, item := range v {
			if t := strings.TrimSpace(item); t != "" {
				out = append(out, t)
			}
		}
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
	case string:
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' }) {
			if t := strings.TrimSpace(part); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// ExtractHTTPHeaderMap converts raw HTTP headers payload into Sing-box headers map.
func ExtractHTTPHeaderMap(raw interface{}) map[string]interface{} {
	m := ParseMapOrJSON(raw)
	if len(m) == 0 {
		return nil
	}
	res := make(map[string]interface{}, len(m))
	for k, v := range m {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		switch val := v.(type) {
		case string:
			res[key] = val
		case []string:
			if len(val) == 1 {
				res[key] = val[0]
			} else if len(val) > 1 {
				res[key] = val
			}
		case []interface{}:
			list := ExtractStringList(val)
			if len(list) == 1 {
				res[key] = list[0]
			} else if len(list) > 1 {
				res[key] = list
			}
		}
	}
	if len(res) == 0 {
		return nil
	}
	return res
}

// ParseDurationField normalizes numeric or string duration values into Sing-box duration strings.
func ParseDurationField(raw interface{}) string {
	switch v := raw.(type) {
	case string:
		t := strings.TrimSpace(v)
		if t == "" || t == "0" {
			return ""
		}
		if _, err := strconv.Atoi(t); err == nil {
			return t + "s"
		}
		return t
	case int:
		if v > 0 {
			return strconv.Itoa(v) + "s"
		}
	case int64:
		if v > 0 {
			return strconv.FormatInt(v, 10) + "s"
		}
	case float64:
		if int(v) > 0 {
			return strconv.Itoa(int(v)) + "s"
		}
	}
	return ""
}

// ParseIntValue extracts an integer from int, int64, float64, or numeric string values.
func ParseIntValue(raw interface{}) int {
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err == nil {
			return n
		}
	}
	return 0
}

// ParseBoolValue parses boolean or string boolean representations ("true"/"1"/"false"/"0").
func ParseBoolValue(raw interface{}) (bool, bool) {
	switch v := raw.(type) {
	case bool:
		return v, true
	case string:
		low := strings.ToLower(strings.TrimSpace(v))
		if low == "true" || low == "1" {
			return true, true
		}
		if low == "false" || low == "0" {
			return false, true
		}
	}
	return false, false
}

// ParseHostPortValue extracts host and port from a map or host:port string, falling back to defaultPort.
func ParseHostPortValue(raw interface{}, defaultPort int) (string, int) {
	if raw == nil {
		return "", defaultPort
	}
	if m, ok := raw.(map[string]interface{}); ok {
		host := FirstMapStr(m, "server", "address", "host")
		port := ParseIntValue(FirstMapVal(m, "server_port", "port"))
		if port <= 0 {
			port = defaultPort
		}
		return host, port
	}
	if s, ok := raw.(string); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return "", defaultPort
		}
		if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
			p, pErr := strconv.Atoi(portStr)
			if pErr == nil && p > 0 {
				return host, p
			}
			return host, defaultPort
		}
		return strings.Trim(trimmed, "[]"), defaultPort
	}
	return "", defaultPort
}

// UnmarshalAnyMapSlice normalizes a slice of maps or JSON array string into []map[string]interface{}.
func UnmarshalAnyMapSlice(raw interface{}) []map[string]interface{} {
	switch v := raw.(type) {
	case []map[string]interface{}:
		return v
	case []interface{}:
		out := make([]map[string]interface{}, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]interface{}); ok {
				out = append(out, m)
			}
		}
		return out
	case string:
		var out []map[string]interface{}
		if err := json.Unmarshal([]byte(strings.TrimSpace(v)), &out); err == nil {
			return out
		}
	}
	return nil
}

// ParseBandwidth extracts integer Mbps values from strings like "100mbps" or "50M".
func ParseBandwidth(s string) int {
	var numStr strings.Builder
	for _, c := range s {
		if c >= '0' && c <= '9' {
			numStr.WriteRune(c)
		} else if numStr.Len() > 0 {
			break
		}
	}
	if numStr.Len() == 0 {
		return 0
	}
	val, err := strconv.Atoi(numStr.String())
	if err != nil {
		return 0
	}
	return val
}
