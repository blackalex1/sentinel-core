package mihomo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ClientShareRequest describes inbound, client, and host context needed to build
// both a share URI link and a Mihomo (Clash Meta) proxy configuration.
type ClientShareRequest struct {
	Inbound          map[string]any `json:"inbound"`
	Client           map[string]any `json:"client"`
	Host             string         `json:"host"`
	DefaultCertPath  string         `json:"defaultCertPath,omitempty"`
	HysteriaCertPath string         `json:"hysteriaCertPath,omitempty"`
	HysteriaKeyPath  string         `json:"hysteriaKeyPath,omitempty"`
	SSLCertPath      string         `json:"sslCertPath,omitempty"`
}

// ClientShareResult contains the generated share URI(s) and Mihomo proxy structures.
type ClientShareResult struct {
	Success     bool           `json:"success"`
	Links       []string       `json:"links"`
	MihomoProxy map[string]any `json:"mihomoProxy"`
	MihomoYAML  string         `json:"mihomoYaml"`
	Error       string         `json:"error,omitempty"`
}

// DecodeClientShareRequest decodes JSON payload while preserving integer numbers cleanly.
func DecodeClientShareRequest(raw []byte) (*ClientShareRequest, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var req ClientShareRequest
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	return &req, nil
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "{") {
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			var m map[string]any
			if err := dec.Decode(&m); err == nil && m != nil {
				return m
			}
		}
	}
	return nil
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func toStr(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case bool:
		if val {
			return "true"
		}
		return "false"
	case json.Number:
		return val.String()
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", val)
	}
}

func toInt(v any, def int) int {
	switch val := v.(type) {
	case int:
		return val
	case int64:
		return int(val)
	case float64:
		return int(val)
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return int(i)
		}
	case string:
		s := strings.TrimSpace(val)
		if s != "" {
			if i, err := strconv.Atoi(s); err == nil {
				return i
			}
		}
	}
	return def
}

func toBool(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case int:
		return val != 0
	case int64:
		return val != 0
	case float64:
		return val != 0
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return i != 0
		}
	case string:
		s := strings.ToLower(strings.TrimSpace(val))
		return s == "true" || s == "1" || s == "yes"
	}
	return false
}

func firstNonEmptyStr(vals ...any) string {
	for _, v := range vals {
		if s := strings.TrimSpace(toStr(v)); s != "" {
			return s
		}
	}
	return ""
}

func parseStrList(v any) []string {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case []string:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s := strings.TrimSpace(toStr(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		parts := strings.Split(val, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
