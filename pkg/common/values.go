package common

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
)

// FirstNonEmpty returns the first non-empty string in vals.
func FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// FirstNonEmptyTrimmed returns the first string in vals whose trimmed form is non-empty.
func FirstNonEmptyTrimmed(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// FirstNonEmptyAnyStr converts vals via ToStr and returns the first trimmed non-empty string.
func FirstNonEmptyAnyStr(vals ...any) string {
	for _, v := range vals {
		if s := strings.TrimSpace(ToStr(v)); s != "" {
			return s
		}
	}
	return ""
}

// FirstNonEmptyAny returns the first value in vals whose string representation is non-empty.
func FirstNonEmptyAny(vals ...any) any {
	for _, v := range vals {
		if ToStr(v) != "" {
			return v
		}
	}
	return nil
}

// CloseQuietly safely closes c if non-nil, ignoring close errors.
func CloseQuietly(c io.Closer) {
	if c != nil {
		_ = c.Close()
	}
}

// CloseWithLog closes c if non-nil and passes any error to onErr when non-nil.
func CloseWithLog(c io.Closer, onErr func(error)) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil && onErr != nil {
		onErr(err)
	}
}

// CloneMap returns a shallow copy of src, returning an empty map when src is empty/nil.
func CloneMap(src map[string]interface{}) map[string]interface{} {
	if src == nil {
		return map[string]interface{}{}
	}
	return maps.Clone(src)
}

// ParseMapOrJSON safely converts a map or JSON object string into map[string]interface{}.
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

// AsMapPreserveNumbers extracts a map from a value or JSON string while preserving json.Number tokens.
func AsMapPreserveNumbers(v any) map[string]any {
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

// AsSlice converts v to []any if possible.
func AsSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

// ToStr formats primitive/JSON scalar values consistently into strings.
func ToStr(v any) string {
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

// ToInt converts numeric/string/json.Number values to int, returning def on failure.
func ToInt(raw any, def int) int {
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return int(i)
		}
	case string:
		s := strings.TrimSpace(v)
		if s != "" {
			if n, err := strconv.Atoi(s); err == nil {
				return n
			}
		}
	}
	return def
}

// ToBool parses bool, numeric non-zero, and boolean strings ("true"/"1"/"yes").
func ToBool(v any) (bool, bool) {
	switch val := v.(type) {
	case bool:
		return val, true
	case int:
		return val != 0, true
	case int64:
		return val != 0, true
	case float64:
		return val != 0, true
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return i != 0, true
		}
	case string:
		low := strings.ToLower(strings.TrimSpace(val))
		switch low {
		case "true", "1", "yes":
			return true, true
		case "false", "0", "no":
			return false, true
		}
	}
	return false, false
}

// FirstMapVal returns the first present key in m.
func FirstMapVal(m map[string]interface{}, keys ...string) interface{} {
	if m == nil {
		return nil
	}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

// FirstMapStr returns the first non-empty string matching keys in m.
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

// ExtractStringList extracts a trimmed non-empty string slice from []string, []interface{}, or comma/newline-delimited string.
func ExtractStringList(raw interface{}, splitNewlines bool) []string {
	return extractStringList(raw, splitNewlines, false)
}

// ExtractScalarStringList extracts a trimmed non-empty string slice from []string, []any (coercing scalars via ToStr), or comma-delimited string.
func ExtractScalarStringList(raw any) []string {
	return extractStringList(raw, false, true)
}

func extractStringList(raw interface{}, splitNewlines, coerceScalars bool) []string {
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
			var s string
			if coerceScalars {
				s = ToStr(item)
			} else if str, ok := item.(string); ok {
				s = str
			}
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
		}
	case string:
		parts := strings.Split(v, ",")
		if splitNewlines {
			parts = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' })
		}
		for _, part := range parts {
			if t := strings.TrimSpace(part); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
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

// IsIgnoredSingboxTagOrLevel reports whether a parsed token from Sing-box logs is a log level or system tag rather than a client user.
func IsIgnoredSingboxTagOrLevel(val string, extraIgnored ...string) bool {
	if val == "" {
		return true
	}
	switch strings.ToUpper(val) {
	case "INFO", "DEBUG", "WARN", "WARNING", "ERROR", "TRACE", "FATAL", "PANIC":
		return true
	}
	lower := strings.ToLower(val)
	switch lower {
	case "direct", "block", "dns", "dns-out", "mixed-in", "vless-in", "ss-in", "trojan-in", "hysteria-in", "tuic-in":
		return true
	}
	for _, ex := range extraIgnored {
		if lower == ex {
			return true
		}
	}
	if strings.HasPrefix(lower, "inbound-") && !strings.Contains(lower, "@") {
		return true
	}
	return false
}
