package summary

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

func boolPtr(v bool) *bool { return &v }

func strPtr(v string) *string { return &v }

func asMap(v any) map[string]any {
	return common.AsMapPreserveNumbers(v)
}

func asSlice(v any) []any {
	return common.AsSlice(v)
}

func toStr(v any) string {
	return common.ToStr(v)
}

func isTruthy(v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case bool:
		return val
	case string:
		return val != ""
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return i != 0
		}
		if f, err := val.Float64(); err == nil {
			return f != 0
		}
		return val.String() != ""
	case int:
		return val != 0
	case int64:
		return val != 0
	case float64:
		return val != 0
	case []any:
		return len(val) > 0
	case map[string]any:
		return len(val) > 0
	default:
		return true
	}
}

func isEmptyMatchVal(v any) bool {
	if v == nil {
		return true
	}
	switch val := v.(type) {
	case string:
		return val == ""
	case []any:
		return len(val) == 0
	default:
		return false
	}
}

func firstTruthy(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if isTruthy(m[k]) {
			return toStr(m[k])
		}
	}
	return ""
}

// ClassifyBadge classifies a tag, protocol, or security mode into a UI badge variant.
func ClassifyBadge(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "direct", "freedom", "none", "auto":
		return "direct"
	case "block", "blocked", "blackhole", "drop", "reject":
		return "blocked"
	case "warp", "reality", "sniff", "hijack-dns", "resolve":
		return "warp"
	case "api", "dns-out":
		return "api"
	default:
		return "proxy"
	}
}

// FormatListPreview formats a scalar or slice into a concise human-readable preview.
func FormatListPreview(val any, maxItems int) string {
	if val == nil {
		return ""
	}
	if b, ok := val.(bool); ok {
		if b {
			return "true"
		}
		return "false"
	}
	if s, ok := val.([]any); ok {
		items := make([]string, 0, len(s))
		for _, x := range s {
			if x == nil {
				continue
			}
			str := toStr(x)
			if str != "" {
				items = append(items, str)
			}
		}
		if len(items) == 0 {
			return ""
		}
		if len(items) <= maxItems {
			return strings.Join(items, ", ")
		}
		shown := strings.Join(items[:maxItems], ", ")
		return fmt.Sprintf("%s (+%d)", shown, len(items)-maxItems)
	}
	return toStr(val)
}
