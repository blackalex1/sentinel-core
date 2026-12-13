package adapter

import (
	"strconv"
	"strings"
)

func paramString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func paramBool(m map[string]interface{}, keys ...string) bool {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		if b, ok := v.(bool); ok {
			return b
		}
		if s, ok := v.(string); ok {
			return s == "true" || s == "1"
		}
	}
	return false
}

func paramInt(m map[string]interface{}, keys ...string) int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case int:
			return val
		case float64:
			return int(val)
		case string:
			if parsed, err := strconv.Atoi(val); err == nil {
				return parsed
			}
		}
	}
	return 0
}

func paramStringSlice(m map[string]interface{}, keys ...string) []string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case []string:
			return val
		case []interface{}:
			var res []string
			for _, item := range val {
				if s, ok := item.(string); ok {
					res = append(res, s)
				}
			}
			return res
		case string:
			if val != "" {
				return strings.Split(val, ",")
			}
		}
	}
	return nil
}

func paramIntSlice(m map[string]interface{}, keys ...string) []int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case []int:
			return val
		case []interface{}:
			var res []int
			for _, item := range val {
				switch num := item.(type) {
				case int:
					res = append(res, num)
				case float64:
					res = append(res, int(num))
				}
			}
			return res
		case string:
			if val != "" {
				var res []int
				for _, part := range strings.Split(val, ",") {
					if parsed, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
						res = append(res, parsed)
					}
				}
				return res
			}
		}
	}
	return nil
}
