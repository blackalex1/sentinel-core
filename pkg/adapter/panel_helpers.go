package adapter

import (
	"encoding/json"
	"strconv"
	"strings"
)

func parseJSONOrMap(raw interface{}) map[string]interface{} {
	switch v := raw.(type) {
	case map[string]interface{}:
		if v == nil {
			return map[string]interface{}{}
		}
		return v
	case string:
		tr := strings.TrimSpace(v)
		if tr == "" {
			return map[string]interface{}{}
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(tr), &out); err == nil && out != nil {
			return out
		}
	}
	return map[string]interface{}{}
}

func mapGet(m map[string]interface{}, keys ...string) interface{} {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func strVal(v interface{}) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		if x {
			return "true"
		}
		return "false"
	}
	return ""
}

func firstStr(maps []map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		for _, m := range maps {
			if m == nil {
				continue
			}
			if v, ok := m[k]; ok && v != nil {
				if s := strVal(v); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func parsePortInt(raw interface{}) int {
	if raw == nil {
		return 443
	}
	s := strVal(raw)
	if s == "" {
		return 443
	}
	s = strings.Split(strings.Split(s, "-")[0], ",")[0]
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
		return n
	}
	return 443
}

func splitEndpointHostPort(ep string) (string, string) {
	clean := strings.TrimSpace(ep)
	if clean == "" {
		return "", ""
	}
	if strings.HasPrefix(clean, "[") && strings.Contains(clean, "]:") {
		idx := strings.LastIndex(clean, "]:")
		return clean[1:idx], clean[idx+2:]
	}
	if strings.Count(clean, ":") == 1 {
		idx := strings.LastIndex(clean, ":")
		return clean[:idx], clean[idx+1:]
	}
	return clean, ""
}

func parseALPNList(raw interface{}) []string {
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.HasPrefix(trimmed, "[") {
			var parsed []interface{}
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
				var out []string
				for _, item := range parsed {
					if s := strVal(item); s != "" {
						out = append(out, s)
					}
				}
				return out
			}
		}
		var out []string
		for _, part := range strings.Split(v, ",") {
			if tr := strings.TrimSpace(part); tr != "" {
				out = append(out, tr)
			}
		}
		return out
	case []string:
		var out []string
		for _, s := range v {
			if tr := strings.TrimSpace(s); tr != "" {
				out = append(out, tr)
			}
		}
		return out
	case []interface{}:
		var out []string
		for _, item := range v {
			if s := strVal(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func firstNonEmptySlice(raw interface{}) []interface{} {
	if list, ok := raw.([]interface{}); ok && len(list) > 0 {
		return list
	}
	return nil
}

func mapFromSliceFirst(raw interface{}) map[string]interface{} {
	list := firstNonEmptySlice(raw)
	if len(list) == 0 {
		return map[string]interface{}{}
	}
	if m, ok := list[0].(map[string]interface{}); ok && m != nil {
		return m
	}
	return map[string]interface{}{}
}

func extractSNI(tlsSet, realSet, hystSet, streamSet, rawSet map[string]interface{}) string {
	for _, container := range []map[string]interface{}{tlsSet, realSet} {
		if list := parseALPNList(container["serverNames"]); len(list) > 0 {
			return list[0]
		}
	}
	return firstStr([]map[string]interface{}{tlsSet, realSet, hystSet, streamSet, rawSet}, "serverName", "sni")
}

func isEnabledFlag(v interface{}, defaultTrue bool) bool {
	if v == nil {
		return defaultTrue
	}
	switch x := v.(type) {
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		l := strings.ToLower(strings.TrimSpace(x))
		if l == "false" || l == "0" || l == "no" {
			return false
		}
		if l == "true" || l == "1" || l == "yes" {
			return true
		}
	}
	return defaultTrue
}

func inboundStreamMap(ib PanelInboundRecord) map[string]interface{} {
	m := parseJSONOrMap(ib.StreamCamel)
	if len(m) == 0 {
		m = parseJSONOrMap(ib.StreamSettings)
	}
	return m
}

func outboundStreamMap(ob PanelOutboundRecord) map[string]interface{} {
	m := parseJSONOrMap(ob.StreamCamel)
	if len(m) == 0 {
		m = parseJSONOrMap(ob.StreamSettings)
	}
	return m
}

func formatMbpsValue(raw string) string {
	if raw == "" || raw == "0" {
		return ""
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return raw + " mbps"
	}
	return raw
}

func extractHysteriaObfs(src, secondary map[string]interface{}) (string, string) {
	var obfsType, obfsPwd string
	if obMap, ok := src["obfs"].(map[string]interface{}); ok && obMap != nil {
		obfsType = strVal(obMap["type"])
		obfsPwd, _ = obMap["password"].(string)
		if obfsPwd == "" && obfsType != "" {
			if sub, ok := obMap[obfsType].(map[string]interface{}); ok && sub != nil {
				obfsPwd, _ = sub["password"].(string)
			}
		}
		if obfsPwd == "" {
			for _, subKey := range []string{"salamander", "gecko"} {
				if sub := parseJSONOrMap(obMap[subKey]); len(sub) > 0 {
					if p, ok := sub["password"].(string); ok && p != "" {
						obfsPwd = p
						break
					}
				}
			}
		}
	} else {
		obfsType = strVal(src["obfs"])
	}
	if obfsType == "" {
		obfsType = firstStr([]map[string]interface{}{src, secondary}, "obfs_type", "obfsType", "obfs")
	}
	if obfsPwd == "" {
		for _, m := range []map[string]interface{}{src, secondary} {
			if m == nil {
				continue
			}
			for _, k := range []string{"obfs_password", "obfsPassword"} {
				if p, ok := m[k].(string); ok && p != "" {
					obfsPwd = p
					break
				}
			}
			if obfsPwd != "" {
				break
			}
		}
	}
	return obfsType, obfsPwd
}
