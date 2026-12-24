package adapter

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

func parseJSONOrMap(raw interface{}) map[string]interface{} {
	if m := common.ParseMapOrJSON(raw); m != nil {
		return m
	}
	return map[string]interface{}{}
}

func mapGet(m map[string]interface{}, keys ...string) interface{} {
	return common.FirstMapVal(m, keys...)
}

func strVal(v interface{}) string {
	switch v.(type) {
	case string, float64, int, int64, bool, json.Number:
		return strings.TrimSpace(common.ToStr(v))
	default:
		return ""
	}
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
	if b, ok := common.ToBool(v); ok {
		return b
	}
	return defaultTrue
}

func pickStreamMap(camelVal, snakeVal interface{}) map[string]interface{} {
	m := parseJSONOrMap(camelVal)
	if len(m) == 0 {
		m = parseJSONOrMap(snakeVal)
	}
	return m
}

func inboundStreamMap(ib PanelInboundRecord) map[string]interface{} {
	return pickStreamMap(ib.StreamCamel, ib.StreamSettings)
}

func outboundStreamMap(ob PanelOutboundRecord) map[string]interface{} {
	return pickStreamMap(ob.StreamCamel, ob.StreamSettings)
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
