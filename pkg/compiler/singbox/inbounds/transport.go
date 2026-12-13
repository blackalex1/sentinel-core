package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildTransport builds transport configuration for Sing-box (ws, grpc, http/h2, httpupgrade).
func buildTransport(sb *ast.ServerInboundSpec) map[string]interface{} {
	if sb == nil {
		return nil
	}
	tr := strings.ToLower(strings.TrimSpace(sb.Transport))
	if tr == "" && sb.StreamSettings != nil {
		if netStr, ok := sb.StreamSettings["network"].(string); ok {
			tr = strings.ToLower(strings.TrimSpace(netStr))
		}
	}
	if tr == "" || tr == "tcp" || tr == "raw" {
		return nil
	}

	ss := sb.StreamSettings

	switch tr {
	case "ws", "websocket":
		trMap := map[string]interface{}{"type": "ws"}
		if ss != nil {
			if wsSet := common.ParseMapOrJSON(ss["wsSettings"]); len(wsSet) > 0 {
				if p := common.FirstMapStr(wsSet, "path"); p != "" {
					trMap["path"] = p
				}
				headers := common.ExtractHTTPHeaderMap(wsSet["headers"])
				if hostVal := common.FirstMapStr(wsSet, "host"); hostVal != "" {
					if headers == nil {
						headers = map[string]interface{}{}
					}
					if _, exists := headers["Host"]; !exists {
						headers["Host"] = hostVal
					}
				}
				if len(headers) > 0 {
					trMap["headers"] = headers
				}
				if ed := common.ParseIntValue(common.FirstMapVal(wsSet, "max_early_data", "maxEarlyData")); ed > 0 {
					trMap["max_early_data"] = ed
				}
				if edh := common.FirstMapStr(wsSet, "early_data_header_name", "earlyDataHeaderName"); edh != "" {
					trMap["early_data_header_name"] = edh
				}
			}
		}
		return trMap

	case "http", "h2":
		trMap := map[string]interface{}{"type": "http"}
		if ss != nil {
			httpSet := common.ParseMapOrJSON(ss["httpSettings"])
			if len(httpSet) == 0 {
				httpSet = common.ParseMapOrJSON(ss["h2Settings"])
			}
			if len(httpSet) > 0 {
				if p := common.FirstMapStr(httpSet, "path"); p != "" {
					trMap["path"] = p
				}
				if hosts := common.ExtractStringList(httpSet["host"]); len(hosts) > 0 {
					trMap["host"] = hosts
				}
				if m := common.FirstMapStr(httpSet, "method"); m != "" {
					trMap["method"] = m
				}
				if hdrs := common.ExtractHTTPHeaderMap(httpSet["headers"]); len(hdrs) > 0 {
					trMap["headers"] = hdrs
				}
				if it := common.ParseDurationField(common.FirstMapVal(httpSet, "idle_timeout", "idleTimeout")); it != "" {
					trMap["idle_timeout"] = it
				}
				if pt := common.ParseDurationField(common.FirstMapVal(httpSet, "ping_timeout", "pingTimeout")); pt != "" {
					trMap["ping_timeout"] = pt
				}
			}
		}
		return trMap

	case "grpc":
		trMap := map[string]interface{}{"type": "grpc"}
		if ss != nil {
			if grpcSet := common.ParseMapOrJSON(ss["grpcSettings"]); len(grpcSet) > 0 {
				if sn := common.FirstMapStr(grpcSet, "serviceName", "service_name"); sn != "" {
					trMap["service_name"] = sn
				}
				if it := common.ParseDurationField(common.FirstMapVal(grpcSet, "idle_timeout", "idleTimeout")); it != "" {
					trMap["idle_timeout"] = it
				}
				if pt := common.ParseDurationField(common.FirstMapVal(grpcSet, "ping_timeout", "pingTimeout", "health_check_timeout")); pt != "" {
					trMap["ping_timeout"] = pt
				}
				if b, ok := common.ParseBoolValue(common.FirstMapVal(grpcSet, "permit_without_stream", "permitWithoutStream")); ok && b {
					trMap["permit_without_stream"] = true
				}
			}
		}
		return trMap

	case "httpupgrade":
		trMap := map[string]interface{}{"type": "httpupgrade"}
		if ss != nil {
			if huSet := common.ParseMapOrJSON(ss["httpupgradeSettings"]); len(huSet) > 0 {
				if p := common.FirstMapStr(huSet, "path"); p != "" {
					trMap["path"] = p
				}
				if h := common.FirstMapStr(huSet, "host"); h != "" {
					trMap["host"] = h
				}
				if hdrs := common.ExtractHTTPHeaderMap(huSet["headers"]); len(hdrs) > 0 {
					trMap["headers"] = hdrs
				}
			}
		}
		return trMap
	}

	return nil
}

func parseInboundNetwork(net string) string {
	n := strings.ToLower(strings.TrimSpace(net))
	hasTCP := strings.Contains(n, "tcp")
	hasUDP := strings.Contains(n, "udp")
	if hasTCP && !hasUDP {
		return "tcp"
	}
	if hasUDP && !hasTCP {
		return "udp"
	}
	return ""
}
