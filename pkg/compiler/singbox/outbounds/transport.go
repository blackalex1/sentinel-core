package outbounds

import (
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

// buildTransport builds the Sing-box V2RayTransport configuration map from an ast.ServerProfile.
func buildTransport(node *ast.ServerProfile) map[string]interface{} {
	tr := strings.ToLower(strings.TrimSpace(node.Transport))
	if tr == "" || tr == ast.TransportTCP || tr == ast.TransportRaw || tr == ast.TransportQUIC {
		return nil
	}

	switch tr {
	case ast.TransportWS, "websocket":
		trMap := map[string]interface{}{"type": "ws"}
		if node.Path != "" {
			trMap["path"] = node.Path
		}
		headers := make(map[string]interface{})
		for k, v := range node.Headers {
			if strings.TrimSpace(k) != "" {
				headers[k] = v
			}
		}
		if node.Host != "" {
			headers["Host"] = node.Host
		}
		if len(headers) > 0 {
			trMap["headers"] = headers
		}
		if node.Extra != nil {
			if ed := common.ParseIntValue(common.FirstMapVal(node.Extra, "max_early_data", "maxEarlyData")); ed > 0 {
				trMap["max_early_data"] = ed
			}
			if edh := common.FirstMapStr(node.Extra, "early_data_header_name", "earlyDataHeaderName"); edh != "" {
				trMap["early_data_header_name"] = edh
			}
		}
		return trMap

	case ast.TransportHTTPUpgrade:
		trMap := map[string]interface{}{"type": "httpupgrade"}
		if node.Path != "" {
			trMap["path"] = node.Path
		}
		if node.Host != "" {
			trMap["host"] = node.Host
		}
		if len(node.Headers) > 0 {
			trMap["headers"] = node.Headers
		}
		return trMap

	case ast.TransportGRPC:
		trMap := map[string]interface{}{"type": "grpc"}
		if node.ServiceName != "" {
			trMap["service_name"] = node.ServiceName
		}
		if node.GRPCIdleTimeout > 0 {
			trMap["idle_timeout"] = strconv.Itoa(node.GRPCIdleTimeout) + "s"
		}
		if node.GRPCHealthCheckTimeout > 0 {
			trMap["ping_timeout"] = strconv.Itoa(node.GRPCHealthCheckTimeout) + "s"
		}
		if node.GRPCPermitWithoutStream {
			trMap["permit_without_stream"] = true
		}
		return trMap

	case ast.TransportHTTP, ast.TransportH2:
		trMap := map[string]interface{}{"type": "http"}
		if node.Host != "" {
			trMap["host"] = common.ExtractStringList(node.Host)
		}
		if node.Path != "" {
			trMap["path"] = node.Path
		}
		if len(node.Headers) > 0 {
			trMap["headers"] = node.Headers
		}
		if node.Extra != nil {
			if m := common.FirstMapStr(node.Extra, "method"); m != "" {
				trMap["method"] = m
			}
			if it := common.ParseDurationField(common.FirstMapVal(node.Extra, "idle_timeout", "idleTimeout")); it != "" {
				trMap["idle_timeout"] = it
			}
			if pt := common.ParseDurationField(common.FirstMapVal(node.Extra, "ping_timeout", "pingTimeout")); pt != "" {
				trMap["ping_timeout"] = pt
			}
		}
		return trMap
	}

	return nil
}

// applyRawTLSAndTransport attaches TLS/Reality, transport, multiplex, and dialer sections from raw dictionaries.
func applyRawTLSAndTransport(out, sMap, tsMap map[string]interface{}, defaultServerName string) {
	applyRawTLS(out, tsMap, defaultServerName)
	applyRawTransport(out, tsMap)
	applyRawMultiplex(out, sMap, tsMap)
	applyRawDialer(out, sMap, tsMap)
}

func applyRawTransport(out, tsMap map[string]interface{}) {
	if tsMap == nil {
		return
	}
	netStr, _ := tsMap["network"].(string)
	netLower := strings.ToLower(strings.TrimSpace(netStr))
	if netLower == "" || netLower == "tcp" || netLower == "raw" || netLower == "quic" {
		return
	}

	var trMap map[string]interface{}
	switch netLower {
	case "ws", "websocket":
		trMap = map[string]interface{}{"type": "ws"}
		if wsSet := common.ParseMapOrJSON(tsMap["wsSettings"]); len(wsSet) > 0 {
			if p := common.FirstMapStr(wsSet, "path"); p != "" {
				trMap["path"] = p
			}
			headers := common.ExtractHTTPHeaderMap(wsSet["headers"])
			if h := common.FirstMapStr(wsSet, "host"); h != "" {
				if headers == nil {
					headers = map[string]interface{}{}
				}
				if _, exists := headers["Host"]; !exists {
					headers["Host"] = h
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
	case "http", "h2":
		trMap = map[string]interface{}{"type": "http"}
		httpSet := common.ParseMapOrJSON(tsMap["httpSettings"])
		if len(httpSet) == 0 {
			httpSet = common.ParseMapOrJSON(tsMap["h2Settings"])
		}
		if len(httpSet) > 0 {
			if hosts := common.ExtractStringList(httpSet["host"]); len(hosts) > 0 {
				trMap["host"] = hosts
			}
			if p := common.FirstMapStr(httpSet, "path"); p != "" {
				trMap["path"] = p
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
	case "httpupgrade":
		trMap = map[string]interface{}{"type": "httpupgrade"}
		if huSet := common.ParseMapOrJSON(tsMap["httpupgradeSettings"]); len(huSet) > 0 {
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
	case "grpc":
		trMap = map[string]interface{}{"type": "grpc"}
		if grpcSet := common.ParseMapOrJSON(tsMap["grpcSettings"]); len(grpcSet) > 0 {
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

	if trMap != nil {
		out["transport"] = trMap
	}
}
