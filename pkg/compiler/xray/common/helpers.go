package common

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// ToStringSlice converts a string slice, interface slice, or comma-separated string into trimmed strings.
func ToStringSlice(raw interface{}) []string {
	switch v := raw.(type) {
	case []string:
		var out []string
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []interface{}:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	case string:
		var out []string
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	}
	return nil
}

// CloneMap returns a shallow copy of src.
func CloneMap(src map[string]interface{}) map[string]interface{} {
	dst := make(map[string]interface{}, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// ParseMapField converts a raw map or JSON string into map[string]interface{}.
func ParseMapField(raw interface{}) map[string]interface{} {
	switch v := raw.(type) {
	case map[string]interface{}:
		return v
	case string:
		if v != "" {
			var m map[string]interface{}
			_ = json.Unmarshal([]byte(v), &m)
			return m
		}
	}
	return nil
}

// FirstNonEmpty returns val when non-empty, otherwise fallback.
func FirstNonEmpty(val, fallback string) string {
	if val != "" {
		return val
	}
	return fallback
}

// CollectUsedLocalPorts collects ports occupied by configured client and server inbounds.
func CollectUsedLocalPorts(spec *ast.ConfigSpec) map[int]bool {
	used := make(map[int]bool)
	if spec.ClientInbound != nil {
		for _, p := range []int{
			spec.ClientInbound.SocksPort,
			spec.ClientInbound.HTTPPort,
			spec.ClientInbound.LanHTTPPort,
			spec.ClientInbound.LanSocksPort,
		} {
			if p > 0 {
				used[p] = true
			}
		}
	}
	for _, sb := range spec.ServerInbounds {
		if sb.Port > 0 {
			used[sb.Port] = true
		}
	}
	return used
}

// AllocateFreeLocalUDPPort picks an unused ephemeral UDP port on 127.0.0.1 and records it in used.
func AllocateFreeLocalUDPPort(used map[int]bool) int {
	for attempt := 0; attempt < 20; attempt++ {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		addr, ok := pc.LocalAddr().(*net.UDPAddr)
		_ = pc.Close()
		if ok && addr.Port > 0 && !used[addr.Port] {
			used[addr.Port] = true
			return addr.Port
		}
	}
	for p := 49152; p < 65000; p++ {
		if !used[p] {
			used[p] = true
			return p
		}
	}
	return 54321
}

// IsLoopbackHost reports whether addr points to localhost or loopback IPs.
func IsLoopbackHost(addr string) bool {
	trimmed := strings.TrimSpace(strings.Trim(addr, "[]"))
	return trimmed == "127.0.0.1" || trimmed == "::1" || strings.EqualFold(trimmed, "localhost")
}

// ResolveHysteriaTargetPort adjusts target port to match portHopping range start if port falls outside it.
func ResolveHysteriaTargetPort(port int, portHopping string) int {
	if portHopping != "" && strings.Contains(portHopping, "-") {
		parts := strings.Split(portHopping, "-")
		if len(parts) == 2 {
			startP, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			endP, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && startP <= endP {
				if port < startP || port > endP {
					return startP
				}
			}
		}
	}
	return port
}

// SupportsXrayUdpHop reports whether coreVersion supports Xray 26.10+ udphop finalmask.
func SupportsXrayUdpHop(coreVersion string) bool {
	v := strings.TrimSpace(strings.TrimPrefix(coreVersion, "v"))
	if v == "" {
		return false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major > 26 || (major == 26 && minor >= 10)
}

// FormatBrutalBandwidth formats bare numeric Mbps values with " mbps" suffix for Xray quicParams.
func FormatBrutalBandwidth(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	if _, err := strconv.Atoi(s); err == nil {
		return s + " mbps"
	}
	return s
}

// ParseIntValue extracts an integer from int, int64, uint64, float64, or numeric string values.
func ParseIntValue(raw interface{}) int {
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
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
