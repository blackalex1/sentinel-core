package common

import (
	"net"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	shared "github.com/blackalex1/sentinel-core/pkg/common"
)

// ToStringSlice converts a string slice, interface slice, or comma-separated string into trimmed strings.
func ToStringSlice(raw interface{}) []string {
	return shared.ExtractStringList(raw, false)
}

// CloneMap returns a shallow copy of src.
func CloneMap(src map[string]interface{}) map[string]interface{} {
	return shared.CloneMap(src)
}

// ParseMapField converts a raw map or JSON string into map[string]interface{}.
func ParseMapField(raw interface{}) map[string]interface{} {
	return shared.ParseMapOrJSON(raw)
}

// FirstNonEmpty returns val when non-empty, otherwise fallback.
func FirstNonEmpty(val, fallback string) string {
	return shared.FirstNonEmpty(val, fallback)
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
	return shared.IsLoopbackHost(addr)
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

// ParseXrayMajorMinor extracts major and minor numeric components from coreVersion (e.g. "v26.12.22").
func ParseXrayMajorMinor(coreVersion string) (int, int, bool) {
	v := strings.TrimSpace(strings.TrimPrefix(coreVersion, "v"))
	if v == "" {
		return 0, 0, false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	majorPart := strings.SplitN(strings.SplitN(parts[0], "-", 2)[0], "+", 2)[0]
	minorPart := strings.SplitN(strings.SplitN(parts[1], "-", 2)[0], "+", 2)[0]
	major, err1 := strconv.Atoi(majorPart)
	minor, err2 := strconv.Atoi(minorPart)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// SupportsXrayVersionAtLeast reports whether coreVersion is >= wantMajor.wantMinor.
func SupportsXrayVersionAtLeast(coreVersion string, wantMajor, wantMinor int) bool {
	major, minor, ok := ParseXrayMajorMinor(coreVersion)
	if !ok {
		return false
	}
	return major > wantMajor || (major == wantMajor && minor >= wantMinor)
}

// SupportsXrayUdpHop reports whether coreVersion supports Xray 26.10+ udphop finalmask.
func SupportsXrayUdpHop(coreVersion string) bool {
	return SupportsXrayVersionAtLeast(coreVersion, 26, 10)
}

// SupportsXrayFlatOutbounds reports whether coreVersion >= 26.12, where Xray removed nested vnext/servers
// in client outbound settings in favor of flat address/port/credential fields directly inside settings.
func SupportsXrayFlatOutbounds(coreVersion string) bool {
	return SupportsXrayVersionAtLeast(coreVersion, 26, 12)
}

func firstMapElement(raw interface{}) map[string]interface{} {
	switch s := raw.(type) {
	case []interface{}:
		if len(s) > 0 {
			if m, ok := s[0].(map[string]interface{}); ok {
				return m
			}
		}
	case []map[string]interface{}:
		if len(s) > 0 {
			return s[0]
		}
	}
	return nil
}

// FlattenLegacyXrayOutboundSettings converts deprecated Xray vnext/servers client outbound settings
// into Xray 26.12+ flat settings while leaving other protocols and already-flat objects untouched.
func FlattenLegacyXrayOutboundSettings(proto string, settings map[string]interface{}) map[string]interface{} {
	if settings == nil {
		return nil
	}
	pLower := strings.ToLower(strings.TrimSpace(proto))
	flat := CloneMap(settings)

	switch pLower {
	case "vless", "vmess":
		if rec := firstMapElement(flat["vnext"]); rec != nil {
			copyIfMissing(flat, rec, "address", "port")
			if user := firstMapElement(rec["users"]); user != nil {
				copyIfMissing(flat, user, "id", "encryption", "flow", "security", "level", "email")
			}
		}
		delete(flat, "vnext")
		delete(flat, "users")
		delete(flat, "alterId")
	case "trojan", "shadowsocks", "ss", "socks", "socks5", "http", "https":
		if srv := firstMapElement(flat["servers"]); srv != nil {
			copyIfMissing(flat, srv, "address", "port", "password", "method", "level", "email", "user", "pass")
			if user := firstMapElement(srv["users"]); user != nil {
				copyIfMissing(flat, user, "user", "pass", "level", "email")
			}
		}
		delete(flat, "servers")
	}
	return flat
}

func copyIfMissing(dst, src map[string]interface{}, keys ...string) {
	for _, k := range keys {
		if _, exists := dst[k]; exists {
			continue
		}
		if v, ok := src[k]; ok && v != nil {
			if s, isStr := v.(string); isStr && s == "" {
				continue
			}
			dst[k] = v
		}
	}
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
	return shared.ToInt(raw, 0)
}
