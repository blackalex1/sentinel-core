package supervisor

import (
	"strconv"
	"strings"
)

const (
	capNetBindService = uintptr(10) // CAP_NET_BIND_SERVICE: bind privileged ports (< 1024)
	capNetAdmin       = uintptr(12) // CAP_NET_ADMIN: network interface / TUN / routing setup
)

// parseProcStatusCaps extracts CapPrm and CapBnd hex bitmasks from /proc/self/status text.
func parseProcStatusCaps(statusText string) (capPrm uint64, capBnd uint64, ok bool) {
	var hasPrm, hasBnd bool
	for _, line := range strings.Split(statusText, "\n") {
		key, val, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		hexVal := strings.TrimSpace(val)
		switch key {
		case "CapPrm":
			parsed, err := strconv.ParseUint(hexVal, 16, 64)
			if err == nil {
				capPrm = parsed
				hasPrm = true
			}
		case "CapBnd":
			parsed, err := strconv.ParseUint(hexVal, 16, 64)
			if err == nil {
				capBnd = parsed
				hasBnd = true
			}
		}
		if hasPrm && hasBnd {
			return capPrm, capBnd, true
		}
	}
	return 0, 0, false
}

// selectAllowedAmbientCaps returns the subset of strictly allowlisted proxy capabilities
// that are already present in both the process's Permitted and Bounding capability masks.
func selectAllowedAmbientCaps(capPrm, capBnd uint64) []uintptr {
	allowed := []uintptr{capNetBindService, capNetAdmin}
	var out []uintptr
	for _, capID := range allowed {
		mask := uint64(1) << capID
		if (capPrm&mask) != 0 && (capBnd&mask) != 0 {
			out = append(out, capID)
		}
	}
	return out
}
