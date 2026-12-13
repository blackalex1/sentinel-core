package diagnostics

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// PortCheckResult represents the status of a checked local port
type PortCheckResult struct {
	Port   int    `json:"port"`
	IsFree bool   `json:"isFree"`
	Error  string `json:"error,omitempty"`
}

var (
	tcpListenFn = func(addr string) (io.Closer, error) {
		return net.Listen("tcp4", addr)
	}
	udpListenFn = func(addr string) (io.Closer, error) {
		return net.ListenPacket("udp4", addr)
	}
)

// IsPortPermissionError returns true when binding a port failed due to missing privileges / CAP_NET_BIND_SERVICE.
func IsPortPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if os.IsPermission(err) || errors.Is(err, syscall.EACCES) {
		return true
	}
	var sysErr syscall.Errno
	if errors.As(err, &sysErr) && (sysErr == syscall.EACCES || sysErr == 10013) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "permission denied") || strings.Contains(lower, "access is denied")
}

// CheckPortBind verifies OS socket availability for a port on 0.0.0.0 across TCP (unless udpOnly) and UDP.
func CheckPortBind(port int, udpOnly bool, lang string, isHop bool) string {
	loc := i18n.Locale(strings.TrimSpace(lang))
	if loc == "" {
		loc = i18n.GetLocale()
	}
	if port <= 0 || port > 65535 {
		return i18n.T(loc, "PORT_ERR_RANGE", port)
	}

	addr := fmt.Sprintf("0.0.0.0:%d", port)
	if !udpOnly {
		ln, err := tcpListenFn(addr)
		if err != nil {
			if IsPortPermissionError(err) {
				return i18n.T(loc, "PORT_ERR_PERM", port)
			}
			return i18n.T(loc, "PORT_ERR_TCP_IN_USE", port)
		}
		_ = ln.Close()
	}

	pc, err := udpListenFn(addr)
	if err != nil {
		if IsPortPermissionError(err) {
			return i18n.T(loc, "PORT_ERR_PERM", port)
		}
		if isHop {
			return i18n.T(loc, "PORT_ERR_HOP_UDP_IN_USE", port)
		}
		return i18n.T(loc, "PORT_ERR_UDP_IN_USE", port)
	}
	_ = pc.Close()
	return ""
}

// IsPortAvailable checks if a TCP port can be bound locally on 127.0.0.1
func IsPortAvailable(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// CheckPorts checks an array of ports and returns detailed diagnostics
func CheckPorts(ports []int) []PortCheckResult {
	results := make([]PortCheckResult, 0, len(ports))
	for _, p := range ports {
		free := IsPortAvailable(p)
		res := PortCheckResult{
			Port:   p,
			IsFree: free,
		}
		if !free {
			res.Error = i18n.TGlobal("PORT_ERR_PROCESS_IN_USE", p)
		}
		results = append(results, res)
	}
	return results
}

// PickFreePort finds a random free port in [20000, 65535] that is neither in usedPorts nor busy in OS.
func PickFreePort(usedPorts map[int]bool) (int, error) {
	var b [2]byte
	startOffset := 0
	if _, err := rand.Read(b[:]); err == nil {
		startOffset = int(binary.BigEndian.Uint16(b[:])) % 30001
	}
	startPort := 20000 + startOffset
	for p := startPort; p <= 65535; p++ {
		if usedPorts[p] || p == 10085 {
			continue
		}
		if CheckPortBind(p, false, "en", false) == "" {
			return p, nil
		}
	}
	for p := 20000; p < startPort; p++ {
		if usedPorts[p] || p == 10085 {
			continue
		}
		if CheckPortBind(p, false, "en", false) == "" {
			return p, nil
		}
	}
	return 0, fmt.Errorf("failed to find a free port")
}

// CheckRemoteReachable tests if a remote host:port can establish a TCP handshake
func CheckRemoteReachable(host string, port int, timeout time.Duration) (bool, time.Duration, error) {
	start := time.Now()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, 0, err
	}
	latency := time.Since(start)
	_ = conn.Close()
	return true, latency, nil
}
