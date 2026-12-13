package diagnostics

import (
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"
)

func TestCheckPortBind_PermissionDeniedVsBusy(t *testing.T) {
	origTCP := tcpListenFn
	origUDP := udpListenFn
	defer func() {
		tcpListenFn = origTCP
		udpListenFn = origUDP
	}()

	tcpListenFn = func(addr string) (io.Closer, error) {
		return nil, syscall.EACCES
	}
	msgPerm := CheckPortBind(443, false, "en", false)
	if !strings.Contains(msgPerm, "CAP_NET_BIND_SERVICE") {
		t.Fatalf("expected CAP_NET_BIND_SERVICE in permission error, got: %q", msgPerm)
	}

	tcpListenFn = func(addr string) (io.Closer, error) {
		return nil, fmt.Errorf("listen tcp 0.0.0.0:443: bind: address already in use")
	}
	msgBusy := CheckPortBind(443, false, "en", false)
	if !strings.Contains(msgBusy, "already in use") {
		t.Fatalf("expected 'already in use' in busy error, got: %q", msgBusy)
	}
}
