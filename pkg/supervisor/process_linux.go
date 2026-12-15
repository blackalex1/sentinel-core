//go:build linux && !android

package supervisor

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

const (
	prGetSecurebits              = 0x1b // PR_GET_SECUREBITS
	prCapAmbient                 = 0x2f // PR_CAP_AMBIENT
	prCapAmbientIsSet            = 0x1  // PR_CAP_AMBIENT_IS_SET
	secbitNoroot                 = uintptr(1 << 0)
	secbitNoCapAmbientRaise      = uintptr(1 << 6)
	secbitNoCapAmbientRaiseLockd = uintptr(1 << 7)
)

func resolveAllowedAmbientCaps() []uintptr {
	secbits, _, secErr := syscall.Syscall6(syscall.SYS_PRCTL, prGetSecurebits, 0, 0, 0, 0, 0)
	// Root keeps permitted capabilities across execve unless SECBIT_NOROOT is active.
	if os.Geteuid() == 0 && (secErr != 0 || (secbits&secbitNoroot) == 0) {
		return nil
	}
	if secErr == 0 && (secbits&(secbitNoCapAmbientRaise|secbitNoCapAmbientRaiseLockd)) != 0 {
		return nil
	}

	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil
	}
	capPrm, capBnd, ok := parseProcStatusCaps(string(raw))
	if !ok {
		return nil
	}

	candidates := selectAllowedAmbientCaps(capPrm, capBnd)
	if len(candidates) == 0 {
		return nil
	}

	var supported []uintptr
	for _, capID := range candidates {
		// Verify kernel/seccomp permits PR_CAP_AMBIENT queries before attaching to SysProcAttr.
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientIsSet, capID, 0, 0, 0)
		if errno == 0 {
			supported = append(supported, capID)
		}
	}
	return supported
}

func setSysProcAttr(cmd *exec.Cmd, withAmbient bool) {
	attr := &syscall.SysProcAttr{
		Setpgid: true,
	}
	if withAmbient {
		if caps := resolveAllowedAmbientCaps(); len(caps) > 0 {
			attr.AmbientCaps = caps
		}
	}
	cmd.SysProcAttr = attr
}

func hasAmbientCaps(cmd *exec.Cmd) bool {
	return cmd != nil && cmd.SysProcAttr != nil && len(cmd.SysProcAttr.AmbientCaps) > 0
}

func shouldRetryWithoutAmbientCaps(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS)
}

func attachProcessCleanup(_ *exec.Cmd) {}

func releaseProcessCleanup(_ *exec.Cmd) {}
