//go:build !windows && (!linux || android)

package supervisor

import (
	"os/exec"
	"syscall"
)

func setSysProcAttr(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func hasAmbientCaps(_ *exec.Cmd) bool {
	return false
}

func shouldRetryWithoutAmbientCaps(_ error) bool {
	return false
}
