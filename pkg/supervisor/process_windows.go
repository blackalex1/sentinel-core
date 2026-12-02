//go:build windows

package supervisor

import (
	"os/exec"
	"syscall"
)

func setSysProcAttr(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000 | 0x00000200, // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
	}
}

func hasAmbientCaps(_ *exec.Cmd) bool {
	return false
}

func shouldRetryWithoutAmbientCaps(_ error) bool {
	return false
}
