//go:build windows

package diagnostics

import (
	"os/exec"
	"syscall"
)

func applyHiddenWindowAttr(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: 0x08000000, // CREATE_NO_WINDOW
		}
	}
}
