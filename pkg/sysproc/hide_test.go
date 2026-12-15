package sysproc

import (
	"os/exec"
	"runtime"
	"testing"
)

func TestHideWindow(t *testing.T) {
	HideWindow(nil)

	cmd := exec.Command("echo", "ok")
	HideWindow(cmd)

	if runtime.GOOS == "windows" {
		if cmd.SysProcAttr == nil || (cmd.SysProcAttr.CreationFlags&0x08000000) == 0 {
			t.Fatalf("expected CREATE_NO_WINDOW flag to be set on Windows, got %+v", cmd.SysProcAttr)
		}
	}
}
