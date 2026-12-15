//go:build !windows

package sysproc

import (
	"os/exec"
	"testing"
)

func TestHideWindow(t *testing.T) {
	HideWindow(nil)

	cmd := exec.Command("echo", "ok")
	HideWindow(cmd)
}
