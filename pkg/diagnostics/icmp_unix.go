//go:build !windows

package diagnostics

import "os/exec"

func applyHiddenWindowAttr(_ *exec.Cmd) {}
