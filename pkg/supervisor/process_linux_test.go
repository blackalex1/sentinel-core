//go:build linux && !android

package supervisor

import (
	"os/exec"
	"testing"
)

func TestSetSysProcAttrLinuxSafety(t *testing.T) {
	cmd := exec.Command("/bin/true")
	setSysProcAttr(cmd, true)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid {
		t.Fatalf("expected Setpgid=true")
	}
	for _, c := range cmd.SysProcAttr.AmbientCaps {
		if c != capNetBindService && c != capNetAdmin {
			t.Fatalf("unexpected ambient capability %d propagated", c)
		}
	}

	cmdNoAmb := exec.Command("/bin/true")
	setSysProcAttr(cmdNoAmb, false)
	if len(cmdNoAmb.SysProcAttr.AmbientCaps) != 0 {
		t.Fatalf("expected no ambient caps when withAmbient=false, got %v", cmdNoAmb.SysProcAttr.AmbientCaps)
	}
}
