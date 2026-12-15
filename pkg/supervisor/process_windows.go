//go:build windows

package supervisor

import (
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var activeProcessJobs sync.Map // map[*exec.Cmd]windows.Handle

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

// attachProcessCleanup binds the started child process to a Windows Job Object configured
// with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so the child terminates automatically if the parent dies.
func attachProcessCleanup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil || job == 0 {
		return
	}

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return
	}

	procHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return
	}
	defer func() { _ = windows.CloseHandle(procHandle) }()

	if err := windows.AssignProcessToJobObject(job, procHandle); err != nil {
		_ = windows.CloseHandle(job)
		return
	}
	activeProcessJobs.Store(cmd, job)
}

func releaseProcessCleanup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if val, ok := activeProcessJobs.LoadAndDelete(cmd); ok {
		if job, isHandle := val.(windows.Handle); isHandle && job != 0 {
			_ = windows.CloseHandle(job)
		}
	}
}
