//go:build windows

package vpnhttps

import (
	"errors"
	"os/exec"
	"syscall"
)

const (
	processQueryLimitedInformation = 0x1000
	stillActive                    = 259
	createNewProcessGroup          = 0x00000200
	createNoWindow                 = 0x08000000
)

// PIDAlive reports whether a process with this id exists.
func PIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

// Terminate is not available on Windows: the worker is stopped through its
// stop file, so that it can close the relay connection cleanly.
func Terminate(int) error {
	return errors.New("not supported on Windows")
}

// detach starts cmd without a console window, in its own process group, so
// it survives the console (or the scheduled task) that started it.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNewProcessGroup | createNoWindow}
}
