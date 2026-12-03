//go:build windows

package selfupdate

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

func ExecSelf(exePath string) error {
	command := exec.Command(exePath, os.Args[1:]...)
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	if err := command.Start(); err != nil {
		return err
	}
	_ = command.Process.Release()
	return nil
}
