//go:build windows

package osutil

import (
	"os"

	"golang.org/x/sys/windows"
)

func lockFile(file *os.File) error {
	overlapped := new(windows.Overlapped)
	if err := windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped); err != nil {
		return err
	}
	return nil
}

func (lock *FileLock) Unlock() error {
	if err := windows.UnlockFileEx(windows.Handle(lock.file.Fd()), 0, 1, 0, new(windows.Overlapped)); err != nil {
		lock.file.Close()
		return err
	}
	return lock.file.Close()
}
