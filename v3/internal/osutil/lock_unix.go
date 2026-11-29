//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package osutil

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func (lock *FileLock) Unlock() error {
	if err := unix.Flock(int(lock.file.Fd()), unix.LOCK_UN); err != nil {
		lock.file.Close()
		return err
	}
	return lock.file.Close()
}
