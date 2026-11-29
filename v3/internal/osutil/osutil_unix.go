//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package osutil

import (
	"os"
	"path/filepath"
)

func ensurePrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return &os.PathError{Op: "chmod", Path: path, Err: os.ErrInvalid}
	}
	return os.Chmod(path, 0o700)
}

func VerifyLocalFS(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return &os.PathError{Op: "stat", Path: dir, Err: os.ErrInvalid}
	}
	return verifyLocalFS(filepath.Clean(dir))
}
