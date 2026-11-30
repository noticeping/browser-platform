//go:build unix

package selfupdate

import (
	"os"
	"syscall"
)

func ExecSelf(exePath string) error {
	return syscall.Exec(exePath, os.Args, os.Environ())
}
