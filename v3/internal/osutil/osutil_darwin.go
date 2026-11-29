//go:build darwin

package osutil

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func verifyLocalFS(dir string) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return err
	}
	if stat.Flags&unix.MNT_LOCAL == 0 {
		return fmt.Errorf("network filesystem is not supported")
	}
	return nil
}
