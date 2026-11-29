//go:build linux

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
	switch uint64(stat.Type) {
	case 0x6969, 0x517b, 0xfe534d42, 0xff534d42, 0x01021997:
		return fmt.Errorf("network filesystem is not supported")
	}
	return nil
}
