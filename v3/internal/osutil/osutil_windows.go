//go:build windows

package osutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func ensurePrivateDir(string) error {
	return nil
}

func VerifyLocalFS(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return &os.PathError{Op: "stat", Path: dir, Err: os.ErrInvalid}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if strings.HasPrefix(abs, `\\`) && (!strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(strings.ToUpper(abs), `\\?\UNC\`)) {
		return fmt.Errorf("UNC paths are not supported")
	}
	volume := filepath.VolumeName(abs)
	root := volume + `\`
	rootPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	switch windows.GetDriveType(rootPtr) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK:
	default:
		return fmt.Errorf("path is not on a local drive")
	}
	file, err := os.CreateTemp(dir, ".bp-write-check-*")
	if err != nil {
		return err
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Remove(name)
}
