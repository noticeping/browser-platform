package osutil

import (
	"io/fs"
	"math"
	"path/filepath"
)

func DirSizeMiB(path string) uint64 {
	var total uint64
	err := filepath.WalkDir(path, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		total += uint64(info.Size())
		return nil
	})
	if err != nil || total == 0 {
		return 0
	}
	return uint64(math.Ceil(float64(total) / (1024 * 1024)))
}
