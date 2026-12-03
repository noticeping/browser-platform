package osutil

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type FileLock struct {
	file *os.File
}

func RejectNetworkFS(path string) error {
	return VerifyLocalFS(path)
}

func EnsurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return ensurePrivateDir(path)
}

func LockFile(path string) (*FileLock, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(file); err != nil {
		file.Close()
		return nil, err
	}
	return &FileLock{file: file}, nil
}

func AtomicReplaceDir(stagingDir, targetDir string) error {
	stagingDir, err := filepath.Abs(stagingDir)
	if err != nil {
		return err
	}
	targetDir, err = filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(targetDir)
	if filepath.Dir(stagingDir) != parent || stagingDir == targetDir {
		return fmt.Errorf("staging and target directories must share a parent")
	}
	if info, err := os.Lstat(stagingDir); err != nil || !info.IsDir() {
		if err != nil {
			return err
		}
		return fmt.Errorf("staging path is not a directory")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), ".bp-backup-") {
			continue
		}
		if err := removeBackupDir(filepath.Join(parent, entry.Name())); err != nil {
			return err
		}
	}
	info, err := os.Lstat(targetDir)
	if os.IsNotExist(err) {
		return os.Rename(stagingDir, targetDir)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("target path is not a directory")
	}
	backupDir, err := os.MkdirTemp(parent, ".bp-backup-*")
	if err != nil {
		return err
	}
	if err := os.Remove(backupDir); err != nil {
		return err
	}
	if err := os.Rename(targetDir, backupDir); err != nil {
		return err
	}
	if err := os.Rename(stagingDir, targetDir); err != nil {
		if restoreErr := os.Rename(backupDir, targetDir); restoreErr != nil {
			return fmt.Errorf("replace directory: %v; restore backup: %w", err, restoreErr)
		}
		return err
	}
	return removeBackupDir(backupDir)
}

func removeBackupDir(path string) error {
	if runtime.GOOS == "windows" {
		err := filepath.WalkDir(path, func(name string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			mode := os.FileMode(0o600)
			if entry.IsDir() {
				mode = 0o700
			}
			return os.Chmod(name, mode)
		})
		if err != nil {
			return err
		}
	}
	return os.RemoveAll(path)
}
