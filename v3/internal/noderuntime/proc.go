package noderuntime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type EphemeralProcRecord struct {
	PGID        int   `json:"pgid"`
	PID         int   `json:"pid"`
	DisplayPGID int   `json:"display_pgid,omitempty"`
	CreatedAt   int64 `json:"created_at"`
}

func WriteEphemeralProcRecord(runtimeDir string, rec EphemeralProcRecord) error {
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(runtimeDir, ".proc-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(encoded); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, filepath.Join(runtimeDir, "proc.json"))
}

func CleanupEphemeralProcDir(sessionDir string) error {
	encoded, err := os.ReadFile(filepath.Join(sessionDir, "runtime", "proc.json"))
	if errors.Is(err, os.ErrNotExist) {
		encoded, err = os.ReadFile(filepath.Join(sessionDir, "proc.json"))
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var record EphemeralProcRecord
	if err := json.Unmarshal(encoded, &record); err != nil {
		return err
	}
	var cleanupErr error
	if record.PGID > 1 {
		cleanupErr = errors.Join(cleanupErr, terminateProcessGroup(record.PGID, 5*time.Second))
	}
	if record.DisplayPGID > 1 && record.DisplayPGID != record.PGID {
		cleanupErr = errors.Join(cleanupErr, terminateProcessGroup(record.DisplayPGID, 5*time.Second))
	}
	return cleanupErr
}
