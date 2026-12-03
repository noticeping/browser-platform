//go:build unix

package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"browser-platform/v3/internal/engines"
)

func TestNativeHeadlessEphemeralProcessCleanup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process-group child check uses /proc")
	}
	root := t.TempDir()
	sessionDir := filepath.Join(root, "session")
	runtimeDir := filepath.Join(sessionDir, "runtime")
	profileDir := filepath.Join(sessionDir, "profile")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	childPIDPath := filepath.Join(root, "child.pid")
	t.Setenv("BP_TEST_CHILD_PID", childPIDPath)
	t.Setenv("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")
	engineRoot := filepath.Join(root, "engines")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	enginePath := filepath.Join(engineRoot, "browser.sh")
	if err := os.WriteFile(enginePath, []byte("#!/bin/sh\nsleep 60 &\nprintf '%s' \"$!\" > \"$BP_TEST_CHILD_PID\"\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "ephemeral-test", RuntimeDir: runtimeDir, ProfileDir: profileDir,
		DisplayDriver: "headless", Ephemeral: true,
		Launch: engines.LaunchSpec{ExecutableRel: "browser.sh"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var record EphemeralProcRecord
	encoded, err := os.ReadFile(filepath.Join(runtimeDir, "proc.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &record); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(runtimeDir, "proc.json"))
	if err != nil || info.Mode().Perm() != 0o600 || record.PGID != record.PID || record.CreatedAt == 0 {
		t.Fatalf("process record = %+v, file mode %v, error %v", record, info, err)
	}
	var childPID int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if content, readErr := os.ReadFile(childPIDPath); readErr == nil {
			childPID, err = strconv.Atoi(string(content))
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatal("browser child process did not start")
	}
	if err := CleanupEphemeralProcDir(sessionDir); err != nil {
		t.Fatal(err)
	}
	if !waitForLinuxProcessExit(childPID, 3*time.Second) {
		t.Fatalf("ephemeral child process %d survived process-group cleanup", childPID)
	}
	if err := os.RemoveAll(sessionDir); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handle.WaitExit():
	case <-time.After(2 * time.Second):
		t.Fatal("native headless handle did not finish after process cleanup")
	}
}

func TestNativeDirectWaitsForProcessGroupBeforeExitEvent(t *testing.T) {
	root := t.TempDir()
	runtimeDir := filepath.Join(root, "runtime")
	profileDir := filepath.Join(root, "profile")
	engineRoot := filepath.Join(root, "engines")
	for _, dir := range []string{runtimeDir, profileDir, engineRoot} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	markerPath := filepath.Join(root, "child-finished")
	t.Setenv("BP_TEST_DIRECT_DRAIN_MARKER", markerPath)
	t.Setenv("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")
	if err := os.WriteFile(filepath.Join(engineRoot, "browser.sh"), []byte("#!/bin/sh\n(sleep 0.15; printf finished > \"$BP_TEST_DIRECT_DRAIN_MARKER\") &\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "direct-drain", RuntimeDir: runtimeDir, ProfileDir: profileDir, EngineRoot: engineRoot,
		DisplayDriver: "direct", Launch: engines.LaunchSpec{ExecutableRel: "browser.sh"},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-handle.WaitExit():
	case <-time.After(4 * time.Second):
		t.Fatal("direct browser process group did not drain")
	}
	if data, err := os.ReadFile(markerPath); err != nil || string(data) != "finished" {
		t.Fatalf("direct child process did not finish before ExitEvent: %q, %v", data, err)
	}
}

func waitForLinuxProcessExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true
		}
		stat, readErr := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
		if readErr == nil {
			fields := strings.Fields(string(stat[strings.LastIndex(string(stat), ")")+2:]))
			if len(fields) > 0 && fields[0] == "Z" {
				return true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}
