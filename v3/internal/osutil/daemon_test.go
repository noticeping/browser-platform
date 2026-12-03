package osutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaybeDetachDaemonStartsChildAndCapturesLog(t *testing.T) {
	if os.Getenv("BP_DAEMON_DETACHED") == "1" {
		if _, err := MaybeDetachDaemon(t.TempDir(), true, os.Stdout); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Setenv("BP_DAEMON_DETACHED", "")
	dir := filepath.Join(t.TempDir(), "daemon")
	var output bytes.Buffer
	detached, err := MaybeDetachDaemon(dir, true, &output)
	if err != nil || !detached {
		t.Fatalf("MaybeDetachDaemon = %t, %v", detached, err)
	}
	if !strings.Contains(output.String(), "Started detached daemon (pid ") || strings.Contains(output.String(), "(pid -1)") || strings.Contains(output.String(), "(pid 0)") {
		t.Fatalf("parent output = %q", output.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		log, err := os.ReadFile(filepath.Join(dir, "daemon.log"))
		if err == nil && strings.Contains(string(log), "Detached daemon process started") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("detached child did not write daemon.log")
}
