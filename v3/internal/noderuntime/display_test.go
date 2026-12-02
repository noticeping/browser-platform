package noderuntime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHeadlessDriverPrepare(t *testing.T) {
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	plan, err := (HeadlessDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir})
	if err != nil {
		t.Fatal(err)
	}
	if (HeadlessDriver{}).Name() != "headless" || (HeadlessDriver{}).Capabilities() != (DisplayCapabilities{}) || plan.Name != "headless" || plan.SocketPath != "" {
		t.Fatalf("headless driver result = plan=%+v capabilities=%+v", plan, (HeadlessDriver{}).Capabilities())
	}
	info, err := os.Stat(runtimeDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("runtime directory mode = %v, %v", info, err)
	}
	if _, err := (HeadlessDriver{}).Prepare(DisplaySpec{}); err == nil {
		t.Fatal("headless driver accepted an empty runtime directory")
	}
}
