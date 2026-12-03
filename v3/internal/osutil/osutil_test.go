package osutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsurePrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %04o, want 0700", info.Mode().Perm())
	}
}

func TestVerifyLocalFS(t *testing.T) {
	if err := VerifyLocalFS(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyLocalFS(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing directory was accepted")
	}
}

func TestLockFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.lock")
	first, err := LockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := LockFile(path); err == nil {
		second.Unlock()
		t.Fatal("a competing lock was acquired")
	}
	if err := first.Unlock(); err != nil {
		t.Fatal(err)
	}
	second, err := LockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestAtomicReplaceDir(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "profile")
	staging := filepath.Join(parent, "staging")
	for dir, files := range map[string]map[string]string{
		target:  {"old.txt": "old", "nested/old.txt": "old"},
		staging: {"Cookies": "new", "nested/Cookies": "new"},
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	staleBackup := filepath.Join(parent, ".bp-backup-orphan")
	if err := os.Mkdir(staleBackup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleBackup, "stale.txt"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicReplaceDir(staging, target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleBackup); !os.IsNotExist(err) {
		t.Fatalf("stale backup remains, stat error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("old file remains, stat error = %v", err)
	}
	for _, name := range []string{"Cookies", filepath.Join("nested", "Cookies")} {
		data, err := os.ReadFile(filepath.Join(target, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "new" {
			t.Fatalf("%s = %q, want new", name, data)
		}
	}
}

func TestHostStats(t *testing.T) {
	stats := HostStats(t.TempDir())
	if runtime.GOOS == "windows" {
		if stats != (HostTelemetry{}) {
			t.Fatalf("Windows host stats = %#v", stats)
		}
		return
	}
	if stats.DiskTotalMiB == 0 || stats.DiskUsedMiB > stats.DiskTotalMiB {
		t.Fatalf("disk telemetry = %#v", stats)
	}
	if runtime.GOOS == "linux" && (stats.MemTotalMiB == 0 || stats.MemUsedMiB > stats.MemTotalMiB) {
		t.Fatalf("memory telemetry = %#v", stats)
	}
}
