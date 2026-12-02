package noderuntime

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOccupiedAbstractX11Displays(t *testing.T) {
	procNetUnix := "Num RefCount Protocol Flags Type St Inode Path\n" +
		"000: 00000002 00000000 00010000 0001 01 12345 @/tmp/.X11-unix/X589\n" +
		"001: 00000002 00000000 00010000 0001 01 12346 @/tmp/.X11-unix/Xnot-a-number\n" +
		"002: 00000002 00000000 00010000 0001 01 12347 /tmp/.X11-unix/X590\n"
	if occupied := occupiedAbstractX11Displays(procNetUnix); !occupied[589] || occupied[590] {
		t.Fatalf("parsed abstract X11 displays = %#v", occupied)
	}
	if runtime.GOOS != "linux" {
		t.Skip("abstract Unix sockets are Linux-specific")
	}

	listener, err := net.Listen("unix", "\x00/tmp/.X11-unix/X589")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	data, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		t.Fatal(err)
	}
	if occupied := occupiedAbstractX11Displays(string(data)); !occupied[589] {
		t.Fatalf("real /proc/net/unix did not include abstract display 589: %#v", occupied)
	}

	displayMu.Lock()
	previousDisplay := nextDisplay
	nextDisplay = 589
	displayMu.Unlock()
	defer func() {
		displayMu.Lock()
		nextDisplay = previousDisplay
		displayMu.Unlock()
	}()
	if got := allocDisplayNumber(); got == ":589" {
		t.Fatalf("allocDisplayNumber() selected occupied abstract display %s", got)
	}
}

func TestAppendSystemCJKFontsIncludesSysroot(t *testing.T) {
	sysroot := t.TempDir()
	fontDir := filepath.Join(sysroot, "usr", "share", "fonts", "opentype", "noto")
	if err := os.MkdirAll(fontDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BP_SYSROOT", " "+sysroot+" ")

	tag := "<dir>" + fontDir + "</dir>"
	config := appendSystemCJKFonts("<fontconfig></fontconfig>")
	if !strings.Contains(config, tag) {
		t.Fatalf("fontconfig did not include sysroot directory %q: %s", fontDir, config)
	}
	if got := strings.Count(appendSystemCJKFonts(config), tag); got != 1 {
		t.Fatalf("sysroot font directory was injected %d times", got)
	}
}
