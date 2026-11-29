//go:build linux

package osutil

import (
	"strings"
	"testing"
)

func TestReadMeminfoUsesAvailableAndFreeFallback(t *testing.T) {
	total, used := readMeminfo(strings.NewReader("MemTotal: 2048000 kB\nMemAvailable: 512000 kB\nMemFree: 768000 kB\n"))
	if total != 2000 || used != 1500 {
		t.Fatalf("available memory parse = %d/%d MiB", total, used)
	}
	total, used = readMeminfo(strings.NewReader("MemTotal: 2048000 kB\nMemFree: 256000 kB\n"))
	if total != 2000 || used != 1750 {
		t.Fatalf("free-memory fallback = %d/%d MiB", total, used)
	}
}
