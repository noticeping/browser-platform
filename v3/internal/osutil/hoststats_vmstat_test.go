package osutil

import (
	"strings"
	"testing"
)

func TestParseDarwinVMStatAppleSiliconAndFallback(t *testing.T) {
	// Real 8 GiB Apple Silicon MacBook Air vm_stat output (16384-byte pages).
	sample := `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               35126.
Pages active:                            151302.
Pages inactive:                          148574.
Pages speculative:                         1999.
Pages throttled:                              0.
Pages wired down:                         88903.
Pages purgeable:                          11250.
File-backed pages:                       112107.
Anonymous pages:                         189768.
Pages stored in compressor:              227912.
Pages occupied by compressor:             62692.
`
	const total8GiB = 8 * 1024 * bytesPerMiB
	usedMiB, ok := parseDarwinVMStat(strings.NewReader(sample), total8GiB)
	if !ok {
		t.Fatal("expected parseDarwinVMStat to succeed on Apple Silicon sample")
	}
	// App (189768 - 11250) + Wired (88903) + Compressor (62692) = 330113 pages * 16384 / 1048576 = 5158 MiB.
	if usedMiB != 5158 {
		t.Fatalf("Apple Silicon usedMiB = %d, want 5158 (free ~3034 MiB)", usedMiB)
	}
	freeMiB := total8GiB/bytesPerMiB - usedMiB
	if freeMiB < 2500 {
		t.Fatalf("expected reclaimable memory > 2500 MiB, got %d MiB", freeMiB)
	}

	// Fallback path without "Anonymous pages" (4096-byte Intel pages).
	fallback := `Mach Virtual Memory Statistics: (page size of 4096 bytes)
Pages free:                               50000.
Pages inactive:                          400000.
Pages speculative:                        10000.
Pages purgeable:                          40000.
`
	const total4GiB = 4 * 1024 * bytesPerMiB
	fallbackUsed, ok := parseDarwinVMStat(strings.NewReader(fallback), total4GiB)
	if !ok {
		t.Fatal("expected fallback parseDarwinVMStat to succeed")
	}
	// Available = 500000 * 4096 / 1 MiB = 1953 MiB -> Used = 2142 MiB.
	if fallbackUsed < 2140 || fallbackUsed > 2145 {
		t.Fatalf("fallback usedMiB = %d, want ~2142", fallbackUsed)
	}

	if _, ok := parseDarwinVMStat(strings.NewReader("invalid"), total8GiB); ok {
		t.Fatal("expected invalid vm_stat to return ok=false")
	}
}
