//go:build !unix && !windows

package noderuntime

import (
	"os/exec"
	"time"
)

func configureEphemeralProcessGroup(*exec.Cmd) {}

func configureManagedProcess(*exec.Cmd, bool) {}

func attachManagedProcess(*exec.Cmd, bool) (uintptr, uint64, error) { return 0, 0, nil }

func drainManagedProcess(uintptr, *exec.Cmd, bool, bool) error { return nil }

func killManagedProcess(uintptr, *exec.Cmd, bool) error { return nil }

func gracefulStopProcess(int) error { return nil }

func cleanupEphemeralProcRecord(EphemeralProcRecord) error { return nil }

func processGroupID(*exec.Cmd) int { return 0 }

func terminateProcessGroup(int, time.Duration) error { return nil }

func killProcessGroup(int) error { return nil }
