//go:build !unix

package noderuntime

import (
	"os/exec"
	"time"
)

func configureEphemeralProcessGroup(*exec.Cmd) {}

func processGroupID(*exec.Cmd) int { return 0 }

func terminateProcessGroup(int, time.Duration) error { return nil }

func killProcessGroup(int) error { return nil }
