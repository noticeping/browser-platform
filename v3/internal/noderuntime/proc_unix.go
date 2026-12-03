//go:build unix

package noderuntime

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

func configureEphemeralProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func configureManagedProcess(cmd *exec.Cmd, enabled bool) {
	if enabled {
		configureEphemeralProcessGroup(cmd)
	}
}

func attachManagedProcess(*exec.Cmd, bool) (uintptr, uint64, error) { return 0, 0, nil }

func drainManagedProcess(_ uintptr, cmd *exec.Cmd, enabled, ephemeral bool) error {
	if !enabled {
		return nil
	}
	pgid := processGroupID(cmd)
	if ephemeral {
		if err := killProcessGroup(pgid); err != nil {
			return err
		}
		return waitProcessGroup(pgid, time.Second)
	}
	err := waitProcessGroup(pgid, 3*time.Second)
	if err == nil {
		return nil
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err := killProcessGroup(pgid); err != nil {
		return err
	}
	return waitProcessGroup(pgid, time.Second)
}

func killManagedProcess(_ uintptr, cmd *exec.Cmd, grouped bool) error {
	if grouped {
		return killProcessGroup(processGroupID(cmd))
	}
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func gracefulStopProcess(pid int) error {
	if pid <= 1 {
		return nil
	}
	err := syscall.Kill(pid, syscall.SIGTERM)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func cleanupEphemeralProcRecord(record EphemeralProcRecord) error {
	var cleanupErr error
	if record.PGID > 1 {
		cleanupErr = errors.Join(cleanupErr, terminateProcessGroup(record.PGID, 5*time.Second))
	}
	if record.DisplayPGID > 1 && record.DisplayPGID != record.PGID {
		cleanupErr = errors.Join(cleanupErr, terminateProcessGroup(record.DisplayPGID, 5*time.Second))
	}
	return cleanupErr
}

func processGroupID(cmd *exec.Cmd) int {
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	return cmd.Process.Pid
}

func killProcessGroup(pgid int) error {
	if pgid <= 1 {
		return nil
	}
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func terminateProcessGroup(pgid int, timeout time.Duration) error {
	if pgid <= 1 {
		return nil
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	waitErr := waitProcessGroup(pgid, timeout)
	if waitErr == nil {
		return nil
	}
	if !errors.Is(waitErr, context.DeadlineExceeded) {
		return waitErr
	}
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	return waitProcessGroup(pgid, time.Second)
}
