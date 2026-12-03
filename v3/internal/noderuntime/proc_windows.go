//go:build windows

package noderuntime

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const jobObjectExtendedLimitInformation = 9

type jobAccountingInformation struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaults           uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

func configureEphemeralProcessGroup(*exec.Cmd) {}

func configureManagedProcess(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
}

func processGroupID(*exec.Cmd) int { return 0 }

func attachManagedProcess(cmd *exec.Cmd, _ bool) (uintptr, uint64, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		_ = cmd.Process.Kill()
		return 0, 0, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		return 0, 0, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		return 0, 0, err
	}
	err = windows.AssignProcessToJobObject(job, process)
	if err != nil {
		_ = windows.CloseHandle(process)
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		return 0, 0, err
	}
	var created windows.Filetime
	err = windows.GetProcessTimes(process, &created, nil, nil, nil)
	_ = windows.CloseHandle(process)
	if err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		return 0, 0, err
	}
	threadID, err := suspendedPrimaryThread(uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		return 0, 0, err
	}
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, threadID)
	if err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		return 0, 0, err
	}
	_, resumeErr := windows.ResumeThread(thread)
	_ = windows.CloseHandle(thread)
	if resumeErr != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		return 0, 0, resumeErr
	}
	return uintptr(job), uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), nil
}

func suspendedPrimaryThread(pid uint32) (uint32, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err := windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID == pid {
			return entry.ThreadID, nil
		}
	}
	return 0, errors.New("browser primary thread was not found")
}

func drainManagedProcess(jobHandle uintptr, _ *exec.Cmd, _ bool, _ bool) error {
	if jobHandle == 0 {
		return nil
	}
	job := windows.Handle(jobHandle)
	if queryErr := waitJobEmpty(job, 3*time.Second); queryErr != nil {
		if terminateErr := windows.TerminateJobObject(job, 1); terminateErr != nil {
			return errors.Join(queryErr, terminateErr, windows.CloseHandle(job))
		}
		result, waitErr := windows.WaitForSingleObject(job, windows.INFINITE)
		if waitErr != nil || result != windows.WAIT_OBJECT_0 {
			return errors.Join(queryErr, waitErr, errors.New("browser job did not become empty"), windows.CloseHandle(job))
		}
		if !errors.Is(queryErr, context.DeadlineExceeded) {
			return errors.Join(queryErr, windows.CloseHandle(job))
		}
	}
	return windows.CloseHandle(job)
}

func waitJobEmpty(job windows.Handle, timeout time.Duration) error {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		var accounting jobAccountingInformation
		err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation,
			uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
		if err != nil {
			return err
		}
		if accounting.ActiveProcesses == 0 {
			return nil
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		<-ticker.C
	}
}

func killManagedProcess(jobHandle uintptr, cmd *exec.Cmd, _ bool) error {
	if jobHandle != 0 {
		return windows.TerminateJobObject(windows.Handle(jobHandle), 1)
	}
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

var (
	user32DLL               = windows.NewLazySystemDLL("user32.dll")
	enumWindowsProc         = user32DLL.NewProc("EnumWindows")
	postMessageW            = user32DLL.NewProc("PostMessageW")
	enumCloseWindowCallback = syscall.NewCallback(func(hwnd, targetPID uintptr) uintptr {
		var owner uint32
		_, _ = windows.GetWindowThreadProcessId(windows.HWND(hwnd), &owner)
		if uintptr(owner) == targetPID {
			_, _, _ = postMessageW.Call(hwnd, 0x0010, 0, 0)
		}
		return 1
	})
)

func gracefulStopProcess(pid int) error {
	if pid <= 1 {
		return nil
	}
	r1, _, err := enumWindowsProc.Call(enumCloseWindowCallback, uintptr(uint32(pid)))
	if r1 == 0 && !errors.Is(err, syscall.Errno(0)) {
		return err
	}
	return nil
}

func cleanupEphemeralProcRecord(record EphemeralProcRecord) error {
	if record.PID <= 1 {
		return nil
	}
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(record.PID))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	var created windows.Filetime
	if err := windows.GetProcessTimes(process, &created, nil, nil, nil); err != nil {
		return err
	}
	creationTime := uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	if record.CreateTime == 0 || record.CreateTime != creationTime {
		return nil
	}
	_ = gracefulStopProcess(record.PID)
	result, err := windows.WaitForSingleObject(process, 5000)
	if err == nil && result == windows.WAIT_OBJECT_0 {
		return nil
	}
	if err := windows.TerminateProcess(process, 1); err != nil && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	result, err = windows.WaitForSingleObject(process, 5000)
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return context.DeadlineExceeded
	}
	return nil
}

func terminateProcessGroup(int, time.Duration) error { return nil }

func killProcessGroup(int) error { return nil }
