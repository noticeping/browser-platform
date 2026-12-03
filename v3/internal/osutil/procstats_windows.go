//go:build windows

package osutil

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

func ProcessRSSMiB(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	return processMemoryMiB(uint32(pid))
}

func ProcessTreeMemoryMiB(rootPIDs ...int) uint64 {
	roots := make([]uint32, 0, len(rootPIDs))
	seenRoots := make(map[uint32]struct{}, len(rootPIDs))
	for _, pid := range rootPIDs {
		if pid <= 0 {
			continue
		}
		processID := uint32(pid)
		if _, found := seenRoots[processID]; found {
			continue
		}
		seenRoots[processID] = struct{}{}
		roots = append(roots, processID)
	}
	if len(roots) == 0 {
		return 0
	}

	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snapshot)
	children := make(map[uint32][]uint32)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return 0
	}
	for {
		children[entry.ParentProcessID] = append(children[entry.ParentProcessID], entry.ProcessID)
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}

	queue := roots
	visited := make(map[uint32]struct{}, len(roots))
	var totalBytes uint64
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if _, found := visited[pid]; found {
			continue
		}
		visited[pid] = struct{}{}
		totalBytes += processMemoryBytes(pid)
		queue = append(queue, children[pid]...)
	}
	return (totalBytes + bytesPerMiB - 1) / bytesPerMiB
}

func processMemoryMiB(pid uint32) uint64 {
	return (processMemoryBytes(pid) + bytesPerMiB - 1) / bytesPerMiB
}

var procK32GetProcessMemoryInfo = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func processMemoryBytes(pid uint32) uint64 {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(process)
	counters := processMemoryCounters{CB: uint32(unsafe.Sizeof(processMemoryCounters{}))}
	result, _, _ := procK32GetProcessMemoryInfo.Call(uintptr(process), uintptr(unsafe.Pointer(&counters)), uintptr(counters.CB))
	runtime.KeepAlive(&counters)
	if result == 0 {
		return 0
	}
	return uint64(counters.WorkingSetSize)
}
