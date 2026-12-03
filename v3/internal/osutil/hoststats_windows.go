//go:build windows

package osutil

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

var procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

func HostStats(dir string) HostTelemetry {
	var stats HostTelemetry
	status := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	result, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if result != 0 {
		stats.MemTotalMiB = status.TotalPhys / bytesPerMiB
		stats.MemUsedMiB = (status.TotalPhys - status.AvailPhys) / bytesPerMiB
	}
	runtime.KeepAlive(&status)

	directory, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return stats
	}
	var freeBytes, totalBytes, totalFreeBytes uint64
	if windows.GetDiskFreeSpaceEx(directory, &freeBytes, &totalBytes, &totalFreeBytes) == nil {
		stats.DiskTotalMiB = totalBytes / bytesPerMiB
		stats.DiskUsedMiB = (totalBytes - totalFreeBytes) / bytesPerMiB
	}
	return stats
}
