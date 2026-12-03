//go:build darwin

package osutil

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func HostStats(dir string) HostTelemetry {
	var stats HostTelemetry
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) == nil {
		stats.DiskTotalMiB = fs.Blocks * uint64(fs.Bsize) / bytesPerMiB
		stats.DiskUsedMiB = (fs.Blocks - fs.Bfree) * uint64(fs.Bsize) / bytesPerMiB
	}
	totalBytes, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return stats
	}
	pageSize, err := unix.SysctlUint32("vm.pagesize")
	if err != nil || pageSize == 0 {
		return stats
	}
	freePages, err := unix.SysctlUint32("vm.page_free_count")
	if err != nil {
		return stats
	}
	speculativePages, err := unix.SysctlUint32("vm.page_speculative_count")
	if err != nil {
		speculativePages = 0
	}
	totalPages := totalBytes / uint64(pageSize)
	usedPages := totalPages - min(totalPages, uint64(freePages)+uint64(speculativePages))
	stats.MemTotalMiB = totalBytes / bytesPerMiB
	stats.MemUsedMiB = usedPages * uint64(pageSize) / bytesPerMiB
	return stats
}
