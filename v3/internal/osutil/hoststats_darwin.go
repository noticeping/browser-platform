//go:build darwin

package osutil

import (
	"bytes"
	"os"
	"os/exec"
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
	stats.MemTotalMiB = totalBytes / bytesPerMiB
	if out, vmErr := exec.Command("/usr/bin/vm_stat").Output(); vmErr == nil {
		if usedMiB, ok := parseDarwinVMStat(bytes.NewReader(out), totalBytes); ok {
			stats.MemUsedMiB = usedMiB
			return stats
		}
	}
	pageSize := uint64(os.Getpagesize())
	if pageSize == 0 {
		return stats
	}
	freePages, err := unix.SysctlUint32("vm.page_free_count")
	if err != nil {
		return stats
	}
	inactivePages, _ := unix.SysctlUint32("vm.page_inactive_count")
	speculativePages, _ := unix.SysctlUint32("vm.page_speculative_count")
	purgeablePages, _ := unix.SysctlUint32("vm.page_purgeable_count")
	totalPages := totalBytes / pageSize
	availPages := uint64(freePages) + uint64(inactivePages) + uint64(speculativePages) + uint64(purgeablePages)
	usedPages := totalPages - min(totalPages, availPages)
	stats.MemUsedMiB = min(stats.MemTotalMiB, usedPages*pageSize/bytesPerMiB)
	return stats
}
