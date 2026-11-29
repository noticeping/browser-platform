//go:build darwin

package osutil

import "syscall"

func HostStats(dir string) HostTelemetry {
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) != nil {
		return HostTelemetry{}
	}
	return HostTelemetry{
		DiskTotalMiB: fs.Blocks * uint64(fs.Bsize) / bytesPerMiB,
		DiskUsedMiB:  (fs.Blocks - fs.Bfree) * uint64(fs.Bsize) / bytesPerMiB,
	}
}
