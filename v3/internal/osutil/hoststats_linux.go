//go:build linux

package osutil

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func HostStats(dir string) HostTelemetry {
	var stats HostTelemetry
	if file, err := os.Open("/proc/meminfo"); err == nil {
		stats.MemTotalMiB, stats.MemUsedMiB = readMeminfo(file)
		file.Close()
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) == nil {
		stats.DiskTotalMiB = fs.Blocks * uint64(fs.Bsize) / bytesPerMiB
		stats.DiskUsedMiB = (fs.Blocks - fs.Bfree) * uint64(fs.Bsize) / bytesPerMiB
	}
	return stats
}

func readMeminfo(r io.Reader) (totalMiB, usedMiB uint64) {
	values := make(map[string]uint64, 3)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:", "MemAvailable:", "MemFree:":
			if value, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				values[fields[0]] = value
			}
		}
	}
	total := values["MemTotal:"]
	available, found := values["MemAvailable:"]
	if !found {
		available = values["MemFree:"]
	}
	return total / 1024, (total - min(total, available)) / 1024
}
