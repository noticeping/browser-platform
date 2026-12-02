package osutil

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func ProcessRSSMiB(pid int) uint64 {
	file, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return 0
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		name, value, ok := strings.Cut(scanner.Text(), ":")
		if !ok || name != "VmRSS" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 {
			return 0
		}
		kibibytes, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0
		}
		return (kibibytes + 1023) / 1024
	}
	return 0
}

func ProcessTreeMemoryMiB(rootPIDs ...int) uint64 {
	roots := make([]int, 0, len(rootPIDs))
	seen := make(map[int]struct{}, len(rootPIDs))
	for _, pid := range rootPIDs {
		if pid <= 0 {
			continue
		}
		if _, ok := seen[pid]; ok {
			continue
		}
		seen[pid] = struct{}{}
		roots = append(roots, pid)
	}
	if len(roots) == 0 {
		return 0
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	children := make(map[int][]int)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		ppid, ok := parseProcStatPPID(string(stat))
		if !ok {
			continue
		}
		children[ppid] = append(children[ppid], pid)
	}

	queue := roots
	visited := make(map[int]struct{}, len(roots))
	var totalKiB uint64
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if _, ok := visited[pid]; ok {
			continue
		}
		visited[pid] = struct{}{}
		totalKiB += processMemoryKiB(pid)
		queue = append(queue, children[pid]...)
	}
	if totalKiB == 0 {
		return 0
	}
	return (totalKiB + 1023) / 1024
}

func processMemoryKiB(pid int) uint64 {
	rollup, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "smaps_rollup"))
	if err == nil {
		if kibibytes, ok := parseKiBField(string(rollup), "Pss"); ok {
			return kibibytes
		}
	}
	status, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return 0
	}
	kibibytes, _ := parseKiBField(string(status), "VmRSS")
	return kibibytes
}

func parseProcStatPPID(stat string) (int, bool) {
	openParen := strings.IndexByte(stat, '(')
	closeParen := strings.LastIndexByte(stat, ')')
	if openParen <= 0 || closeParen <= openParen {
		return 0, false
	}
	if _, err := strconv.Atoi(strings.TrimSpace(stat[:openParen])); err != nil {
		return 0, false
	}
	fields := strings.Fields(stat[closeParen+1:])
	if len(fields) < 2 || len(fields[0]) != 1 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil || ppid < 0 {
		return 0, false
	}
	return ppid, true
}

func parseKiBField(content, fieldName string) (uint64, bool) {
	for _, line := range strings.Split(content, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name != fieldName {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 {
			return 0, false
		}
		kibibytes, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, false
		}
		return kibibytes, true
	}
	return 0, false
}
