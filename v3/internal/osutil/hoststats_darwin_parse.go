package osutil

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

func parseDarwinVMStat(reader io.Reader, totalBytes uint64) (uint64, bool) {
	if totalBytes == 0 {
		return 0, false
	}
	var pageSize uint64
	values := make(map[string]uint64, 16)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if pageSize == 0 && strings.Contains(line, "page size of ") {
			pageSize = parseDarwinPageSize(line)
			continue
		}
		key, rawVal, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		cleaned := strings.TrimSuffix(strings.TrimSpace(rawVal), ".")
		count, err := strconv.ParseUint(cleaned, 10, 64)
		if err != nil {
			continue
		}
		values[strings.TrimSpace(key)] = count
	}
	if pageSize == 0 {
		return 0, false
	}
	totalMiB := totalBytes / bytesPerMiB
	totalPages := totalBytes / pageSize
	if anonymous, hasAnonymous := values["Anonymous pages"]; hasAnonymous {
		purgeable := values["Pages purgeable"]
		appPages := anonymous - min(anonymous, purgeable)
		usedPages := appPages + values["Pages wired down"] + values["Pages occupied by compressor"]
		return min(totalMiB, usedPages*pageSize/bytesPerMiB), true
	}
	free, hasFree := values["Pages free"]
	if !hasFree {
		return 0, false
	}
	availPages := free + values["Pages inactive"] + values["Pages speculative"] + values["Pages purgeable"]
	usedPages := totalPages - min(totalPages, availPages)
	return min(totalMiB, usedPages*pageSize/bytesPerMiB), true
}

func parseDarwinPageSize(header string) uint64 {
	_, rest, ok := strings.Cut(header, "page size of ")
	if !ok {
		return 0
	}
	sizeField, _, _ := strings.Cut(rest, " ")
	size, err := strconv.ParseUint(strings.TrimSpace(sizeField), 10, 64)
	if err != nil {
		return 0
	}
	return size
}
