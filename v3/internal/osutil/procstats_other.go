//go:build !linux && !windows

package osutil

func ProcessRSSMiB(int) uint64 { return 0 }

func ProcessTreeMemoryMiB(...int) uint64 { return 0 }
