package osutil

type HostTelemetry struct {
	MemTotalMiB  uint64
	MemUsedMiB   uint64
	DiskTotalMiB uint64
	DiskUsedMiB  uint64
}

const bytesPerMiB = 1 << 20
