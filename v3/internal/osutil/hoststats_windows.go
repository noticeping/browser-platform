//go:build windows

package osutil

func HostStats(string) HostTelemetry { return HostTelemetry{} }
