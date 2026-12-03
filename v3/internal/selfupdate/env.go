package selfupdate

import (
	"os"
	"path/filepath"
	"runtime"

	"browser-platform/v3/internal/buildinfo"
)

type Capabilities struct {
	Version    string `json:"version"`
	Commit     string `json:"commit,omitempty"`
	GOOS       string `json:"goos"`
	GOARCH     string `json:"goarch"`
	DeployMode string `json:"deploy_mode"`
	BinDir     string `json:"bin_dir,omitempty"`
	Executable string `json:"executable,omitempty"`
	Supported  bool   `json:"supported"`
	Reason     string `json:"reason,omitempty"`
}

func Detect(component, backend string) Capabilities {
	exePath, err := os.Executable()
	if err == nil {
		if resolved, resolveErr := filepath.EvalSymlinks(exePath); resolveErr == nil {
			exePath = resolved
		}
	}
	return DetectAt(component, backend, exePath, runtime.GOOS, runtime.GOARCH, detectContainerized())
}

func DetectAt(component, backend, exePath, goos, goarch string, containerized bool) Capabilities {
	caps := Capabilities{
		Version: buildinfo.Short(), Commit: buildinfo.Commit, GOOS: goos, GOARCH: goarch,
		Executable: exePath,
	}
	if exePath != "" {
		caps.BinDir = filepath.Dir(exePath)
	}
	if component == "center" {
		caps.DeployMode = "native"
		if containerized {
			caps.DeployMode = "docker"
		}
	}
	if component == "node" {
		caps.DeployMode = "native"
		if backend == "docker" {
			caps.DeployMode = "docker"
		}
		if backend != "docker" && containerized {
			caps.DeployMode = "aio"
		}
	}
	if caps.DeployMode != "native" {
		caps.Reason = "Docker 容器部署请通过拉取最新镜像并重建容器更新"
		return caps
	}
	if goos != "linux" && goos != "darwin" && goos != "windows" {
		caps.Reason = "当前平台暂不支持在线原地更新"
		return caps
	}
	if caps.BinDir == "" {
		caps.Reason = "无法定位程序二进制目录"
		return caps
	}
	probe, err := os.CreateTemp(caps.BinDir, ".bp-write-probe-*")
	if err != nil {
		caps.Reason = "二进制目录不可写（最小权限或只读加固部署），请使用宿主机命令更新"
		return caps
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		os.Remove(probePath)
		caps.Reason = "二进制目录不可写（最小权限或只读加固部署），请使用宿主机命令更新"
		return caps
	}
	if err := os.Remove(probePath); err != nil {
		caps.Reason = "二进制目录不可写（最小权限或只读加固部署），请使用宿主机命令更新"
		return caps
	}
	caps.Supported = true
	return caps
}

func detectContainerized() bool {
	_, dockerenvErr := os.Stat("/.dockerenv")
	_, containerenvErr := os.Stat("/run/.containerenv")
	return dockerenvErr == nil || containerenvErr == nil
}
