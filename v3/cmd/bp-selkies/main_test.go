package main

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestXDisplayReadyForAbstractSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("abstract Unix sockets are Linux-specific")
	}
	listener, err := net.Listen("unix", "\x00/tmp/.X11-unix/X588")
	if err != nil {
		t.Fatal(err)
	}
	if !xDisplayReady("588") {
		listener.Close()
		t.Fatal("xDisplayReady() did not detect the abstract X11 socket")
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if xDisplayReady("588") {
		t.Fatal("xDisplayReady() still detected the closed abstract X11 socket")
	}
}

func TestParseDisplayMode(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want displayConfig
	}{
		{name: "auto defaults", want: displayConfig{width: 5120, height: 2880}},
		{name: "auto max resolution arg", args: []string{"--max-resolution=3840x2160"}, want: displayConfig{width: 3840, height: 2160}},
		{name: "auto max resolution env", env: map[string]string{"MAX_RES": "4096x2160"}, want: displayConfig{width: 4096, height: 2160}},
		{name: "argument dimensions", args: []string{"--width=2560", "--height=1440"}, want: displayConfig{width: 2560, height: 1440, fixed: true}},
		{name: "argument width defaults height", args: []string{"--width=1280"}, want: displayConfig{width: 1280, height: 1080, fixed: true}},
		{name: "argument height defaults width", args: []string{"--height=720"}, want: displayConfig{width: 1920, height: 720, fixed: true}},
		{name: "environment dimensions", env: map[string]string{"SELKIES_MANUAL_WIDTH": "1600", "SELKIES_MANUAL_HEIGHT": "900"}, want: displayConfig{width: 1600, height: 900, fixed: true}},
		{name: "invalid argument falls back to auto", args: []string{"--width=639"}, want: displayConfig{width: 5120, height: 2880}},
		{name: "invalid environment falls back to auto", env: map[string]string{"SELKIES_MANUAL_HEIGHT": "2881"}, want: displayConfig{width: 5120, height: 2880}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseDisplayMode(tt.args, func(key string) string { return tt.env[key] })
			if got != tt.want {
				t.Fatalf("parseDisplayMode() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestBuildSelkiesArgs(t *testing.T) {
	base := []string{
		"--unix-socket=/run/view.sock", "--mode=websockets", "--enable-dual-mode=false",
		"--enable-basic-auth=false", "--allowed-origins=*", "--ui-title=Selkies",
		"--ui-sidebar-show-apps=false", "--ui-sidebar-show-sharing=false", "--ui-sidebar-show-gamepads=false",
	}
	auto := append(append([]string(nil), base...), "--enable-resize=true")
	if got := buildSelkiesArgs("/run/view.sock", displayConfig{width: 1920, height: 1080}); !reflect.DeepEqual(got, auto) {
		t.Fatalf("auto args = %#v, want %#v", got, auto)
	}
	fixed := append(append([]string(nil), base...), "--enable-resize=false", "--manual-resolution=true", "--manual-width=1280", "--manual-height=720")
	if got := buildSelkiesArgs("/run/view.sock", displayConfig{width: 1280, height: 720, fixed: true}); !reflect.DeepEqual(got, fixed) {
		t.Fatalf("fixed args = %#v, want %#v", got, fixed)
	}
}

func TestBuildSelkiesEnv(t *testing.T) {
	base := []string{
		"PATH=/bin", "DISPLAY=:88", "HOME=/tmp/old-home", "XDG_CONFIG_HOME=/tmp/old-config",
		"PULSE_SERVER=tcp:old", "SELKIES_MASTER_TOKEN=secret", "SELKIES_BASIC_AUTH_PASSWORD=secret",
		"PASSWORD=secret", "PASSWD=secret", "SELKIES_ADDR=127.0.0.1", "SELKIES_PORT=1234",
		"SELKIES_PUBLIC=true", "SELKIES_UNIX_SOCKET=/tmp/old.sock",
	}
	want := []string{"PATH=/bin", "DISPLAY=:99", "HOME=/run/browser", "XDG_CONFIG_HOME=/run/browser/.config", "PULSE_SERVER=unix:/run/pulse.sock"}
	if got := buildSelkiesEnv(base, ":99", "/run/browser", "/run/pulse.sock"); !reflect.DeepEqual(got, want) {
		t.Fatalf("buildSelkiesEnv() = %#v, want %#v", got, want)
	}
}

func TestResolveSelkiesBin(t *testing.T) {
	getenv := func(value string) func(string) string { return func(string) string { return value } }
	stat := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	lookPath := func(string) (string, error) { return "/path/selkies", nil }
	if got, err := resolveSelkiesBin(getenv("/configured/selkies"), lookPath, stat); err != nil || got != "/configured/selkies" {
		t.Fatalf("configured path = %q, %v", got, err)
	}
	if got, err := resolveSelkiesBin(getenv(""), lookPath, stat); err != nil || got != "/path/selkies" {
		t.Fatalf("PATH result = %q, %v", got, err)
	}
	t.Run("known install paths", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "selkies")
		if err := os.WriteFile(file, []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/opt/selkies/bin/selkies", "/lsiopy/bin/selkies"} {
			got, resolveErr := resolveSelkiesBin(getenv(""), func(string) (string, error) { return "", os.ErrNotExist }, func(candidate string) (os.FileInfo, error) {
				if candidate == path {
					return info, nil
				}
				return nil, os.ErrNotExist
			})
			if resolveErr != nil || got != path {
				t.Fatalf("fallback path = %q, %v, want %q", got, resolveErr, path)
			}
		}
	})
}
