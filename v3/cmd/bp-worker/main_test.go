package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/noderuntime"
)

func TestParseWorkerConfigAndResolvePaths(t *testing.T) {
	values := map[string]string{
		"BP_ENGINE_ROOT":      "/engines",
		"BP_PROFILE_DIR":      "/profile",
		"BP_DISPLAY_LAUNCHER": "/bin/display",
		"BP_DISPLAY_ARGS":     `["--socket", "view.sock"]`,
		"BP_OS_PERSONA":       "linux",
	}
	config, err := parseWorkerConfig([]string{"chromix/chrome", "--private", "https://example.test"}, func(key string) string {
		return values[key]
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.EnginePath != filepath.Join("/engines", "chromix/chrome") || config.Display != ":99" ||
		config.DisplaySocket != "/run/bp-display/view.sock" || config.ProfileDir != "/profile" ||
		config.AutomationSocket != "/run/bp-display/automation.sock" ||
		!reflect.DeepEqual(config.DisplayArgs, []string{"--socket", "view.sock"}) ||
		!reflect.DeepEqual(config.BrowserArgs, []string{"--private", "https://example.test"}) {
		t.Fatalf("worker config = %#v", config)
	}
	values["BP_AUTOMATION_SOCKET"] = "/run/custom-automation.sock"
	config, err = parseWorkerConfig([]string{"chromix/chrome"}, func(key string) string { return values[key] })
	if err != nil || config.AutomationSocket != "/run/custom-automation.sock" {
		t.Fatalf("configured automation socket = %q, %v", config.AutomationSocket, err)
	}
}

func TestWorkerSignalStopsBrowserBeforeDisplay(t *testing.T) {
	root := shortWorkerTempDir(t)
	displaySocket := filepath.Join(root, "display", "view.sock")
	profileDir := filepath.Join(root, "profile")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	enginePath := filepath.Join(root, "engines", "browser.sh")
	displayPath := filepath.Join(root, "display.sh")
	browserStarted := filepath.Join(root, "browser-started")
	browserStopped := filepath.Join(root, "browser-stopped")
	displayStopped := filepath.Join(root, "display-stopped")
	displayArgument := filepath.Join(root, "display-argument")
	browserDirectory := filepath.Join(root, "browser-directory")
	t.Setenv("BP_TEST_DISPLAY_ARGUMENT", displayArgument)
	t.Setenv("BP_TEST_BROWSER_DIRECTORY", browserDirectory)
	binDir := filepath.Join(root, "bin")
	writeExecutable(t, filepath.Join(binDir, "ffmpeg"), "#!/bin/sh\nprintf stable-image\n")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")
	writeExecutable(t, displayPath, "#!/bin/sh\nprintf '%s' \"$1\" > \"$BP_TEST_DISPLAY_ARGUMENT\"\n: > \"$DISPLAY_SOCKET\"\ntrap 'test -f \"$BP_TEST_BROWSER_STOP\" && printf stopped > \"$BP_TEST_DISPLAY_STOP\" || printf premature > \"$BP_TEST_DISPLAY_STOP\"; exit 0' INT TERM\nwhile :; do sleep 0.02; done\n")
	writeExecutable(t, enginePath, "#!/bin/sh\npwd > \"$BP_TEST_BROWSER_DIRECTORY\"\nprintf started > \"$BP_TEST_BROWSER_START\"\ntrap 'printf stopped > \"$BP_TEST_BROWSER_STOP\"; exit 0' INT TERM\nwhile :; do sleep 0.02; done\n")
	t.Setenv("BP_TEST_DISPLAY_STOP", displayStopped)
	t.Setenv("BP_TEST_BROWSER_START", browserStarted)
	t.Setenv("BP_TEST_BROWSER_STOP", browserStopped)
	config := workerConfig{
		EnginePath: enginePath, DisplayLaunch: displayPath, Display: ":99", DisplaySocket: displaySocket,
		AutomationSocket: filepath.Join(root, "display", "automation.sock"),
		DisplayArgs:      []string{"--display-argument"}, EngineRoot: filepath.Dir(enginePath), ProfileDir: profileDir, OSPersona: "linux",
	}
	signals := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- runWorker(config, signals) }()
	waitFile(t, browserStarted)
	waitFile(t, config.AutomationSocket)
	automationTarget := noderuntime.NewSocketTarget(config.AutomationSocket)
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 2*time.Second)
	if err := automationTarget.WaitStable(checkCtx); err != nil {
		checkCancel()
		t.Fatalf("automation socket wait_stable response: %v", err)
	}
	checkCancel()
	waitFile(t, displayArgument)
	if content, err := os.ReadFile(displayArgument); err != nil || string(content) != "--display-argument" {
		t.Fatalf("display arguments = %q, %v", content, err)
	}
	if content, err := os.ReadFile(browserDirectory); err != nil || strings.TrimSpace(string(content)) != profileDir {
		t.Fatalf("browser working directory = %q, %v", content, err)
	}
	signals <- os.Interrupt
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not stop after the signal")
	}
	waitFile(t, browserStopped)
	waitFile(t, displayStopped)
	if content, err := os.ReadFile(displayStopped); err != nil || string(content) != "stopped" {
		t.Fatalf("display stopped before browser: %q, %v", content, err)
	}
}

func TestWorkerChildExitStopsSiblingProcess(t *testing.T) {
	root := shortWorkerTempDir(t)
	t.Setenv("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")
	displaySocket := filepath.Join(root, "display", "view.sock")
	profileDir := filepath.Join(root, "profile")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	enginePath := filepath.Join(root, "browser.sh")
	displayPath := filepath.Join(root, "display.sh")
	browserStopped := filepath.Join(root, "browser-stopped")
	displayStopped := filepath.Join(root, "display-stopped")
	browserStarted := filepath.Join(root, "browser-started")
	t.Setenv("BP_TEST_BROWSER_START", browserStarted)
	t.Setenv("BP_TEST_BROWSER_STOP", browserStopped)
	t.Setenv("BP_TEST_DISPLAY_STOP", displayStopped)
	writeExecutable(t, displayPath, "#!/bin/sh\n: > \"$DISPLAY_SOCKET\"\ntrap 'printf stopped > \"$BP_TEST_DISPLAY_STOP\"; exit 0' INT TERM\nwhile [ ! -f \"$BP_TEST_BROWSER_START\" ]; do sleep 0.01; done\nsleep 0.1\nexit 7\n")
	writeExecutable(t, enginePath, "#!/bin/sh\ntrap 'printf stopped > \"$BP_TEST_BROWSER_STOP\"; exit 0' INT TERM\nprintf started > \"$BP_TEST_BROWSER_START\"\nwhile :; do sleep 0.02; done\n")
	config := workerConfig{EnginePath: enginePath, DisplayLaunch: displayPath, Display: ":99", DisplaySocket: displaySocket,
		EngineRoot: root, ProfileDir: profileDir, OSPersona: "linux"}
	err := runWorker(config, make(chan os.Signal))
	if err == nil || !strings.Contains(err.Error(), "display driver exited") {
		t.Fatalf("worker child exit result = %v", err)
	}
	waitFile(t, browserStopped)

	root = shortWorkerTempDir(t)
	displaySocket = filepath.Join(root, "display", "view.sock")
	profileDir = filepath.Join(root, "profile")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	enginePath = filepath.Join(root, "browser.sh")
	displayPath = filepath.Join(root, "display.sh")
	displayStopped = filepath.Join(root, "display-stopped")
	browserStopped = filepath.Join(root, "browser-stopped")
	t.Setenv("BP_TEST_BROWSER_STOP", browserStopped)
	t.Setenv("BP_TEST_DISPLAY_STOP", displayStopped)
	writeExecutable(t, displayPath, "#!/bin/sh\n: > \"$DISPLAY_SOCKET\"\ntrap 'printf stopped > \"$BP_TEST_DISPLAY_STOP\"; exit 0' INT TERM\nwhile :; do sleep 0.02; done\n")
	writeExecutable(t, enginePath, "#!/bin/sh\ntrap 'printf stopped > \"$BP_TEST_BROWSER_STOP\"; exit 0' INT TERM\nprintf started\nexit 9\n")
	config = workerConfig{EnginePath: enginePath, DisplayLaunch: displayPath, Display: ":99", DisplaySocket: displaySocket,
		EngineRoot: root, ProfileDir: profileDir, OSPersona: "linux"}
	err = runWorker(config, make(chan os.Signal))
	if err == nil || !strings.Contains(err.Error(), "exit status 9") {
		t.Fatalf("browser child exit result = %v", err)
	}
	waitFile(t, displayStopped)
}

func shortWorkerTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

func waitFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("file was not created: %s", path)
}
