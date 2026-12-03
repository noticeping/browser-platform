package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/buildinfo"
)

func TestServeDetachStartsBackgroundChild(t *testing.T) {
	previousArgs := os.Args
	os.Args = []string{previousArgs[0], "-test.run=TestServeDetachChild"}
	defer func() { os.Args = previousArgs }()
	t.Setenv("BP_DAEMON_DETACHED", "")
	dir := filepath.Join(t.TempDir(), "node")
	var output bytes.Buffer
	if err := serve(context.Background(), []string{"--dir", dir, "--listen=", "--detach"}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Started detached daemon") {
		t.Fatalf("detach command output = %q", output.String())
	}
	waitForDaemonLog(t, filepath.Join(dir, "daemon.log"), "node-daemon-child")
}

func TestServeDetachChild(t *testing.T) {
	if os.Getenv("BP_DAEMON_DETACHED") == "1" {
		_, _ = fmt.Fprintln(os.Stdout, "node-daemon-child")
	}
}

func waitForDaemonLog(t *testing.T, path, marker string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(data), marker) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("detached child did not write %q to %s", marker, path)
}

func TestVersionOutput(t *testing.T) {
	for _, argument := range []string{"version", "--version", "-version"} {
		var output bytes.Buffer
		if err := run([]string{argument}, &output); err != nil {
			t.Fatalf("run(%q): %v", argument, err)
		}
		if got, want := output.String(), "bp-node "+buildinfo.Full()+"\n"; got != want {
			t.Errorf("run(%q) output = %q", argument, got)
		}
	}
}

func TestResolveOrigin(t *testing.T) {
	for _, test := range []struct {
		name   string
		origin string
		listen string
		want   string
	}{
		{name: "default listener", listen: defaultListen, want: "http://127.0.0.1:17980"},
		{name: "disabled listener", want: "http://127.0.0.1:17980"},
		{name: "empty host", listen: ":18080", want: "http://127.0.0.1:18080"},
		{name: "IPv6", listen: "[::1]:18080", want: "http://[::1]:18080"},
		{name: "explicit origin", origin: "https://viewer.example", want: "https://viewer.example"},
		{name: "invalid listen address", listen: "127.0.0.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			origin, err := resolveOrigin(test.origin, test.listen)
			if origin != test.want || (err != nil) != (test.want == "") {
				t.Fatalf("resolveOrigin(%q, %q) = %q, %v, want %q", test.origin, test.listen, origin, err, test.want)
			}
		})
	}
}

func TestServeWithHTTPDisabled(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(25*time.Millisecond, cancel)
	startedAt := time.Now()
	if err := serve(ctx, []string{"--listen=", "--dir", dir}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if time.Since(startedAt) < 20*time.Millisecond {
		t.Fatal("serve returned before receiving the shutdown signal")
	}
	if _, err := os.Stat(filepath.Join(dir, "node.db")); err != nil {
		t.Fatalf("node store was not initialized: %v", err)
	}
}
