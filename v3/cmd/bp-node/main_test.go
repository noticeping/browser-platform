package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"browser-platform/v3/internal/buildinfo"
)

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
	if err := serve(ctx, []string{"--listen=", "--dir", dir}); err != nil {
		t.Fatal(err)
	}
	if time.Since(startedAt) < 20*time.Millisecond {
		t.Fatal("serve returned before receiving the shutdown signal")
	}
	if _, err := os.Stat(filepath.Join(dir, "node.db")); err != nil {
		t.Fatalf("node store was not initialized: %v", err)
	}
}
