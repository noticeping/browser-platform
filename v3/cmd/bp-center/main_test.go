package main

import (
	"bytes"
	"testing"

	"browser-platform/v3/internal/buildinfo"
)

func TestVersionOutput(t *testing.T) {
	for _, argument := range []string{"version", "--version", "-version"} {
		var output bytes.Buffer
		if err := run([]string{argument}, &output); err != nil {
			t.Fatalf("run(%q): %v", argument, err)
		}
		if got, want := output.String(), "bp-center "+buildinfo.Full()+"\n"; got != want {
			t.Errorf("run(%q) output = %q", argument, got)
		}
	}
}
