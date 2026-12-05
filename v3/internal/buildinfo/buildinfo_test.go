package buildinfo

import "testing"

func TestShortAndFull(t *testing.T) {
	originalVersion, originalCommit := Version, Commit
	t.Cleanup(func() {
		Version = originalVersion
		Commit = originalCommit
	})

	Version = "  v3.2.1  "
	Commit = "  abc123  "
	if got := Short(); got != "v3.2.1" {
		t.Fatalf("Short() = %q", got)
	}
	if got := Full(); got != "v3.2.1 (abc123)" {
		t.Fatalf("Full() = %q", got)
	}

	Version = "  "
	Commit = ""
	if got := Short(); got != "v3.0-dev" {
		t.Fatalf("Short() with an empty version = %q", got)
	}
	if got := Full(); got != "v3.0-dev" {
		t.Fatalf("Full() with an empty commit = %q", got)
	}
}

func TestCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{a: "v3.0.0", b: "V3.0.0", want: 0},
		{a: "v3.0.0", b: "v3.0.1", want: -1},
		{a: "v3.1.0", b: "v3.0.9", want: 1},
		{a: "v4.0.0", b: "v3.99.99", want: 1},
		{a: "v3.0.0-rc.1", b: "v3.0.0", want: -1},
		{a: "v3.0.0", b: "v3.0.0-beta", want: 1},
		{a: "v3.0.0-rc.2", b: "v3.0.0-rc.10", want: 1},
		{a: "v3.0-dev", b: "v3.0.0", want: -1},
		{a: "", b: "v3.0.0", want: -1},
	}
	for _, test := range tests {
		if got := Compare(test.a, test.b); got != test.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", test.a, test.b, got, test.want)
		}
	}
}

func TestIsOutdated(t *testing.T) {
	if !IsOutdated("v3.0-dev", "v3.0.1") {
		t.Fatal("development version should be outdated compared with a release")
	}
	if IsOutdated("v3.1.0", "v3.0.1") {
		t.Fatal("newer current version should not be outdated")
	}
	if IsOutdated("v3.0.0", "  ") {
		t.Fatal("empty latest version should not be outdated")
	}
	if !IsRelease("v3.1.3") || !IsRelease("3.1.3-rc.1") || IsRelease("v3.0-dev") || IsRelease("") {
		t.Fatal("unexpected IsRelease classification")
	}
}
