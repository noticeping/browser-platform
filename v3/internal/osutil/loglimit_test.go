package osutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRateLimitedWriterGroupsTLSPortsAndReportsSuppressedCount(t *testing.T) {
	var output bytes.Buffer
	now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	writer := newRateLimitedWriter(&output, time.Minute, 16, func() time.Time { return now })
	first := "http: TLS handshake error from 192.0.2.10:43122: remote error: tls: bad certificate\n"
	second := "http: TLS handshake error from 192.0.2.10:53211: remote error: tls: bad certificate\n"
	for _, message := range []string{first, second} {
		if n, err := writer.Write([]byte(message)); err != nil || n != len(message) {
			t.Fatalf("Write() = %d, %v", n, err)
		}
	}
	now = now.Add(time.Minute)
	third := "http: TLS handshake error from 192.0.2.10:65432: remote error: tls: bad certificate\n"
	if n, err := writer.Write([]byte(third)); err != nil || n != len(third) {
		t.Fatalf("Write() = %d, %v", n, err)
	}
	if got := output.String(); strings.Count(got, "http: TLS handshake error") != 2 ||
		!strings.Contains(got, "2026/12/01 00:00:00 http: TLS handshake error") ||
		!strings.Contains(got, " (suppressed 1 repeats)\n") || !strings.Contains(got, "65432") {
		t.Fatalf("TLS rate-limited output = %q", got)
	}
	now = now.Add(time.Second)
	for range 3 {
		if _, err := writer.Write([]byte("http: Accept error: temporary\n")); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	if got := strings.Count(output.String(), "http: Accept error: temporary"); got != 1 {
		t.Fatalf("non-TLS repeated count = %d, want 1", got)
	}
}

func TestRateLimitedWriterBoundsOverflowKeys(t *testing.T) {
	var output bytes.Buffer
	now := time.Now()
	writer := newRateLimitedWriter(&output, time.Minute, 1, func() time.Time { return now })
	for index := range 100 {
		message := "unique log message " + strconv.Itoa(index) + "\n"
		if n, err := writer.Write([]byte(message)); err != nil || n != len(message) {
			t.Fatalf("Write() = %d, %v", n, err)
		}
	}
	if len(writer.entries) > 2 {
		t.Fatalf("entry count = %d, want at most maxKeys+1", len(writer.entries))
	}
	if got := strings.Count(output.String(), "unique log message"); got != 2 {
		t.Fatalf("emitted %d unique messages, want first key and overflow key", got)
	}
}

func TestRotatingFileWriterOverwritesBackupAndBoundsFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "display.log")
	writer, err := NewRotatingFileWriter(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"123456", "abcdef", "ghijkl"} {
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("second Close() = %v", err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if string(current) != "ghijkl" || string(backup) != "abcdef" {
		t.Fatalf("current/backup = %q/%q", current, backup)
	}
	for _, filePath := range []string{path, path + ".1"} {
		info, err := os.Stat(filePath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > 8 {
			t.Errorf("%s size = %d, want at most 8", filePath, info.Size())
		}
	}
}
