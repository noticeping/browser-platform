package osutil

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rateLimitedEntry struct {
	lastEmit   time.Time
	suppressed int
}

type rateLimitedWriter struct {
	out     io.Writer
	window  time.Duration
	maxKeys int
	now     func() time.Time
	entries map[string]rateLimitedEntry
	mu      sync.Mutex
}

func NewRateLimitedErrorLog(out io.Writer, window time.Duration, maxKeys int) *log.Logger {
	return log.New(newRateLimitedWriter(out, window, maxKeys, time.Now), "", 0)
}

func newRateLimitedWriter(out io.Writer, window time.Duration, maxKeys int, now func() time.Time) *rateLimitedWriter {
	return &rateLimitedWriter{out: out, window: window, maxKeys: maxKeys, now: now, entries: make(map[string]rateLimitedEntry)}
}

func (w *rateLimitedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	now := w.now()
	message := string(p)
	key := rateLimitKey(message)
	entry, found := w.entries[key]
	if found && now.Sub(entry.lastEmit) < w.window {
		entry.suppressed++
		w.entries[key] = entry
		return len(p), nil
	}
	if !found && len(w.entries) >= w.maxKeys {
		for entryKey, cached := range w.entries {
			if now.Sub(cached.lastEmit) >= w.window {
				delete(w.entries, entryKey)
			}
		}
		if len(w.entries) >= w.maxKeys {
			key = "__overflow__"
			entry, found = w.entries[key]
			if found && now.Sub(entry.lastEmit) < w.window {
				entry.suppressed++
				w.entries[key] = entry
				return len(p), nil
			}
		}
	}

	line := message
	if entry.suppressed > 0 {
		suffix := " (suppressed " + strconv.Itoa(entry.suppressed) + " repeats)"
		endedWithNewline := strings.HasSuffix(line, "\n")
		if endedWithNewline {
			line = line[:len(line)-1]
		}
		line += suffix
		if endedWithNewline {
			line += "\n"
		}
	}
	_, _ = io.WriteString(w.out, now.Format("2006/01/02 15:04:05 ")+line)
	w.entries[key] = rateLimitedEntry{lastEmit: now}
	return len(p), nil
}

func rateLimitKey(message string) string {
	marker := "http: TLS handshake error from "
	markerIndex := strings.Index(message, marker)
	if markerIndex < 0 {
		return strings.TrimSpace(message)
	}
	addressStart := markerIndex + len(marker)
	addressEnd := strings.Index(message[addressStart:], ": ")
	if addressEnd < 0 {
		return strings.TrimSpace(message)
	}
	address := message[addressStart : addressStart+addressEnd]
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return strings.TrimSpace(message)
	}
	summaryStart := addressStart + addressEnd + len(": ")
	return host + ": " + strings.TrimSpace(message[summaryStart:])
}

type RotatingFileWriter struct {
	path     string
	maxBytes int64
	file     *os.File
	written  int64
	mu       sync.Mutex
}

func NewRotatingFileWriter(path string, maxBytes int64) (*RotatingFileWriter, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &RotatingFileWriter{path: path, maxBytes: maxBytes, file: file}, nil
}

func (w *RotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.written > 0 && w.written+int64(len(p)) > w.maxBytes {
		if err := w.file.Close(); err != nil {
			w.file = nil
			return 0, err
		}
		w.file = nil
		if err := os.Remove(w.path + ".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		if err := os.Rename(w.path, w.path+".1"); err != nil {
			return 0, err
		}
		file, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return 0, err
		}
		w.file = file
		w.written = 0
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *RotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
