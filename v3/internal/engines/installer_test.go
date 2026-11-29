package engines

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCatalogForPlatform(t *testing.T) {
	entries := CatalogForPlatform("", "")
	if len(entries) != 2 || entries[0].Engine != "chromix" || entries[1].Engine != "camoufox" {
		t.Fatalf("default catalog = %#v", entries)
	}
	if _, found := LookupCatalog("chromix", "linux", "arm64"); !found {
		t.Fatal("catalog is missing chromix linux/arm64")
	}
	if _, found := LookupCatalog("chromix", "windows", "amd64"); found {
		t.Fatal("unexpected catalog entry for windows/amd64")
	}
	if EntryBinaryRel("chromix") != "chrome" || EntryBinaryRel("camoufox") != "camoufox" {
		t.Fatal("unexpected entry binary mapping")
	}
}

func TestInstallerDownloadsVerifiesExtractsAndReplaces(t *testing.T) {
	archive := installerZip(t, []installerZipEntry{
		{name: "chromix-linux-x64/", mode: os.ModeDir | 0o755},
		{name: "chromix-linux-x64/chrome", mode: 0o755, body: []byte("new-browser")},
		{name: "chromix-linux-x64/lib/libv.so.1", mode: 0o644, body: []byte("library")},
		{name: "chromix-linux-x64/lib/libv.so", mode: os.ModeSymlink | 0o777, body: []byte("libv.so.1")},
	})
	digest := sha256.Sum256(archive)
	server := installerArchiveServer(t, archive)
	root := t.TempDir()
	installDir := filepath.Join(root, "engines", "chromix")
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "old-file"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	registered := make(chan InstallRequest, 1)
	installer := NewInstaller(filepath.Join(root, "engines"), func(_ context.Context, req InstallRequest, gotDir string) error {
		if gotDir != installDir {
			t.Errorf("registered install dir = %q", gotDir)
		}
		registered <- req
		return nil
	})
	defer installer.Close()
	started, err := installer.Start(InstallRequest{Engine: "chromix", GOOS: "linux", GOARCH: "amd64", URL: server.URL,
		SHA256: hex.EncodeToString(digest[:]), InstallDir: installDir})
	if err != nil {
		t.Fatal(err)
	}
	if started.Stage != "downloading" || !started.Active {
		t.Fatalf("initial progress = %#v", started)
	}
	progress := waitInstallFinished(t, installer, "chromix")
	if progress.Stage != "done" || !progress.SHA256Verified || progress.Percent != 100 {
		t.Fatalf("completed progress = %#v", progress)
	}
	if progress.ExtractedFiles != 3 || progress.TotalFiles != 3 || progress.ExtractedBytes != progress.UncompressedBytes {
		t.Fatalf("extraction progress = %#v", progress)
	}
	if _, err := os.Stat(filepath.Join(installDir, "old-file")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old install file still exists, stat error = %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(installDir, "chrome")); err != nil || string(got) != "new-browser" {
		t.Fatalf("entry binary = %q, %v", got, err)
	}
	linkTarget, err := os.Readlink(filepath.Join(installDir, "lib", "libv.so"))
	if err != nil || linkTarget != "libv.so.1" {
		t.Fatalf("relative library symlink = %q, %v", linkTarget, err)
	}
	select {
	case req := <-registered:
		if req.Version != "custom" || req.GOOS != "linux" || req.GOARCH != "amd64" {
			t.Fatalf("registered request = %#v", req)
		}
	default:
		t.Fatal("successful install was not registered")
	}
}

func TestInstallerSHA256MismatchKeepsOldInstall(t *testing.T) {
	archive := installerZip(t, []installerZipEntry{{name: "chrome", mode: 0o755, body: []byte("new")}})
	server := installerArchiveServer(t, archive)
	root := t.TempDir()
	installDir := filepath.Join(root, "chromix")
	if err := os.Mkdir(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "old"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	installer := NewInstaller(root, func(context.Context, InstallRequest, string) error { return nil })
	defer installer.Close()
	_, err := installer.Start(InstallRequest{Engine: "chromix", URL: server.URL, SHA256: strings.Repeat("0", 64), InstallDir: installDir})
	if err != nil {
		t.Fatal(err)
	}
	progress := waitInstallFinished(t, installer, "chromix")
	if progress.Stage != "failed" || !strings.Contains(progress.Error, "SHA-256") {
		t.Fatalf("mismatch progress = %#v", progress)
	}
	if got, err := os.ReadFile(filepath.Join(installDir, "old")); err != nil || string(got) != "old" {
		t.Fatalf("old install was not preserved: %q, %v", got, err)
	}
}

func TestInstallerRejectsArchivePathTraversal(t *testing.T) {
	archive := installerZip(t, []installerZipEntry{
		{name: "../escape", mode: 0o644, body: []byte("bad")},
		{name: "chrome", mode: 0o755, body: []byte("browser")},
	})
	server := installerArchiveServer(t, archive)
	root := t.TempDir()
	installer := NewInstaller(root, func(context.Context, InstallRequest, string) error { return nil })
	defer installer.Close()
	_, err := installer.Start(InstallRequest{Engine: "chromix", URL: server.URL, InstallDir: filepath.Join(root, "chromix")})
	if err != nil {
		t.Fatal(err)
	}
	progress := waitInstallFinished(t, installer, "chromix")
	if progress.Stage != "failed" || !strings.Contains(progress.Error, "traversal") {
		t.Fatalf("path traversal progress = %#v", progress)
	}
	if _, err := os.Stat(filepath.Join(root, "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("path traversal created outside file, stat error = %v", err)
	}
}

func TestInstallerRejectsMissingEntryBinary(t *testing.T) {
	archive := installerZip(t, []installerZipEntry{{name: "other", mode: 0o755, body: []byte("not an engine")}})
	server := installerArchiveServer(t, archive)
	root := t.TempDir()
	installer := NewInstaller(root, func(context.Context, InstallRequest, string) error { return nil })
	defer installer.Close()
	_, err := installer.Start(InstallRequest{Engine: "chromix", URL: server.URL, InstallDir: filepath.Join(root, "chromix")})
	if err != nil {
		t.Fatal(err)
	}
	progress := waitInstallFinished(t, installer, "chromix")
	if progress.Stage != "failed" || !strings.Contains(progress.Error, "entry binary") {
		t.Fatalf("missing entry progress = %#v", progress)
	}
	if _, err := os.Stat(filepath.Join(root, "chromix")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incomplete install directory exists, stat error = %v", err)
	}
}

func TestInstallerCancelCleansTemporaryFilesAndPreventsDuplicate(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1024))
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	root := t.TempDir()
	installer := NewInstaller(root, func(context.Context, InstallRequest, string) error { return nil })
	_, err := installer.Start(InstallRequest{Engine: "chromix", URL: server.URL, InstallDir: filepath.Join(root, "chromix")})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if _, err := installer.Start(InstallRequest{Engine: "chromix", URL: server.URL}); !errors.Is(err, ErrInstallInProgress) {
		t.Fatalf("duplicate start error = %v", err)
	}
	progress, found := installer.Cancel("chromix")
	if !found || progress.Stage != "cancelled" || progress.Active {
		t.Fatalf("cancel result = %#v, found=%v", progress, found)
	}
	installer.Close()
	if got := installer.Status()["chromix"]; got.Stage != "cancelled" {
		t.Fatalf("final cancelled progress = %#v", got)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-install-") {
			t.Fatalf("temporary directory was not cleaned: %s", entry.Name())
		}
	}
}

type installerZipEntry struct {
	name string
	mode os.FileMode
	body []byte
}

func installerZip(t *testing.T, entries []installerZipEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name}
		header.SetMode(entry.mode)
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func installerArchiveServer(t *testing.T, archive []byte) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", stringInt(len(archive)))
		_, _ = io.Copy(w, bytes.NewReader(archive))
	}))
	t.Cleanup(server.Close)
	return server
}

func waitInstallFinished(t *testing.T, installer *Installer, engine string) InstallProgress {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		progress := installer.Status()[engine]
		if !progress.Active {
			return progress
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("installer did not finish in time")
	return InstallProgress{}
}

func stringInt(value int) string {
	return strconv.Itoa(value)
}
