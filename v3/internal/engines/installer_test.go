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
	if _, found := LookupCatalog("chromix", "windows", "amd64"); !found {
		t.Fatal("catalog is missing chromix windows/amd64")
	}
	if EntryBinaryRel("chromix") != "chrome" || EntryBinaryRel("camoufox") != "camoufox" ||
		EntryBinaryRelForOS("chromix", "darwin") != "Chromium.app/Contents/MacOS/Chromium" ||
		EntryBinaryRelForOS("camoufox", "darwin") != "Camoufox.app/Contents/MacOS/camoufox" ||
		EntryBinaryRelForOS("chromix", "windows") != "chrome.exe" ||
		EntryBinaryRelForOS("camoufox", "windows") != "camoufox.exe" ||
		EntryBinaryRelForOS("chromix", "") != "chrome" {
		t.Fatal("unexpected entry binary mapping")
	}
}

func TestCrossPlatformCatalogEntries(t *testing.T) {
	entries := []CatalogEntry{
		{Engine: "chromix", Version: "157.0.8103.78", GOOS: "darwin", GOARCH: "arm64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-mac-arm64.zip", SHA256: "10ba5c73f41b0bed6cdde8f4e0fab8c1515a3b67a18d884b05c78d6f6379d708", ApproxBytes: 215468069, EntryRel: "Chromium.app/Contents/MacOS/Chromium"},
		{Engine: "chromix", Version: "157.0.8103.78", GOOS: "darwin", GOARCH: "amd64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-mac-x64.zip", SHA256: "119413321239914378c673003540df34e05dd58ded38bcc2c4874511ee2671a9", ApproxBytes: 226041478, EntryRel: "Chromium.app/Contents/MacOS/Chromium"},
		{Engine: "chromix", Version: "157.0.8103.78", GOOS: "windows", GOARCH: "amd64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-win-x64.zip", SHA256: "ba5be91a09df9648f665ae9a6b680b512568543b3e46518aff46e0b5cab98557", ApproxBytes: 216671038, EntryRel: "chrome.exe"},
		{Engine: "chromix", Version: "157.0.8103.78", GOOS: "windows", GOARCH: "arm64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-win-arm64.zip", SHA256: "3b8b93a5eae82e863a56ceb5ee9b29a106e520d58d0809fdb63fa167edd64149", ApproxBytes: 211808347, EntryRel: "chrome.exe"},
		{Engine: "camoufox", Version: "159.0-beta.43", GOOS: "darwin", GOARCH: "arm64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-mac.arm64.zip", SHA256: "7a9e73d261912566ba29170fdaf9d8d98be6b15e228727b3f72ad7a69ef89bdc", ApproxBytes: 1303552990, EntryRel: "Camoufox.app/Contents/MacOS/camoufox"},
		{Engine: "camoufox", Version: "159.0-beta.43", GOOS: "darwin", GOARCH: "amd64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-mac.x86_64.zip", SHA256: "388ef3c7c36b53f5ec3fdf1ccc60efd1cea1d8b16656ac1e8025fe421256b695", ApproxBytes: 1311552357, EntryRel: "Camoufox.app/Contents/MacOS/camoufox"},
		{Engine: "camoufox", Version: "159.0-beta.43", GOOS: "windows", GOARCH: "amd64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-win.x86_64.zip", SHA256: "e9bba4a1057dec1ecb84c40d860529b67ecd18a70a3ad47ad4055522f3b092b4", ApproxBytes: 1327924520, EntryRel: "camoufox.exe"},
	}
	for _, want := range entries {
		got, found := LookupCatalog(want.Engine, want.GOOS, want.GOARCH)
		if !found || got.Version != want.Version || got.URL != want.URL || got.SHA256 != want.SHA256 ||
			got.ApproxBytes != want.ApproxBytes || got.EntryRel != want.EntryRel {
			t.Errorf("catalog %s/%s/%s = %#v, found %v", want.Engine, want.GOOS, want.GOARCH, got, found)
		}
	}
	if got := CatalogForPlatform("windows", "arm64"); len(got) != 1 || got[0].Engine != "chromix" {
		t.Fatalf("windows/arm64 catalog = %#v", got)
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

func TestExtractArchivePreservesAppBundlesAndWindowsEntryFiles(t *testing.T) {
	for _, test := range []struct {
		name       string
		engine     string
		goos       string
		entries    []installerZipEntry
		entryPath  string
		checkWrite bool
	}{
		{
			name:   "darwin app bundle",
			engine: "camoufox",
			goos:   "darwin",
			entries: []installerZipEntry{
				{name: "Camoufox.app/", mode: os.ModeDir | 0o755},
				{name: "Camoufox.app/Contents/MacOS/camoufox", mode: 0o755, body: []byte("browser")},
			},
			entryPath: "Camoufox.app/Contents/MacOS/camoufox",
		},
		{
			name:   "windows executable",
			engine: "chromix",
			goos:   "windows",
			entries: []installerZipEntry{
				{name: "chromix-win-x64/", mode: os.ModeDir | 0o755},
				{name: "chromix-win-x64/chrome.exe", mode: 0o444, body: []byte("MZbrowser")},
			},
			entryPath:  "chrome.exe",
			checkWrite: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			archivePath := filepath.Join(t.TempDir(), "engine.zip")
			if err := os.WriteFile(archivePath, installerZip(t, test.entries), 0o600); err != nil {
				t.Fatal(err)
			}
			extractDir := filepath.Join(t.TempDir(), "extract")
			if err := os.Mkdir(extractDir, 0o700); err != nil {
				t.Fatal(err)
			}
			job := &installJob{request: InstallRequest{GOOS: test.goos}}
			if err := extractArchive(context.Background(), archivePath, extractDir, test.engine, &Installer{}, job); err != nil {
				t.Fatal(err)
			}
			entryPath := filepath.Join(extractDir, filepath.FromSlash(test.entryPath))
			info, err := os.Stat(entryPath)
			if err != nil || !info.Mode().IsRegular() {
				t.Fatalf("entry %q stat = %v, %v", entryPath, info, err)
			}
			if test.checkWrite && info.Mode().Perm()&0o200 == 0 {
				t.Fatalf("Windows entry mode = %#o, missing owner write permission", info.Mode().Perm())
			}
			if test.goos == "darwin" {
				if _, err := os.Stat(filepath.Join(extractDir, "Contents", "MacOS", "camoufox")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf(".app bundle was stripped, stat error = %v", err)
				}
			}
		})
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
