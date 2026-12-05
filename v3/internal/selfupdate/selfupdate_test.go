package selfupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type releaseAssetFixture struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

type releaseFixture struct {
	TagName     string                `json:"tag_name"`
	PublishedAt string                `json:"published_at"`
	HTMLURL     string                `json:"html_url"`
	Draft       bool                  `json:"draft"`
	Assets      []releaseAssetFixture `json:"assets"`
}

func TestDetectAt(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "bp-center")
	for _, test := range []struct {
		name          string
		component     string
		backend       string
		goos          string
		containerized bool
		mode          string
		supported     bool
	}{
		{name: "center docker", component: "center", containerized: true, mode: "docker"},
		{name: "node docker backend", component: "node", backend: "docker", mode: "docker"},
		{name: "node aio", component: "node", containerized: true, mode: "aio"},
		{name: "native writable", component: "center", goos: "linux", mode: "native", supported: true},
		{name: "native Darwin", component: "center", goos: "darwin", mode: "native", supported: true},
		{name: "native Windows", component: "node", goos: "windows", mode: "native", supported: true},
		{name: "unsupported platform", component: "center", goos: "freebsd", mode: "native"},
	} {
		t.Run(test.name, func(t *testing.T) {
			goos := test.goos
			if goos == "" {
				goos = "linux"
			}
			caps := DetectAt(test.component, test.backend, exePath, goos, "amd64", test.containerized)
			if caps.DeployMode != test.mode || caps.Supported != test.supported {
				t.Fatalf("DetectAt() = %#v", caps)
			}
		})
	}

	readonlyDir := t.TempDir()
	if err := os.Chmod(readonlyDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readonlyDir, 0o755)
	caps := DetectAt("center", "", filepath.Join(readonlyDir, "bp-center"), "linux", "amd64", false)
	if caps.Supported {
		t.Skip("process can write to a mode-read-only directory")
	}
	if caps.Reason != "二进制目录不可写（最小权限或只读加固部署），请使用宿主机命令更新" {
		t.Fatalf("read-only reason = %q", caps.Reason)
	}
}

func TestNewUpdaterRemovesStaleBackupFiles(t *testing.T) {
	dir, executable := makeExecutable(t, "center", elfBinary("old"))
	backup := filepath.Join(dir, ".bp-backup-bp-center.tmp")
	if err := os.WriteFile(backup, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	NewUpdater(UpdaterConfig{Component: "center", Executable: executable})
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatalf("stale backup remains after startup cleanup: %v", err)
	}
}

func TestCheckerLatestSumsCacheAndForce(t *testing.T) {
	archiveName := "bp-center-linux-amd64.tar.gz"
	archiveHash := strings.Repeat("a", 64)
	var latestRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo/releases/latest":
			latestRequests.Add(1)
			writeReleaseJSON(t, w, releaseFixture{
				TagName: "v3.4.0", PublishedAt: "2026-11-30T00:00:00Z", HTMLURL: "https://github.com/owner/repo/releases/tag/v3.4.0",
				Assets: []releaseAssetFixture{
					{Name: archiveName, BrowserDownloadURL: serverURL(r, "/downloads/center"), Size: 123, Digest: "sha256:" + strings.Repeat("b", 64)},
					{Name: "bp-node-linux-amd64.tar.gz", BrowserDownloadURL: serverURL(r, "/downloads/node"), Digest: "sha256:" + strings.Repeat("c", 64)},
					{Name: "not-an-asset.zip", BrowserDownloadURL: "https://example.invalid/file.zip"},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: serverURL(r, "/downloads/sums")},
				},
			})
		case "/downloads/sums":
			fmt.Fprintf(w, "%s  %s\n", archiveHash, archiveName)
		case "/downloads/center", "/downloads/node":
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	checker := NewChecker("owner/repo", server.URL, time.Hour)

	info := checker.Check(context.Background(), false)
	if info.Error != "" || info.Tag != "v3.4.0" || info.Version != "3.4.0" {
		t.Fatalf("Check() = %#v", info)
	}
	asset, ok := AssetFor(info, "center", "linux", "amd64")
	if !ok || asset.SHA256 != archiveHash || asset.SizeBytes != 123 {
		t.Fatalf("center asset = %#v, %v", asset, ok)
	}
	asset, ok = AssetFor(info, "node", "linux", "amd64")
	if !ok || asset.SHA256 != strings.Repeat("c", 64) {
		t.Fatalf("node digest fallback = %#v, %v", asset, ok)
	}
	if _, ok := info.Assets["not-an-asset.zip"]; ok {
		t.Fatal("non-release archive asset was included")
	}
	if cached := checker.Cached(); cached.Tag != info.Tag || cached.Assets[archiveName].SHA256 != archiveHash {
		t.Fatalf("Cached() = %#v", cached)
	}
	checker.Check(context.Background(), false)
	if latestRequests.Load() != 1 {
		t.Fatalf("latest request count after cache hit = %d", latestRequests.Load())
	}
	checker.Check(context.Background(), true)
	if latestRequests.Load() != 2 {
		t.Fatalf("latest request count after forced check = %d", latestRequests.Load())
	}
}

func TestCheckerFallsBackToFirstPublishedRelease(t *testing.T) {
	var fallbackRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/owner/repo/releases/latest" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/repos/owner/repo/releases" || r.URL.Query().Get("per_page") != "5" {
			t.Errorf("unexpected request %s", r.URL.String())
			http.NotFound(w, r)
			return
		}
		fallbackRequests.Add(1)
		writeReleaseJSON(t, w, []releaseFixture{
			{TagName: "v9.0.0-draft", Draft: true},
			{TagName: "v3.3.0", HTMLURL: "release-page", Assets: []releaseAssetFixture{
				{Name: "bp-node-linux-amd64.tar.gz", BrowserDownloadURL: serverURL(r, "/archive"), Size: 55},
			}},
		})
	}))
	defer server.Close()
	info := NewChecker("owner/repo", server.URL, time.Minute).Check(context.Background(), false)
	if info.Error != "" || info.Tag != "v3.3.0" || fallbackRequests.Load() != 1 {
		t.Fatalf("fallback result = %#v, requests %d", info, fallbackRequests.Load())
	}
}

func TestUpdaterSuccessfulUpgrade(t *testing.T) {
	archive := makeArchive(t, map[string][]byte{"bp-center": elfBinary("new")})
	hash := sha256.Sum256(archive)
	dir, executable := makeExecutable(t, "center", elfBinary("old"))
	server := archiveServer(archive)
	defer server.Close()
	restarted := make(chan string, 1)
	containerized := false
	updater := NewUpdater(UpdaterConfig{Component: "center", Executable: executable, Containerized: &containerized,
		RestartDelay: time.Millisecond, OnRestart: func(path string) { restarted <- path }})
	status, err := updater.Start(UpgradeRequest{Version: "3.1.0", URL: server.URL, SHA256: hex.EncodeToString(hash[:])})
	if err != nil || !status.Active {
		t.Fatalf("Start() = %#v, %v", status, err)
	}
	status = waitForUpgrade(t, updater)
	if status.Stage != "restarting" || !status.SHA256Verified || status.Percent != 100 {
		t.Fatalf("successful status = %#v", status)
	}
	select {
	case got := <-restarted:
		if got != executable {
			t.Fatalf("restart executable = %q, want %q", got, executable)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("restart callback was not called")
	}
	if got, err := os.ReadFile(executable); err != nil || !bytes.Equal(got, elfBinary("new")) {
		t.Fatalf("installed executable = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".bp-backup-bp-center.tmp")); !os.IsNotExist(err) {
		t.Fatalf("backup remains after successful update: %v", err)
	}
}

func TestUpdaterRejectsBadArchivesWithoutReplacingBinary(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries map[string][]byte
		wantErr string
	}{
		{name: "invalid ELF", entries: map[string][]byte{"bp-center": []byte("nope")}, wantErr: "not an ELF binary"},
		{name: "path traversal", entries: map[string][]byte{"../evil": []byte("bad"), "bp-center": elfBinary("new")}, wantErr: "unsupported archive path"},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive := makeArchive(t, test.entries)
			_, executable := makeExecutable(t, "center", elfBinary("old"))
			server := archiveServer(archive)
			defer server.Close()
			containerized := false
			updater := NewUpdater(UpdaterConfig{Component: "center", Executable: executable, Containerized: &containerized})
			if _, err := updater.Start(UpgradeRequest{URL: server.URL}); err != nil {
				t.Fatal(err)
			}
			status := waitForUpgrade(t, updater)
			if status.Stage != "failed" || !strings.Contains(status.Error, test.wantErr) {
				t.Fatalf("failure status = %#v", status)
			}
			if got, err := os.ReadFile(executable); err != nil || !bytes.Equal(got, elfBinary("old")) {
				t.Fatalf("original executable changed: %q, %v", got, err)
			}
		})
	}
}

func TestUpdaterRejectsSHA256Mismatch(t *testing.T) {
	archive := makeArchive(t, map[string][]byte{"bp-center": elfBinary("new")})
	_, executable := makeExecutable(t, "center", elfBinary("old"))
	server := archiveServer(archive)
	defer server.Close()
	containerized := false
	updater := NewUpdater(UpdaterConfig{Component: "center", Executable: executable, Containerized: &containerized})
	if _, err := updater.Start(UpgradeRequest{URL: server.URL, SHA256: strings.Repeat("0", 64)}); err != nil {
		t.Fatal(err)
	}
	status := waitForUpgrade(t, updater)
	if status.Stage != "failed" || status.Error != "SHA-256 mismatch" || status.SHA256Verified {
		t.Fatalf("mismatch status = %#v", status)
	}
	if got, err := os.ReadFile(executable); err != nil || !bytes.Equal(got, elfBinary("old")) {
		t.Fatalf("original executable changed: %q, %v", got, err)
	}
}

func TestUpdaterRejectsReadOnlyBinaryDirectory(t *testing.T) {
	dir, executable := makeExecutable(t, "center", elfBinary("old"))
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	containerized := false
	updater := NewUpdater(UpdaterConfig{Component: "center", Executable: executable, Containerized: &containerized})
	if updater.Capabilities().Supported {
		t.Skip("process can write to a mode-read-only directory")
	}
	_, err := updater.Start(UpgradeRequest{URL: "https://example.com/release.tar.gz"})
	if err == nil {
		t.Fatal("Start accepted a read-only binary directory")
	}
	if !strings.Contains(err.Error(), "二进制目录不可写") {
		t.Fatalf("read-only error = %v", err)
	}
}

func TestStageAndInstallArchiveFiles(t *testing.T) {
	dir, executable := makeExecutable(t, "node", elfBinary("old"))
	archivePath := filepath.Join(t.TempDir(), "release.tar.gz")
	archive := makeArchive(t, map[string][]byte{
		"bp-node":         elfBinary("new-node"),
		"bp-display":      elfBinary("new-display"),
		"bp-selkies":      elfBinary("new-selkies"),
		"install-node.sh": []byte("#!/bin/sh\n"),
	})
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	staged, err := stageArchive(archivePath, dir, "node", "linux")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, file := range staged {
			os.Remove(file.path)
		}
	}()
	if err := installFiles(dir, staged); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(executable); err != nil || !bytes.Equal(got, elfBinary("new-node")) {
		t.Fatalf("installed node binary = %q, %v", got, err)
	}
	for name, want := range map[string][]byte{
		"bp-display":      elfBinary("new-display"),
		"bp-selkies":      elfBinary("new-selkies"),
		"install-node.sh": []byte("#!/bin/sh\n"),
	} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("installed %s = %q, %v", name, got, err)
		}
	}
}

func TestStageArchiveRejectsUnsafeEntries(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries map[string][]byte
		wantErr string
	}{
		{name: "path traversal", entries: map[string][]byte{"../evil": []byte("bad"), "bp-center": elfBinary("new")}, wantErr: "unsupported archive path"},
		{name: "invalid ELF", entries: map[string][]byte{"bp-center": []byte("nope")}, wantErr: "not an ELF binary"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			archivePath := filepath.Join(t.TempDir(), "release.tar.gz")
			if err := os.WriteFile(archivePath, makeArchive(t, test.entries), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := stageArchive(archivePath, dir, "center", "linux")
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("stageArchive error = %v", err)
			}
			staged, err := filepath.Glob(filepath.Join(dir, ".bp-upgrade-*"))
			if err != nil || len(staged) != 0 {
				t.Fatalf("staged files after rejection = %v, %v", staged, err)
			}
		})
	}
}

func TestStageArchiveValidatesDarwinAndWindowsHeaders(t *testing.T) {
	for _, test := range []struct {
		name    string
		goos    string
		binary  []byte
		wantErr string
	}{
		{name: "Mach-O little endian", goos: "darwin", binary: []byte{0xcf, 0xfa, 0xed, 0xfe, 'M'}},
		{name: "Mach-O big endian", goos: "darwin", binary: []byte{0xfe, 0xed, 0xfa, 0xcf, 'M'}},
		{name: "Mach-O universal", goos: "darwin", binary: []byte{0xca, 0xfe, 0xba, 0xbe, 'M'}},
		{name: "invalid Mach-O", goos: "darwin", binary: []byte("NOPE"), wantErr: "not a Mach-O binary"},
		{name: "PE", goos: "windows", binary: []byte{'M', 'Z', 0, 0, 'P'}},
		{name: "invalid PE", goos: "windows", binary: []byte("NOPE"), wantErr: "not a PE binary"},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := "bp-center"
			if test.goos == "windows" {
				name += ".exe"
			}
			archivePath := filepath.Join(t.TempDir(), "release.tar.gz")
			if err := os.WriteFile(archivePath, makeArchive(t, map[string][]byte{name: test.binary}), 0o600); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			staged, err := stageArchive(archivePath, dir, "center", test.goos)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("stageArchive error = %v, want containing %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(staged) != 1 || staged[0].name != name {
				t.Fatalf("staged files = %#v", staged)
			}
			for _, file := range staged {
				os.Remove(file.path)
			}
		})
	}
}

func makeExecutable(t *testing.T, component string, contents []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	name := "bp-center"
	if component == "node" {
		name = "bp-node"
	}
	executable := filepath.Join(dir, name)
	if err := os.WriteFile(executable, contents, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, executable
}

func elfBinary(payload string) []byte {
	return append([]byte{0x7f, 'E', 'L', 'F'}, []byte(payload)...)
}

func makeArchive(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	writer := tar.NewWriter(compressed)
	for name, contents := range entries {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(contents)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func archiveServer(archive []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		w.Write(archive)
	}))
}

func waitForUpgrade(t *testing.T, updater *Updater) UpgradeStatus {
	t.Helper()
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			status := updater.Status()
			if !status.Active {
				return status
			}
		case <-deadline:
			t.Fatal("upgrade did not finish")
		}
	}
}

func writeReleaseJSON(t *testing.T, w http.ResponseWriter, value interface{}) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("write release fixture: %v", err)
	}
}

func serverURL(r *http.Request, path string) string {
	return "http://" + r.Host + path
}

func TestPackageSizesEmbeddedAndReleaseManifest(t *testing.T) {
	embedded := DefaultPackageSizes()
	if embedded.Version == "" {
		t.Fatal("embedded package sizes missing version")
	}
	if embedded.Archives["bp-node-linux-amd64.tar.gz"] <= 0 {
		t.Fatalf("missing embedded linux amd64 node archive size: %#v", embedded.Archives)
	}
	if embedded.Images["bp-node-aio:selkies"].AMD64 <= 0 || embedded.Images["bp-worker:xvnc"].ARM64 <= 0 {
		t.Fatalf("missing embedded GHCR image sizes: %#v", embedded.Images)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/bp/releases/latest" {
			writeReleaseJSON(t, w, githubRelease{
				TagName: "v3.9.0",
				HTMLURL: "https://example.invalid/releases/v3.9.0",
				Body:    "> **升级建议**：仅需升级 `bp-center`。\r\n\r\n### 新功能\r\n- feat(proxy): test note\r\n",
				Assets: []githubReleaseAsset{
					{Name: "bp-node-linux-amd64.tar.gz", BrowserDownloadURL: serverURL(r, "/node.tar.gz"), Size: 11111111},
					{Name: "release-sizes.json", BrowserDownloadURL: serverURL(r, "/release-sizes.json"), Size: 512},
				},
			})
			return
		}
		if r.URL.Path == "/release-sizes.json" {
			writeReleaseJSON(t, w, PackageSizes{
				Version:  "v3.9.0",
				Archives: map[string]int64{"bp-node-linux-arm64.tar.gz": 9999999},
				Images:   map[string]ImageArchSizes{"bp-node-aio:selkies": {AMD64: 400000000, ARM64: 380000000}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	checker := NewChecker("acme/bp", server.URL, time.Minute)
	info := checker.Check(context.Background(), true)
	if info.Error != "" {
		t.Fatalf("unexpected release check error: %s", info.Error)
	}
	effective := EffectivePackageSizes(info)
	if effective.Version != "v3.9.0" {
		t.Fatalf("effective version = %q, want v3.9.0", effective.Version)
	}
	if effective.Archives["bp-node-linux-amd64.tar.gz"] != 11111111 {
		t.Fatalf("amd64 archive size = %d, want 11111111", effective.Archives["bp-node-linux-amd64.tar.gz"])
	}
	if effective.Archives["bp-node-linux-arm64.tar.gz"] != 9999999 {
		t.Fatalf("arm64 archive size = %d, want 9999999", effective.Archives["bp-node-linux-arm64.tar.gz"])
	}
	if effective.Images["bp-node-aio:selkies"].AMD64 != 400000000 {
		t.Fatalf("aio selkies size = %#v", effective.Images["bp-node-aio:selkies"])
	}
	if effective.Images["bp-relay"].AMD64 <= 0 {
		t.Fatalf("expected fallback embedded bp-relay size, got %#v", effective.Images["bp-relay"])
	}
	if !strings.Contains(info.Notes, "仅需升级") || !strings.Contains(checker.Cached().Notes, "feat(proxy): test note") {
		t.Fatalf("unexpected release notes: %q", info.Notes)
	}
}
