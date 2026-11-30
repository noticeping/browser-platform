package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/center"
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

func TestRestoreFromFile(t *testing.T) {
	archive, passphrase := createCenterBackup(t)
	dir := filepath.Join(t.TempDir(), "restored-center")
	var output bytes.Buffer
	if err := run([]string{"restore", "--file", archive, "--dir", dir, "--passphrase", passphrase}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "file \""+archive+"\"") || !strings.Contains(output.String(), "center version "+buildinfo.Short()) ||
		!strings.Contains(output.String(), "to "+dir) {
		t.Fatalf("restore confirmation = %q", output.String())
	}
	verifyRestoredCenter(t, dir, passphrase)
}

func TestRestoreFromLocalSinkUsesLatestSequence(t *testing.T) {
	archive, passphrase := createCenterBackup(t)
	archiveData, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(archiveData)
	sinkDir := filepath.Join(t.TempDir(), "archive")
	if err := backupsink.NewLocalSink(sinkDir).Put(context.Background(), "_center", 7, archive, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored-center")
	var output bytes.Buffer
	if err := run([]string{"restore", "--local-dir", sinkDir, "--dir", dir, "--passphrase", passphrase}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "seq 7") || !strings.Contains(output.String(), "center version "+buildinfo.Short()) ||
		!strings.Contains(output.String(), "to "+dir) {
		t.Fatalf("restore confirmation = %q", output.String())
	}
	verifyRestoredCenter(t, dir, passphrase)
}

func createCenterBackup(t *testing.T) (string, string) {
	t.Helper()
	passphrase := "bp-center restore test passphrase"
	service, err := center.New(center.Config{Dir: filepath.Join(t.TempDir(), "source"), PanelOrigin: "http://127.0.0.1:17990",
		AdminPassword: "restore-admin-password", RecoveryPassphrase: passphrase})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	archive := filepath.Join(t.TempDir(), "center.bpcenter")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.ExportEncryptedCenterBackup(context.Background(), file); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return archive, passphrase
}

func verifyRestoredCenter(t *testing.T, dir, passphrase string) {
	t.Helper()
	service, err := center.New(center.Config{Dir: dir, PanelOrigin: "http://127.0.0.1:17990", RecoveryPassphrase: passphrase})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	form := url.Values{"password": {"restore-admin-password"}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	service.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("restored administrator login status = %d", response.Code)
	}
}
