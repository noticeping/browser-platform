package center

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/centerbackup"
)

func TestFormatHumanBytes(t *testing.T) {
	tests := []struct {
		name string
		size int64
		want string
	}{
		{name: "bytes", size: 512, want: "512 B"},
		{name: "kibibytes", size: 38254, want: "37.4 KiB"},
		{name: "mebibytes", size: 3 << 20, want: "3.00 MiB"},
		{name: "gibibytes", size: 3 << 30, want: "3.00 GiB"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := formatHumanBytes(test.size); got != test.want {
				t.Fatalf("formatHumanBytes(%d) = %q, want %q", test.size, got, test.want)
			}
		})
	}
}

func TestCenterStateBackupRequiresExplicitRecoveryPassphrase(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "")
	if service.HasConfiguredRecoveryPassphrase() {
		t.Fatal("random vault passphrase marked as configured")
	}
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: t.TempDir()}, "", false); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveCenterStateBackupConfig(true, 6, 7); err == nil || err.Error() != errCenterBackupPassphrase.Error() {
		t.Fatalf("enable without passphrase error = %v", err)
	}
	if _, err := service.RunCenterStateBackupNow(context.Background()); err == nil || err.Error() != errCenterBackupPassphrase.Error() {
		t.Fatalf("run without passphrase error = %v", err)
	}
	if _, _, err := service.ExportEncryptedCenterBackup(context.Background(), io.Discard); err == nil || err.Error() != errCenterBackupPassphrase.Error() {
		t.Fatalf("export without passphrase error = %v", err)
	}
}

func TestCenterStateBackupLocalPruneAndRestore(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	if err := service.store.SetSetting(deletedBrowserNamesSetting, `{"deleted-browser":"Private Browser Name"}`); err != nil {
		t.Fatal(err)
	}
	if err := service.store.UpsertNode("backup-node", "Backup node", "cert-1", []byte("test signing key"), "{}", service.now().Unix()); err != nil {
		t.Fatal(err)
	}
	if !service.HasConfiguredRecoveryPassphrase() {
		t.Fatal("explicit startup passphrase was not recorded")
	}
	archiveDir := filepath.Join(t.TempDir(), "archive")
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: archiveDir}, "", false); err != nil {
		t.Fatal(err)
	}
	oldArchive := filepath.Join(t.TempDir(), "old.bpcenter")
	if err := os.WriteFile(oldArchive, []byte("old backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := backupsink.NewLocalSink(archiveDir).Put(context.Background(), centerBackupScopeID, 40, oldArchive, ""); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveCenterStateBackupConfig(true, 6, 2); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := service.RunCenterStateBackupNow(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	cfg := service.GetCenterStateBackupConfig()
	if cfg.LastSeq != 43 || cfg.LastSizeBytes <= 0 || cfg.LastSHA256 == "" || cfg.LastError != "" {
		t.Fatalf("backup state = %#v", cfg)
	}
	seqs, err := backupsink.NewLocalSink(archiveDir).ListSeqs(context.Background(), centerBackupScopeID)
	if err != nil || !reflect.DeepEqual(seqs, []uint64{42, 43}) {
		t.Fatalf("pruned backup sequences = %v, %v", seqs, err)
	}
	originalNodes, err := service.store.ListNodes()
	if err != nil {
		t.Fatal(err)
	}
	originalPasswordHash, err := service.store.GetSetting("admin_password_hash")
	if err != nil {
		t.Fatal(err)
	}
	originalFingerprint := service.CenterCertStatus().Fingerprint
	archive := filepath.Join(t.TempDir(), "center.bpcenter")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := backupsink.NewLocalSink(archiveDir).Get(context.Background(), centerBackupScopeID, 43, file); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archive)
	if err != nil || !bytes.HasPrefix(data, []byte(centerbackup.Magic)) {
		t.Fatalf("stored archive header = %q, %v", data[:min(len(data), len(centerbackup.Magic))], err)
	}
	restoredDir := filepath.Join(t.TempDir(), "restored")
	archiveFile, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := centerbackup.Restore(archiveFile, "recovery test passphrase 123", restoredDir, false); err != nil {
		archiveFile.Close()
		t.Fatal(err)
	}
	archiveFile.Close()
	restored := newCenterBackupServer(t, restoredDir, "recovery test passphrase 123")
	if got := restored.CenterCertStatus().Fingerprint; got != originalFingerprint {
		t.Fatalf("restored CA fingerprint = %q, want %q", got, originalFingerprint)
	}
	passwordHash, err := restored.store.GetSetting("admin_password_hash")
	if err != nil || passwordHash != originalPasswordHash || !checkPassword("center-test-password", passwordHash) {
		t.Fatalf("restored administrator password hash = %q, %v", passwordHash, err)
	}
	nodes, err := restored.store.ListNodes()
	if err != nil || !reflect.DeepEqual(nodes, originalNodes) {
		t.Fatalf("restored nodes = %#v, want %#v, error %v", nodes, originalNodes, err)
	}
	if err := service.SaveCenterStateBackupConfig(false, 12, 2); err != nil {
		t.Fatal(err)
	}
	updated := service.GetCenterStateBackupConfig()
	if updated.Enabled || updated.IntervalHours != 12 || updated.KeepCount != 2 || updated.LastSeq != cfg.LastSeq ||
		updated.LastBackupAt != cfg.LastBackupAt || updated.LastSizeBytes != cfg.LastSizeBytes || updated.LastSHA256 != cfg.LastSHA256 || updated.LastError != cfg.LastError {
		t.Fatalf("saving config did not preserve backup status: before %#v, after %#v", cfg, updated)
	}
	if _, err := restored.store.GetSetting(deletedBrowserNamesSetting); err == nil {
		t.Fatal("remote center backup included the local-only deleted browser name memo")
	}
}

func TestCenterStateBackupS3Sink(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)
	remote := centerBackupTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			objects[key], _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				keys := make([]string, 0, len(objects))
				for name := range objects {
					keys = append(keys, name)
				}
				sort.Strings(keys)
				w.Header().Set("Content-Type", "application/xml")
				_, _ = io.WriteString(w, "<ListBucketResult><IsTruncated>false</IsTruncated>")
				for _, name := range keys {
					_, _ = fmt.Fprintf(w, "<Contents><Key>%s</Key></Contents>", name)
				}
				_, _ = io.WriteString(w, "</ListBucketResult>")
				return
			}
			data, ok := objects[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	})}
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	sink, err := backupsink.NewS3Sink(backupsink.S3Config{Endpoint: "http://s3.test", Region: "auto", Bucket: "bucket",
		AccessKey: "test-access", SecretKey: "test-secret", Client: &http.Client{Transport: remote}})
	if err != nil {
		t.Fatal(err)
	}
	service.remoteSink = sink
	cfg, err := service.RunCenterStateBackupNow(context.Background())
	if err != nil || cfg.LastSeq != 1 {
		t.Fatalf("S3 center backup = %#v, %v", cfg, err)
	}
	mu.Lock()
	defer mu.Unlock()
	archive := objects["_center/seq-00000000000000000001.bpbundle"]
	if !bytes.HasPrefix(archive, []byte(centerbackup.Magic)) {
		t.Fatalf("S3 archive does not contain encrypted center backup: %q", archive[:min(len(archive), len(centerbackup.Magic))])
	}
}

func TestCenterStateBackupScheduled(t *testing.T) {
	dir := t.TempDir()
	service, err := New(Config{Dir: filepath.Join(dir, "center"), PanelOrigin: "http://127.0.0.1:17990",
		AdminPassword: "center-test-password", RecoveryPassphrase: "recovery test passphrase 123", StateBackupTick: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	archiveDir := filepath.Join(dir, "archive")
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: archiveDir}, "", false); err != nil {
		t.Fatal(err)
	}
	cfg := service.GetCenterStateBackupConfig()
	cfg.Enabled, cfg.LastBackupAt = true, service.now().Add(-7*time.Hour).Unix()
	if err := service.saveCenterStateBackupConfig(cfg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := service.GetCenterStateBackupConfig(); got.LastSeq == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("scheduled backup did not run: %#v", service.GetCenterStateBackupConfig())
}

type centerBackupTransport struct {
	handler http.Handler
}

func (transport centerBackupTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	transport.handler.ServeHTTP(response, request)
	result := response.Result()
	result.Request = request
	return result, nil
}

func TestCenterStateBackupHTTPRoutes(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: filepath.Join(t.TempDir(), "archive")}, "", false); err != nil {
		t.Fatal(err)
	}
	sessionID, csrf := "center-backup-test-session", "center-backup-test-csrf"
	service.sessions[sessionID] = centerSession{CSRF: csrf, ExpiresAt: service.now().Add(time.Hour).Unix()}
	post := func(path string, form url.Values) *http.Response {
		form.Set("csrf", csrf)
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", service.cfg.PanelOrigin)
		request.AddCookie(&http.Cookie{Name: "bp_center_session", Value: sessionID})
		response := httptest.NewRecorder()
		service.ServeHTTP(response, request)
		return response.Result()
	}
	response := post("/settings/backup/center-config", url.Values{"enabled": {"on"}, "interval_hours": {"6"}, "keep_count": {"2"}})
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || !service.GetCenterStateBackupConfig().Enabled {
		t.Fatalf("save center backup config response/config = %d/%#v", response.StatusCode, service.GetCenterStateBackupConfig())
	}
	response = post("/settings/backup/center-now", url.Values{})
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || service.GetCenterStateBackupConfig().LastSeq != 1 {
		t.Fatalf("run center backup response/config = %d/%#v", response.StatusCode, service.GetCenterStateBackupConfig())
	}
	response = post("/settings/backup/center-download", url.Values{})
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(response.Header.Get("Content-Disposition"), "bp-center-backup-") || !bytes.HasPrefix(body, []byte(centerbackup.Magic)) {
		t.Fatalf("download response = %d, headers %#v, body size %d, error %v", response.StatusCode, response.Header, len(body), err)
	}
}

func TestBrowserCapsuleBackupConfigSyncsToNodes(t *testing.T) {
	test := newCenterTest(t)
	if got := test.server.GetBrowserCapsuleBackupConfig(); got != (BrowserCapsuleBackupConfig{Enabled: true, KeepCount: 5, CenterKeepCount: 5}) {
		t.Fatalf("default browser capsule backup config = %#v", got)
	}
	for _, keepCount := range []int{-1, 31} {
		if _, _, err := test.server.SaveBrowserCapsuleBackupConfig(true, keepCount, 5); err == nil || err.Error() != "外部存储单实例保留份数须在 0–30 之间" {
			t.Fatalf("keep count %d validation error = %v", keepCount, err)
		}
	}
	for _, centerKeepCount := range []int{0, 31} {
		if _, _, err := test.server.SaveBrowserCapsuleBackupConfig(true, 5, centerKeepCount); err == nil || err.Error() != "中心本地金库保留份数须在 1–30 之间" {
			t.Fatalf("center keep count %d validation error = %v", centerKeepCount, err)
		}
	}

	enrollment := test.enroll(t, "capsule-backup-node", "")
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(test.server)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(mtls.Close)
	node, nodeStore, _, _ := startCenterTunnelNode(t, test.http.URL, mtls.URL, enrollment, true)
	defer node.Close()
	defer nodeStore.Close()
	if !waitForNodeTunnels(t, test.server, "capsule-backup-node") {
		t.Fatal("backup test node did not establish its mTLS tunnel")
	}

	centerBackup := CenterBackupConfig{Kind: "s3", Endpoint: "http://127.0.0.1:9000", Region: "auto", Bucket: "capsules", AccessKey: "center-access"}
	if _, _, err := test.server.SaveAndSyncBackupConfig(centerBackup, "saved-center-secret", false); err != nil {
		t.Fatal(err)
	}
	if synced, failed, err := test.server.SaveBrowserCapsuleBackupConfig(false, 8, 5); err != nil || synced != 1 || failed != 0 {
		t.Fatalf("disabled browser backup sync = %d/%d, %v", synced, failed, err)
	}
	if test.server.currentRemoteSink() == nil {
		t.Fatal("disabling node capsule upload cleared the center disaster-recovery sink")
	}
	var nodeConfig map[string]json.RawMessage
	encoded, err := nodeStore.GetSetting("backup_config_json")
	if err != nil || json.Unmarshal([]byte(encoded), &nodeConfig) != nil {
		t.Fatalf("disabled node backup config = %s, %v", encoded, err)
	}
	var kind string
	if err := json.Unmarshal(nodeConfig["kind"], &kind); err != nil || kind != "none" {
		t.Fatalf("disabled node backup kind = %q, %v", kind, err)
	}

	if synced, failed, err := test.server.SaveBrowserCapsuleBackupConfig(true, 2, 5); err != nil || synced != 1 || failed != 0 {
		t.Fatalf("enabled browser backup sync = %d/%d, %v", synced, failed, err)
	}
	encoded, err = nodeStore.GetSetting("backup_config_json")
	if err != nil {
		t.Fatal(err)
	}
	var enabledConfig struct {
		Kind      string `json:"kind"`
		KeepCount int    `json:"keep_count"`
	}
	if err := json.Unmarshal([]byte(encoded), &enabledConfig); err != nil || enabledConfig.Kind != "s3" || enabledConfig.KeepCount != 2 {
		t.Fatalf("enabled node backup config = %#v, %v", enabledConfig, err)
	}
	if secret, err := nodeStore.LoadS3SecretKey(); err != nil || secret != "saved-center-secret" {
		t.Fatalf("synced S3 secret = %q, %v", secret, err)
	}
	if test.server.currentRemoteSink() == nil {
		t.Fatal("enabled node capsule upload cleared the center disaster-recovery sink")
	}

	sessionID, csrf := "cloud-backup-test-session", "cloud-backup-test-csrf"
	test.server.sessions[sessionID] = centerSession{CSRF: csrf, ExpiresAt: test.server.now().Add(time.Hour).Unix()}
	postSettings := func(form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf", csrf)
		request := httptest.NewRequest(http.MethodPost, "/settings/backup/cloud", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "bp_center_session", Value: sessionID})
		response := httptest.NewRecorder()
		test.server.ServeHTTP(response, request)
		return response
	}
	firstLocalDir := filepath.Join(t.TempDir(), "node-backup-default-sync")
	response := postSettings(url.Values{"kind": {"local"}, "local_dir": {firstLocalDir}})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/settings?tab=backup&subtab=storage" {
		t.Fatalf("default cloud backup sync route = %d, %q", response.Code, response.Header().Get("Location"))
	}
	encoded, err = nodeStore.GetSetting("backup_config_json")
	if err != nil {
		t.Fatal(err)
	}
	var defaultSyncConfig struct {
		Kind      string `json:"kind"`
		LocalDir  string `json:"local_dir"`
		KeepCount int    `json:"keep_count"`
	}
	if err := json.Unmarshal([]byte(encoded), &defaultSyncConfig); err != nil || defaultSyncConfig.Kind != "local" ||
		defaultSyncConfig.LocalDir != firstLocalDir || defaultSyncConfig.KeepCount != 2 {
		t.Fatalf("cloud route without sync_nodes did not sync node config: %#v, %v", defaultSyncConfig, err)
	}
	secondLocalDir := filepath.Join(t.TempDir(), "node-backup-no-sync")
	response = postSettings(url.Values{"kind": {"local"}, "local_dir": {secondLocalDir}, "sync_nodes": {"0"}})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("explicit no-sync cloud backup route = %d", response.Code)
	}
	encoded, err = nodeStore.GetSetting("backup_config_json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(encoded), &defaultSyncConfig); err != nil || defaultSyncConfig.LocalDir != firstLocalDir {
		t.Fatalf("sync_nodes=0 changed node config: %#v, %v", defaultSyncConfig, err)
	}
}

func TestBrowserCapsuleBackupHTTPRoute(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	sessionID, csrf := "browser-backup-test-session", "browser-backup-test-csrf"
	service.sessions[sessionID] = centerSession{CSRF: csrf, ExpiresAt: service.now().Add(time.Hour).Unix()}
	form := url.Values{"csrf": {csrf}, "enabled": {"on"}, "keep_count": {"3"}, "center_keep_count": {"4"}}
	request := httptest.NewRequest(http.MethodPost, "/settings/backup/browser", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "bp_center_session", Value: sessionID})
	response := httptest.NewRecorder()
	service.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/settings?tab=backup&subtab=browser" {
		t.Fatalf("browser backup route response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	if got := service.GetBrowserCapsuleBackupConfig(); got != (BrowserCapsuleBackupConfig{Enabled: true, KeepCount: 3, CenterKeepCount: 4}) {
		t.Fatalf("browser backup route config = %#v", got)
	}
}

func newCenterBackupServer(t *testing.T, dir, passphrase string) *Server {
	t.Helper()
	service, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1:17990", AdminPassword: "center-test-password", RecoveryPassphrase: passphrase})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Errorf("close center backup test server: %v", err)
		}
	})
	return service
}
