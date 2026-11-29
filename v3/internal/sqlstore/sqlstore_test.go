package sqlstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeSealStateMachineAndSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	store, err := OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	keyInfo, err := os.Stat(filepath.Join(dir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 || keyInfo.Size() != 32 {
		t.Fatalf("secret.key mode/size = %o/%d", keyInfo.Mode().Perm(), keyInfo.Size())
	}
	if err := store.CreateBrowser("browser-a", 3); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveLocalProxy("proxy-a", "proxy", "http://127.0.0.1:8000", "user", "proxy-password"); err != nil {
		t.Fatal(err)
	}
	var encrypted []byte
	if err := store.db.QueryRow("SELECT password_cipher FROM local_proxies WHERE proxy_id='proxy-a'").Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encrypted), "proxy-password") {
		t.Fatal("proxy password was stored in plaintext")
	}
	password, err := store.LoadLocalProxy("proxy-a")
	if err != nil || password != "proxy-password" {
		t.Fatalf("decrypted proxy password = %q, %v", password, err)
	}
	if err := store.SaveS3SecretKey("s3-secret"); err != nil {
		t.Fatal(err)
	}
	var encryptedS3 []byte
	if err := store.db.QueryRow("SELECT secret_key_cipher FROM s3_settings WHERE setting_id=1").Scan(&encryptedS3); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encryptedS3), "s3-secret") {
		t.Fatal("S3 secret was stored in plaintext")
	}
	if err := store.MarkStart("browser-a"); err != nil {
		t.Fatal(err)
	}
	seq, err := store.BeginLocalSeal("browser-a")
	if err != nil || seq != 1 {
		t.Fatalf("reserved state sequence = %d, %v", seq, err)
	}
	if err := store.MarkStart("browser-a"); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("start during sealing error = %v", err)
	}
	if err := store.CompleteLocalSeal("browser-a", seq, "/capsules/one", "sha-one"); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkStart("browser-a"); err != nil {
		t.Fatal(err)
	}
	seq, err = store.BeginLocalSeal("browser-a")
	if err != nil || seq != 2 {
		t.Fatalf("second state sequence = %d, %v", seq, err)
	}
	if err := store.CompleteLocalSeal("browser-a", seq, "/capsules/two", "sha-two"); err != nil {
		t.Fatal(err)
	}
	var outboxCount, currentSeq int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM outbox WHERE browser_id='browser-a'").Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow("SELECT state_seq FROM browsers WHERE browser_id='browser-a'").Scan(&currentSeq); err != nil {
		t.Fatal(err)
	}
	if outboxCount != 1 || currentSeq != 2 {
		t.Fatalf("outbox count/state sequence = %d/%d", outboxCount, currentSeq)
	}
	var outboxSeq int
	if err := store.db.QueryRow("SELECT state_seq FROM outbox WHERE browser_id='browser-a'").Scan(&outboxSeq); err != nil || outboxSeq != 2 {
		t.Fatalf("outbox sequence = %d, %v", outboxSeq, err)
	}
	if fenced, err := store.ApplyObservedEpoch("browser-a", 5, false); err != nil || !fenced {
		t.Fatalf("observed higher epoch = %v, %v", fenced, err)
	}
	if err := store.MarkStart("browser-a"); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("fenced browser start error = %v", err)
	}
	if err := store.UpdateBrowserConfig("browser-a", func(config *BrowserConfig) error {
		config.Notes = "new config"
		return nil
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("fenced config update error = %v", err)
	}
	if err := store.SaveLocalToken("bpnode1.token-value", `{"browser":"read"}`); err != nil {
		t.Fatal(err)
	}
	var tokenHash, scopes string
	if err := store.db.QueryRow("SELECT token_hash, scopes_json FROM local_tokens").Scan(&tokenHash, &scopes); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256([]byte("bpnode1.token-value"))
	if tokenHash != hex.EncodeToString(wantHash[:]) || scopes != `{"browser":"read"}` {
		t.Fatalf("stored token metadata = %q, %q", tokenHash, scopes)
	}
}

func TestNodeConfigAndVacuumBackup(t *testing.T) {
	store, err := OpenNodeStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.CreateBrowser("browser-b", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig("browser-b", func(config *BrowserConfig) error {
		config.Engine = "chromium"
		config.Notes = "first revision"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var revision int
	if err := store.db.QueryRow("SELECT config_rev FROM browsers WHERE browser_id='browser-b'").Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if revision != 1 {
		t.Fatalf("config revision = %d", revision)
	}
	backup := filepath.Join(t.TempDir(), "node-backup.db")
	if err := store.BackupVacuumInto(backup); err != nil {
		t.Fatal(err)
	}
	copyDB, err := sql.Open("sqlite", backup)
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	var copiedRevision int
	if err := copyDB.QueryRow("SELECT config_rev FROM browsers WHERE browser_id='browser-b'").Scan(&copiedRevision); err != nil {
		t.Fatal(err)
	}
	if copiedRevision != 1 {
		t.Fatalf("backup config revision = %d", copiedRevision)
	}
}

func TestCenterMigrationFailoverAndEpochConflict(t *testing.T) {
	store, err := OpenCenterStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.AddNode("node-a", "source", "serial-a", []byte("key-a")); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateBrowser("browser-c", "node-a", "strict_lease", 180); err != nil {
		t.Fatal(err)
	}
	if err := store.StartMigration("move-1", "browser-c", "node-b"); err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateMigrationTarget("move-1"); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("early migration activation error = %v", err)
	}
	if err := store.MarkMigrationSourceSealed("move-1", 7, "/capsules/seven", "sha-seven"); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkMigrationSourceFenced("move-1"); err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateMigrationTarget("move-1"); err != nil {
		t.Fatal(err)
	}
	var owner string
	var epoch uint64
	var stage string
	if err := store.db.QueryRow("SELECT owner_node_id, owner_epoch FROM browsers WHERE browser_id='browser-c'").Scan(&owner, &epoch); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow("SELECT stage FROM migrations WHERE migration_id='move-1'").Scan(&stage); err != nil {
		t.Fatal(err)
	}
	if owner != "node-b" || epoch != 2 || stage != "target_activated" {
		t.Fatalf("migration commit = %q/%d/%q", owner, epoch, stage)
	}
	if err := store.SyncBrowserConfig("browser-c", 1, 0, 1, "old-epoch", `{"x":1}`); !errors.Is(err, ErrEpochExpired) {
		t.Fatalf("old owner epoch sync error = %v", err)
	}
	if err := store.ReconcileNodeEpoch("browser-c", "node-b", 8); err != nil {
		t.Fatal(err)
	}
	var fenced int
	if err := store.db.QueryRow("SELECT epoch_conflict_fenced FROM browsers WHERE browser_id='browser-c'").Scan(&fenced); err != nil {
		t.Fatal(err)
	}
	if fenced != 1 {
		t.Fatalf("epoch conflict fence = %d", fenced)
	}
	if _, err := store.FailoverBrowser("browser-c", "node-c", 1000, true); !errors.Is(err, ErrFenced) {
		t.Fatalf("fenced browser failover error = %v", err)
	}
}

func TestCenterFailoverPoliciesAndConfigConflict(t *testing.T) {
	store, err := OpenCenterStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.CreateBrowser("strict", "node-a", "strict_lease", 180); err != nil {
		t.Fatal(err)
	}
	if _, err := store.FailoverBrowser("strict", "node-b", 209, false); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("209-second strict failover error = %v", err)
	}
	if epoch, err := store.FailoverBrowser("strict", "node-b", 210, false); err != nil || epoch != 2 {
		t.Fatalf("210-second strict failover = %d, %v", epoch, err)
	}
	if err := store.CreateBrowser("autonomous", "node-a", "offline_autonomous", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.FailoverBrowser("autonomous", "node-b", 10, false); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("unconfirmed autonomous failover error = %v", err)
	}
	if epoch, err := store.FailoverBrowser("autonomous", "node-b", 10, true); err != nil || epoch != 2 {
		t.Fatalf("confirmed autonomous failover = %d, %v", epoch, err)
	}
	if err := store.CreateBrowser("config", "node-a", "strict_lease", 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncBrowserConfig("config", 1, 0, 1, "op-main", `{"main":true}`); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncBrowserConfig("config", 1, 0, 1, "op-offline", `{"offline":true}`); !errors.Is(err, ErrConfigConflict) {
		t.Fatalf("offline configuration conflict error = %v", err)
	}
	if err := store.SyncBrowserConfig("config", 1, 0, 1, "op-offline", `{"offline":true}`); err != nil {
		t.Fatalf("duplicate operation was not idempotent: %v", err)
	}
	var revision int
	var snapshot, conflict string
	if err := store.db.QueryRow("SELECT config_rev, snapshot_json, conflict_json FROM browsers WHERE browser_id='config'").Scan(&revision, &snapshot, &conflict); err != nil {
		t.Fatal(err)
	}
	if revision != 1 || snapshot != `{"main":true}` || !strings.Contains(conflict, `"op_id":"op-offline"`) {
		t.Fatalf("config sync state = %d, %q, %q", revision, snapshot, conflict)
	}
}

func TestCenterCertificateRenewalAndTicketReplayAfterRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenCenterStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddNode("node-a", "node", "serial-old", []byte("public key")); err != nil {
		t.Fatal(err)
	}
	if err := store.StageNodeCertRenewal("node-a", "serial-new"); err != nil {
		t.Fatal(err)
	}
	var active, pending string
	if err := store.db.QueryRow("SELECT cert_serial, pending_cert_serial FROM nodes WHERE node_id='node-a'").Scan(&active, &pending); err != nil {
		t.Fatal(err)
	}
	if active != "serial-old" || pending != "serial-new" {
		t.Fatalf("staged certificate = %q/%q", active, pending)
	}
	if err := store.CommitNodeCertRenewal("node-a", "serial-new"); err != nil {
		t.Fatal(err)
	}
	var revoked string
	if err := store.db.QueryRow("SELECT cert_serial FROM revoked_certs WHERE node_id='node-a'").Scan(&revoked); err != nil || revoked != "serial-old" {
		t.Fatalf("revoked certificate = %q, %v", revoked, err)
	}
	if err := store.CreateCredTicket("ticket-1", "session-1", "browser-1", "example.test", 500); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenCenterStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.ConsumeCredTicket("ticket-1", "session-1", "browser-1", "example.test", 499); err != nil {
		t.Fatal(err)
	}
	if err := store.ConsumeCredTicket("ticket-1", "session-1", "browser-1", "example.test", 499); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("replayed credential ticket error = %v", err)
	}
}

func TestCenterManagedStateDeletionAndGlobalPresetStorage(t *testing.T) {
	store, err := OpenCenterStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.CreateBrowser("managed", "node-a", "strict_lease", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec("INSERT INTO migrations(migration_id, browser_id) VALUES('move-managed', 'managed')"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec("INSERT INTO config_ops(browser_id, op_id) VALUES('managed', 'op-managed')"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCredTicket("ticket-managed", "session", "managed", "example.test", 100); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncCenterBrowserState("managed", "offline_autonomous", 3, 50, 8, `{"run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncCenterBrowserState("managed", "", 4, 0, 5, ""); err != nil {
		t.Fatal(err)
	}
	browser, err := store.GetBrowser("managed")
	if err != nil {
		t.Fatal(err)
	}
	if browser.LeasePolicy != "offline_autonomous" || browser.ConfigRev != 4 || browser.LeaseDeadlineUnix != 0 ||
		browser.LatestStateSeq != 8 || browser.SnapshotJSON != `{"run_state":"stopped"}` {
		t.Fatalf("managed state = %#v", browser)
	}
	if err := store.SaveDesiredBrowserConfig("managed", `{"proxy_url":"socks5://secret@example.test"}`); err != nil {
		t.Fatal(err)
	}
	browser, err = store.GetBrowser("managed")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
	if err != nil || !strings.Contains(plain, "secret") {
		t.Fatalf("managed desired config = %q, %v", plain, err)
	}
	var storedCipher string
	if err := store.db.QueryRow("SELECT CAST(desired_config_cipher AS TEXT) FROM browsers WHERE browser_id='managed'").Scan(&storedCipher); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedCipher, "secret") {
		t.Fatal("managed proxy credential is stored in cleartext")
	}
	if err := store.SaveGlobalTemplate("template", "Template", `{"region_id":"region-us"}`); err != nil {
		t.Fatal(err)
	}
	template, err := store.GetGlobalTemplate("template")
	if err != nil || template.Name != "Template" || template.ConfigJSON != `{"region_id":"region-us"}` {
		t.Fatalf("global template = %#v, %v", template, err)
	}
	if err := store.SaveGlobalProxy("proxy", "Proxy", "socks5://proxy.example.test:1080", "user", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteGlobalProxy("proxy"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteGlobalTemplate("template"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteBrowser("managed"); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"SELECT COUNT(*) FROM browsers WHERE browser_id='managed'",
		"SELECT COUNT(*) FROM migrations WHERE browser_id='managed'",
		"SELECT COUNT(*) FROM config_ops WHERE browser_id='managed'",
		"SELECT COUNT(*) FROM cred_tickets WHERE browser_id='managed'",
	} {
		var count int
		if err := store.db.QueryRow(query).Scan(&count); err != nil || count != 0 {
			t.Fatalf("delete query %q count = %d, %v", query, count, err)
		}
	}
}

func TestCenterAuditAndCommandLogs(t *testing.T) {
	store, err := OpenCenterStore(filepath.Join(t.TempDir(), "center"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, rec := range []SecurityAuditRecord{
		{CreatedAt: 1, Event: "login_ok", Actor: "admin", OK: true},
		{CreatedAt: 2, Event: "login_denied", Actor: "admin", Reason: "bad_password"},
	} {
		if err := store.AppendSecurityAudit(rec); err != nil {
			t.Fatal(err)
		}
	}
	login, err := store.ListSecurityAudits("login", 10)
	if err != nil || len(login) != 2 || login[0].Event != "login_denied" {
		t.Fatalf("login audit = %#v, %v", login, err)
	}
	denied, err := store.ListSecurityAudits("denied", 10)
	if err != nil || len(denied) != 1 || denied[0].Reason != "bad_password" {
		t.Fatalf("denied audit = %#v, %v", denied, err)
	}
	for i := 0; i < 3; i++ {
		if err := store.AppendCommandLog(CommandLogRecord{CreatedAt: int64(i), Action: "start", BrowserID: "browser"}); err != nil {
			t.Fatal(err)
		}
	}
	rows, before, err := store.ListCommandLogs(0, 2)
	if err != nil || len(rows) != 2 || before != rows[1].ID {
		t.Fatalf("command page = %#v, before %d, %v", rows, before, err)
	}
	rows, before, err = store.ListCommandLogs(before, 2)
	if err != nil || len(rows) != 1 || before != 0 {
		t.Fatalf("command last page = %#v, before %d, %v", rows, before, err)
	}
}
