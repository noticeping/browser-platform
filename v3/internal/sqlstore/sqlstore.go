package sqlstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"browser-platform/v3/internal/osutil"
	_ "modernc.org/sqlite"
)

var (
	ErrStateConflict  = errors.New("browser state conflict")
	ErrFenced         = errors.New("browser is fenced")
	ErrEpochExpired   = errors.New("owner epoch is stale")
	ErrConfigConflict = errors.New("browser configuration conflict")
)

type store struct {
	db  *sql.DB
	key [32]byte
}

type NodeStore struct{ *store }
type CenterStore struct{ *store }

func OpenNodeStore(dir string) (*NodeStore, error) {
	store, err := open(dir, "node.db")
	if err != nil {
		return nil, err
	}
	if _, err := store.db.Exec(nodeSchema); err != nil {
		store.Close()
		return nil, err
	}
	return &NodeStore{store: store}, nil
}

func OpenCenterStore(dir string) (*CenterStore, error) {
	store, err := open(dir, "center.db")
	if err != nil {
		return nil, err
	}
	if _, err := store.db.Exec(centerSchema); err != nil {
		store.Close()
		return nil, err
	}
	rows, err := store.db.Query("PRAGMA table_info(browsers)")
	if err != nil {
		store.Close()
		return nil, err
	}
	desiredConfigExists := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			store.Close()
			return nil, err
		}
		if name == "desired_config_cipher" {
			desiredConfigExists = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		store.Close()
		return nil, err
	}
	rows.Close()
	if !desiredConfigExists {
		if _, err := store.db.Exec("ALTER TABLE browsers ADD COLUMN desired_config_cipher BLOB"); err != nil {
			store.Close()
			return nil, err
		}
	}
	if err := ensureColumns(store.db, "mcp_tokens", map[string]string{
		"label": "TEXT DEFAULT ''", "secret_cipher": "BLOB", "expires_at": "INTEGER DEFAULT 0",
		"last_used_at": "INTEGER DEFAULT 0", "allow_credential_fill": "INTEGER DEFAULT 0",
		"allow_automation_sessions": "INTEGER DEFAULT 0", "max_automation_sessions": "INTEGER DEFAULT 0",
		"created_at": "INTEGER DEFAULT 0",
	}); err != nil {
		store.Close()
		return nil, err
	}
	return &CenterStore{store: store}, nil
}

func ensureColumns(db *sql.DB, table string, columns map[string]string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	found := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		found[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for name, declaration := range columns {
		if found[name] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + table + " ADD COLUMN " + name + " " + declaration); err != nil {
			return err
		}
	}
	return nil
}

func open(dir, name string) (*store, error) {
	if err := osutil.EnsurePrivateDir(dir); err != nil {
		return nil, err
	}
	if err := osutil.VerifyLocalFS(dir); err != nil {
		return nil, err
	}
	key, err := loadKey(filepath.Join(dir, "secret.key"))
	if err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dir, name)
	file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	dsn := (&url.URL{Scheme: "file", Path: filepath.ToSlash(dbPath)}).String() + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &store{db: db, key: key}, nil
}

func loadKey(path string) ([32]byte, error) {
	var key [32]byte
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		if _, err := rand.Read(key[:]); err != nil {
			file.Close()
			os.Remove(path)
			return key, err
		}
		if _, err := file.Write(key[:]); err != nil {
			file.Close()
			os.Remove(path)
			return key, err
		}
		if err := file.Sync(); err != nil {
			file.Close()
			os.Remove(path)
			return key, err
		}
		return key, file.Close()
	}
	if !os.IsExist(err) {
		return key, err
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return key, err
	}
	if len(encoded) != len(key) {
		return key, fmt.Errorf("invalid secret.key length")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return key, err
	}
	copy(key[:], encoded)
	return key, nil
}

func (s *store) SealSecret(plaintext string) ([]byte, error) {
	block, err := aes.NewCipher(s.key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, []byte(plaintext), nil), nil
}

func (s *store) OpenSecret(ciphertext []byte) (string, error) {
	block, err := aes.NewCipher(s.key[:])
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(ciphertext) < aead.NonceSize() {
		return "", errors.New("secret decryption failed")
	}
	plaintext, err := aead.Open(nil, ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():], nil)
	if err != nil {
		return "", errors.New("secret decryption failed")
	}
	return string(plaintext), nil
}

const saveS3SecretSQL = "INSERT INTO s3_settings(setting_id, secret_key_cipher) VALUES(1, ?) ON CONFLICT(setting_id) DO UPDATE SET secret_key_cipher=excluded.secret_key_cipher"

func (s *store) SaveS3SecretKey(secret string) error {
	sealed, err := s.SealSecret(secret)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(saveS3SecretSQL, sealed)
	return err
}

func (s *store) SaveBackupSettings(key, value, secret string) error {
	if secret == "" {
		_, err := s.db.Exec("INSERT INTO kv_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
		return err
	}
	sealed, err := s.SealSecret(secret)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(saveS3SecretSQL, sealed); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO kv_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) LoadS3SecretKey() (string, error) {
	var sealed []byte
	if err := s.db.QueryRow("SELECT secret_key_cipher FROM s3_settings WHERE setting_id=1").Scan(&sealed); err != nil {
		return "", err
	}
	return s.OpenSecret(sealed)
}

func (s *store) BackupVacuumInto(dstFile string) error {
	_, err := s.db.Exec("VACUUM INTO ?", dstFile)
	return err
}

func (s *store) Close() error {
	clear(s.key[:])
	return s.db.Close()
}

const nodeSchema = `
CREATE TABLE IF NOT EXISTS engines (
	engine TEXT, version TEXT, goos TEXT, goarch TEXT, archive_sha256 TEXT, install_dir TEXT, installed_at INTEGER,
	PRIMARY KEY(engine, version, goos, goarch)
);
CREATE TABLE IF NOT EXISTS browsers (
	browser_id TEXT PRIMARY KEY, name TEXT DEFAULT '', engine TEXT DEFAULT '', engine_version TEXT DEFAULT '', display_driver TEXT DEFAULT '', cache_mode TEXT DEFAULT '',
	lease_policy TEXT DEFAULT '', owner_epoch INTEGER DEFAULT 0, max_seen_epoch INTEGER DEFAULT 0, fenced INTEGER DEFAULT 0,
	config_rev INTEGER DEFAULT 0, base_sync_rev INTEGER DEFAULT 0, state_seq INTEGER DEFAULT 0, run_state TEXT DEFAULT 'stopped',
	proxy_cipher BLOB, fingerprint_json TEXT DEFAULT '', resin_json TEXT DEFAULT '', policy_json TEXT DEFAULT '', tags_json TEXT DEFAULT '', notes TEXT DEFAULT '', updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS outbox (
	state_seq INTEGER, browser_id TEXT, capsule_path TEXT, capsule_sha256 TEXT, center_synced INTEGER DEFAULT 0,
	s3_synced INTEGER DEFAULT 0, created_at INTEGER, PRIMARY KEY(browser_id, state_seq)
);
CREATE TABLE IF NOT EXISTS pinned_snapshots (
	browser_id TEXT, state_seq INTEGER, note TEXT, created_at INTEGER,
	PRIMARY KEY(browser_id, state_seq)
);
CREATE TABLE IF NOT EXISTS automation_leases (browser_id TEXT PRIMARY KEY, holder TEXT, token_id TEXT, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS cred_tickets (
	ticket_id TEXT PRIMARY KEY, session_id TEXT, browser_id TEXT, origin_domain TEXT, expires_at INTEGER, consumed INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS s3_settings (setting_id INTEGER PRIMARY KEY, secret_key_cipher BLOB);
CREATE TABLE IF NOT EXISTS kv_settings (key TEXT PRIMARY KEY, value TEXT);
`

const centerSchema = `
CREATE TABLE IF NOT EXISTS nodes (
	node_id TEXT PRIMARY KEY, name TEXT, cert_serial TEXT, pending_cert_serial TEXT, sig_pubkey BLOB,
	last_heartbeat INTEGER, capabilities_json TEXT
);
CREATE TABLE IF NOT EXISTS revoked_certs (cert_serial TEXT PRIMARY KEY, node_id TEXT, revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS browsers (
	browser_id TEXT PRIMARY KEY, owner_node_id TEXT, owner_epoch INTEGER, lease_policy TEXT, lease_deadline_unix INTEGER,
	config_rev INTEGER DEFAULT 0, conflict_json TEXT, epoch_conflict_fenced INTEGER DEFAULT 0, latest_state_seq INTEGER DEFAULT 0,
	latest_capsule_path TEXT, latest_capsule_sha256 TEXT, snapshot_json TEXT, updated_at INTEGER, desired_config_cipher BLOB
);
CREATE TABLE IF NOT EXISTS migrations (
	migration_id TEXT PRIMARY KEY, browser_id TEXT, source_node_id TEXT, target_node_id TEXT, stage TEXT,
	new_epoch INTEGER, state_seq INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS global_templates (template_id TEXT PRIMARY KEY, name TEXT, config_json TEXT, updated_at INTEGER);
CREATE TABLE IF NOT EXISTS global_proxies (
	proxy_id TEXT PRIMARY KEY, name TEXT, server TEXT, username TEXT, password_cipher BLOB, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS mcp_tokens (token_hash TEXT PRIMARY KEY, scopes_json TEXT, revoked_at INTEGER,
	label TEXT DEFAULT '', secret_cipher BLOB, expires_at INTEGER DEFAULT 0, last_used_at INTEGER DEFAULT 0,
	allow_credential_fill INTEGER DEFAULT 0, allow_automation_sessions INTEGER DEFAULT 0,
	max_automation_sessions INTEGER DEFAULT 0, created_at INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS cred_tickets (
	ticket_id TEXT PRIMARY KEY, session_id TEXT, browser_id TEXT, origin_domain TEXT, expires_at INTEGER, consumed INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS config_ops (browser_id TEXT, op_id TEXT, PRIMARY KEY(browser_id, op_id));
CREATE TABLE IF NOT EXISTS s3_settings (setting_id INTEGER PRIMARY KEY, secret_key_cipher BLOB);
CREATE TABLE IF NOT EXISTS kv_settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS enroll_tokens (token_hash TEXT PRIMARY KEY, expires_at INTEGER, consumed_at INTEGER);
CREATE TABLE IF NOT EXISTS security_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER, event TEXT, actor TEXT, target TEXT,
    method TEXT, remote_ip TEXT, user_agent TEXT, ok INTEGER, reason TEXT
);
CREATE TABLE IF NOT EXISTS command_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER, actor TEXT, action TEXT, node_id TEXT,
    browser_id TEXT, state TEXT, result_code TEXT
);
CREATE TABLE IF NOT EXISTS mcp_audits (
	id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER, session_id TEXT, token_id TEXT, token_label TEXT,
	browser_id TEXT, tool TEXT, args_summary TEXT, duration_ms INTEGER, remote_ip TEXT, ok INTEGER, error_code TEXT, summary TEXT
);
CREATE TABLE IF NOT EXISTS session_audits (
	id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT DEFAULT '', created_at INTEGER NOT NULL,
	ended_at INTEGER DEFAULT 0, duration_ms INTEGER DEFAULT 0, token_id TEXT DEFAULT '', token_label TEXT DEFAULT '',
	node_id TEXT DEFAULT '', node_name TEXT DEFAULT '', engine TEXT DEFAULT '', protocol TEXT DEFAULT '',
	display_mode TEXT DEFAULT '', label TEXT DEFAULT '', remote_ip TEXT DEFAULT '',
	ok INTEGER NOT NULL DEFAULT 1, error_code TEXT DEFAULT '', end_reason TEXT DEFAULT '', summary TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_session_audits_created ON session_audits(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_session_audits_sid ON session_audits(session_id);
CREATE TABLE IF NOT EXISTS oauth_clients (
	client_id TEXT PRIMARY KEY, client_name TEXT, redirect_uris_json TEXT, auth_method TEXT, secret_cipher BLOB, created_at INTEGER
);
CREATE TABLE IF NOT EXISTS oauth_grants (
	grant_id TEXT PRIMARY KEY, client_id TEXT, client_name TEXT, scopes_json TEXT,
	allow_credential_fill INTEGER DEFAULT 0, refresh_hash TEXT, expires_at INTEGER, revoked_at INTEGER,
	created_at INTEGER, last_used_at INTEGER
);
`

func nowUnix() int64 { return time.Now().Unix() }
