package sqlstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

type LocalToken struct {
	ID     string
	Scopes string
}

type BrowserConfig struct {
	Name            string
	Engine          string
	EngineVersion   string
	DisplayDriver   string
	CacheMode       string
	LeasePolicy     string
	ProxyCipher     []byte
	FingerprintJSON string
	ResinJSON       string
	PolicyJSON      string
	TagsJSON        string
	Notes           string
}

type NodeBrowser struct {
	ID         string
	OwnerEpoch uint64
	StateSeq   uint64
	ConfigRev  uint64
	RunState   string
	Fenced     bool
	Config     BrowserConfig
}

type LocalTemplateRecord struct {
	ID         string
	Name       string
	ConfigJSON string
	UpdatedAt  int64
}

type LocalProxyRecord struct {
	ID        string
	Name      string
	Server    string
	Username  string
	UpdatedAt int64
}

type EngineRecord struct {
	Engine        string `json:"engine"`
	Version       string `json:"version"`
	GOOS          string `json:"goos"`
	GOARCH        string `json:"goarch"`
	ArchiveSHA256 string `json:"archive_sha256"`
	InstallDir    string `json:"install_dir"`
	InstalledAt   int64  `json:"installed_at"`
}

type CapsuleRecord struct {
	BrowserID    string
	StateSeq     uint64
	Path         string
	SHA256       string
	CenterSynced bool
	S3Synced     bool
	CreatedAt    int64
}

type PinnedSnapshotRecord struct {
	BrowserID string `json:"browser_id"`
	StateSeq  uint64 `json:"state_seq"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"created_at"`
}

type LocalTokenRecord struct {
	TokenHash string
	Scopes    string
	RevokedAt sql.NullInt64
}

type OutboxRecord struct {
	BrowserID string
	StateSeq  uint64
	Path      string
	SHA256    string
}

func (s *NodeStore) CreateBrowser(browserID string, ownerEpoch uint64) error {
	_, err := s.db.Exec(`INSERT INTO browsers(browser_id, owner_epoch, max_seen_epoch, run_state, updated_at)
		VALUES(?, ?, ?, 'stopped', ?)`, browserID, ownerEpoch, ownerEpoch, nowUnix())
	return err
}

func (s *NodeStore) MarkStart(browserID string) error {
	result, err := s.db.Exec(`UPDATE browsers SET run_state='running', updated_at=?
		WHERE browser_id=? AND fenced=0 AND run_state='stopped'`, nowUnix(), browserID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrStateConflict
	}
	return nil
}

func (s *NodeStore) AbortStart(browserID string) error {
	_, err := s.db.Exec(`UPDATE browsers SET run_state='stopped', updated_at=?
		WHERE browser_id=? AND run_state='running'`, nowUnix(), browserID)
	return err
}

func (s *NodeStore) LoadBrowser(browserID string) (NodeBrowser, error) {
	var browser NodeBrowser
	var fenced int
	var config BrowserConfig
	err := s.db.QueryRow(`SELECT name, owner_epoch, state_seq, config_rev, run_state, fenced, engine, engine_version, display_driver,
		cache_mode, lease_policy, proxy_cipher, fingerprint_json, resin_json, policy_json, tags_json, notes
		FROM browsers WHERE browser_id=?`, browserID).Scan(
		&config.Name, &browser.OwnerEpoch, &browser.StateSeq, &browser.ConfigRev, &browser.RunState, &fenced, &config.Engine, &config.EngineVersion,
		&config.DisplayDriver, &config.CacheMode, &config.LeasePolicy, &config.ProxyCipher, &config.FingerprintJSON,
		&config.ResinJSON, &config.PolicyJSON, &config.TagsJSON, &config.Notes)
	if err != nil {
		return NodeBrowser{}, err
	}
	browser.ID = browserID
	browser.Fenced = fenced != 0
	browser.Config = config
	return browser, nil
}

func (s *NodeStore) ListBrowsers() ([]NodeBrowser, error) {
	rows, err := s.db.Query(`SELECT browser_id, name, owner_epoch, state_seq, config_rev, run_state, fenced, engine, engine_version,
		display_driver, cache_mode, lease_policy, proxy_cipher, fingerprint_json, resin_json, policy_json, tags_json, notes
		FROM browsers ORDER BY updated_at DESC, browser_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var browsers []NodeBrowser
	for rows.Next() {
		var browser NodeBrowser
		var fenced int
		if err := rows.Scan(&browser.ID, &browser.Config.Name, &browser.OwnerEpoch, &browser.StateSeq, &browser.ConfigRev,
			&browser.RunState, &fenced, &browser.Config.Engine, &browser.Config.EngineVersion, &browser.Config.DisplayDriver,
			&browser.Config.CacheMode, &browser.Config.LeasePolicy, &browser.Config.ProxyCipher, &browser.Config.FingerprintJSON,
			&browser.Config.ResinJSON, &browser.Config.PolicyJSON, &browser.Config.TagsJSON, &browser.Config.Notes); err != nil {
			return nil, err
		}
		browser.Fenced = fenced != 0
		browsers = append(browsers, browser)
	}
	return browsers, rows.Err()
}

func (s *NodeStore) DeleteBrowser(browserID string) error {
	result, err := s.db.Exec("DELETE FROM browsers WHERE browser_id=? AND run_state='stopped'", browserID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrStateConflict
	}
	_, _ = s.db.Exec("DELETE FROM outbox WHERE browser_id=?", browserID)
	return nil
}

func (s *NodeStore) UpsertImportedBrowser(browser NodeBrowser) error {
	result, err := s.db.Exec(`INSERT INTO browsers(browser_id, name, engine, engine_version, display_driver, cache_mode, lease_policy,
		owner_epoch, max_seen_epoch, config_rev, state_seq, run_state, fenced, proxy_cipher, fingerprint_json, resin_json,
		policy_json, tags_json, notes, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'stopped', ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(browser_id) DO UPDATE SET name=excluded.name, engine=excluded.engine, engine_version=excluded.engine_version,
		display_driver=excluded.display_driver, cache_mode=excluded.cache_mode, lease_policy=excluded.lease_policy,
		owner_epoch=excluded.owner_epoch, max_seen_epoch=excluded.max_seen_epoch, config_rev=excluded.config_rev,
		state_seq=excluded.state_seq, run_state='stopped', fenced=excluded.fenced, proxy_cipher=excluded.proxy_cipher,
		fingerprint_json=excluded.fingerprint_json, resin_json=excluded.resin_json, policy_json=excluded.policy_json,
		tags_json=excluded.tags_json, notes=excluded.notes, updated_at=excluded.updated_at WHERE browsers.run_state='stopped'`, browser.ID, browser.Config.Name,
		browser.Config.Engine, browser.Config.EngineVersion, browser.Config.DisplayDriver, browser.Config.CacheMode,
		browser.Config.LeasePolicy, browser.OwnerEpoch, browser.OwnerEpoch, browser.ConfigRev, browser.StateSeq,
		boolInt(browser.Fenced), browser.Config.ProxyCipher, browser.Config.FingerprintJSON, browser.Config.ResinJSON,
		browser.Config.PolicyJSON, browser.Config.TagsJSON, browser.Config.Notes, nowUnix())
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrStateConflict
	}
	return nil
}

func (s *NodeStore) PendingOutbox() ([]OutboxRecord, error) {
	rows, err := s.db.Query(`SELECT browser_id, state_seq, capsule_path, capsule_sha256 FROM outbox
		WHERE s3_synced=0 ORDER BY created_at, browser_id, state_seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []OutboxRecord
	for rows.Next() {
		var record OutboxRecord
		if err := rows.Scan(&record.BrowserID, &record.StateSeq, &record.Path, &record.SHA256); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) MarkOutboxUploaded(browserID string, stateSeq uint64) error {
	_, err := s.db.Exec(`UPDATE outbox SET s3_synced=1 WHERE browser_id=? AND state_seq=?`, browserID, stateSeq)
	return err
}

func (s *NodeStore) PendingCenterOutbox() ([]OutboxRecord, error) {
	rows, err := s.db.Query(`SELECT browser_id, state_seq, capsule_path, capsule_sha256 FROM outbox
		WHERE center_synced=0 ORDER BY created_at, browser_id, state_seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []OutboxRecord
	for rows.Next() {
		var record OutboxRecord
		if err := rows.Scan(&record.BrowserID, &record.StateSeq, &record.Path, &record.SHA256); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) MarkOutboxCenterSynced(browserID string, stateSeq uint64) error {
	_, err := s.db.Exec(`UPDATE outbox SET center_synced=1 WHERE browser_id=? AND state_seq=?`, browserID, stateSeq)
	return err
}

func (s *NodeStore) BeginLocalSeal(browserID string) (uint64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	var stateSeq uint64
	var runState string
	if err := tx.QueryRow("SELECT state_seq, run_state FROM browsers WHERE browser_id=?", browserID).Scan(&stateSeq, &runState); err != nil {
		tx.Rollback()
		return 0, err
	}
	if runState != "running" {
		tx.Rollback()
		return 0, ErrStateConflict
	}
	if _, err := tx.Exec("UPDATE browsers SET run_state='sealing_local', updated_at=? WHERE browser_id=?", nowUnix(), browserID); err != nil {
		tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return stateSeq + 1, nil
}

func (s *NodeStore) BeginStoppedSeal(browserID string) (uint64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	var stateSeq uint64
	if err := tx.QueryRow("SELECT state_seq FROM browsers WHERE browser_id=? AND run_state='stopped'", browserID).Scan(&stateSeq); err != nil {
		tx.Rollback()
		return 0, err
	}
	result, err := tx.Exec("UPDATE browsers SET run_state='sealing_local', updated_at=? WHERE browser_id=? AND run_state='stopped'", nowUnix(), browserID)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	if changed != 1 {
		tx.Rollback()
		return 0, ErrStateConflict
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return stateSeq + 1, nil
}

func (s *NodeStore) ListPinnedSnapshots(browserID string) ([]PinnedSnapshotRecord, error) {
	rows, err := s.db.Query(`SELECT browser_id, state_seq, note, created_at FROM pinned_snapshots
		WHERE browser_id=? ORDER BY state_seq DESC`, browserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]PinnedSnapshotRecord, 0, 5)
	for rows.Next() {
		var record PinnedSnapshotRecord
		if err := rows.Scan(&record.BrowserID, &record.StateSeq, &record.Note, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) SavePinnedSnapshot(record PinnedSnapshotRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM pinned_snapshots WHERE browser_id=?", record.BrowserID).Scan(&count); err != nil {
		tx.Rollback()
		return err
	}
	if count >= 5 {
		tx.Rollback()
		return ErrStateConflict
	}
	_, err = tx.Exec(`INSERT INTO pinned_snapshots(browser_id, state_seq, note, created_at) VALUES(?, ?, ?, ?)`,
		record.BrowserID, record.StateSeq, record.Note, record.CreatedAt)
	if err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *NodeStore) DeletePinnedSnapshot(browserID string, seq uint64) error {
	_, err := s.db.Exec("DELETE FROM pinned_snapshots WHERE browser_id=? AND state_seq=?", browserID, seq)
	return err
}

func (s *NodeStore) HasActiveAutomationLease(browserID string, now time.Time) bool {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM automation_leases WHERE browser_id=? AND expires_at>?", browserID, now.UnixNano()).Scan(&count)
	return err == nil && count != 0
}

func (s *NodeStore) AbortLocalSeal(browserID string) error {
	_, err := s.db.Exec(`UPDATE browsers SET run_state='stopped', updated_at=?
		WHERE browser_id=? AND run_state='sealing_local'`, nowUnix(), browserID)
	return err
}

func (s *NodeStore) CompleteLocalSeal(browserID string, seq uint64, capsulePath, sha256Hex string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var stateSeq uint64
	var runState string
	if err := tx.QueryRow("SELECT state_seq, run_state FROM browsers WHERE browser_id=?", browserID).Scan(&stateSeq, &runState); err != nil {
		tx.Rollback()
		return err
	}
	if runState != "sealing_local" || seq != stateSeq+1 {
		tx.Rollback()
		return ErrStateConflict
	}
	if _, err := tx.Exec(`DELETE FROM outbox WHERE browser_id=? AND state_seq<? AND (center_synced=0 OR s3_synced=0)`, browserID, seq); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`INSERT INTO outbox(state_seq, browser_id, capsule_path, capsule_sha256, created_at)
		VALUES(?, ?, ?, ?, ?)`, seq, browserID, capsulePath, sha256Hex, nowUnix()); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`UPDATE browsers SET state_seq=?, run_state='stopped', updated_at=? WHERE browser_id=?`, seq, nowUnix(), browserID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *NodeStore) ApplyObservedEpoch(browserID string, epoch uint64, isOwner bool) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	var ownerEpoch uint64
	if err := tx.QueryRow("SELECT owner_epoch FROM browsers WHERE browser_id=?", browserID).Scan(&ownerEpoch); err != nil {
		tx.Rollback()
		return false, err
	}
	if _, err := tx.Exec(`UPDATE browsers SET max_seen_epoch=MAX(max_seen_epoch, ?), updated_at=? WHERE browser_id=?`, epoch, nowUnix(), browserID); err != nil {
		tx.Rollback()
		return false, err
	}
	needFenceStop := !isOwner && epoch > ownerEpoch
	if needFenceStop {
		if _, err := tx.Exec("UPDATE browsers SET fenced=1 WHERE browser_id=?", browserID); err != nil {
			tx.Rollback()
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return needFenceStop, nil
}

func (s *NodeStore) UpdateBrowserConfig(browserID string, mutate func(*BrowserConfig) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var config BrowserConfig
	var fenced int
	if err := tx.QueryRow(`SELECT name, engine, engine_version, display_driver, cache_mode, lease_policy, proxy_cipher,
		fingerprint_json, resin_json, policy_json, tags_json, notes, fenced FROM browsers WHERE browser_id=?`, browserID).Scan(
		&config.Name, &config.Engine, &config.EngineVersion, &config.DisplayDriver, &config.CacheMode, &config.LeasePolicy, &config.ProxyCipher,
		&config.FingerprintJSON, &config.ResinJSON, &config.PolicyJSON, &config.TagsJSON, &config.Notes, &fenced); err != nil {
		tx.Rollback()
		return err
	}
	if fenced != 0 {
		tx.Rollback()
		return ErrFenced
	}
	if err := mutate(&config); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`UPDATE browsers SET name=?, engine=?, engine_version=?, display_driver=?, cache_mode=?, lease_policy=?, proxy_cipher=?,
		fingerprint_json=?, resin_json=?, policy_json=?, tags_json=?, notes=?, config_rev=config_rev+1, updated_at=? WHERE browser_id=?`,
		config.Name, config.Engine, config.EngineVersion, config.DisplayDriver, config.CacheMode, config.LeasePolicy, config.ProxyCipher,
		config.FingerprintJSON, config.ResinJSON, config.PolicyJSON, config.TagsJSON, config.Notes, nowUnix(), browserID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *NodeStore) SaveLocalProxy(proxyID, name, server, username, password string) error {
	sealed, err := s.SealSecret(password)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO local_proxies(proxy_id, name, server, username, password_cipher, updated_at)
		VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(proxy_id) DO UPDATE SET name=excluded.name, server=excluded.server,
		username=excluded.username, password_cipher=excluded.password_cipher, updated_at=excluded.updated_at`,
		proxyID, name, server, username, sealed, nowUnix())
	return err
}

func (s *NodeStore) ListLocalTemplates() ([]LocalTemplateRecord, error) {
	rows, err := s.db.Query("SELECT template_id, name, config_json, updated_at FROM local_templates ORDER BY updated_at DESC, template_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []LocalTemplateRecord
	for rows.Next() {
		var record LocalTemplateRecord
		if err := rows.Scan(&record.ID, &record.Name, &record.ConfigJSON, &record.UpdatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) SaveLocalTemplate(id, name, configJSON string) error {
	_, err := s.db.Exec(`INSERT INTO local_templates(template_id, name, config_json, updated_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(template_id) DO UPDATE SET name=excluded.name, config_json=excluded.config_json, updated_at=excluded.updated_at`, id, name, configJSON, nowUnix())
	return err
}

func (s *NodeStore) GetLocalTemplate(id string) (LocalTemplateRecord, error) {
	var record LocalTemplateRecord
	err := s.db.QueryRow("SELECT template_id, name, config_json, updated_at FROM local_templates WHERE template_id=?", id).Scan(&record.ID, &record.Name, &record.ConfigJSON, &record.UpdatedAt)
	return record, err
}

func (s *NodeStore) DeleteLocalTemplate(id string) error {
	_, err := s.db.Exec("DELETE FROM local_templates WHERE template_id=?", id)
	return err
}

func (s *NodeStore) ListLocalProxies() ([]LocalProxyRecord, error) {
	rows, err := s.db.Query("SELECT proxy_id, name, server, username, updated_at FROM local_proxies ORDER BY updated_at DESC, proxy_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []LocalProxyRecord
	for rows.Next() {
		var record LocalProxyRecord
		if err := rows.Scan(&record.ID, &record.Name, &record.Server, &record.Username, &record.UpdatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) GetLocalProxy(id string) (LocalProxyRecord, string, error) {
	var record LocalProxyRecord
	var sealed []byte
	err := s.db.QueryRow("SELECT proxy_id, name, server, username, password_cipher, updated_at FROM local_proxies WHERE proxy_id=?", id).Scan(&record.ID, &record.Name, &record.Server, &record.Username, &sealed, &record.UpdatedAt)
	if err != nil {
		return LocalProxyRecord{}, "", err
	}
	password, err := s.OpenSecret(sealed)
	if err != nil {
		return LocalProxyRecord{}, "", err
	}
	return record, password, nil
}

func (s *NodeStore) DeleteLocalProxy(id string) error {
	_, err := s.db.Exec("DELETE FROM local_proxies WHERE proxy_id=?", id)
	return err
}

func (s *NodeStore) SaveEngine(record EngineRecord) error {
	_, err := s.db.Exec(`INSERT INTO engines(engine, version, goos, goarch, archive_sha256, install_dir, installed_at)
		VALUES(?, ?, ?, ?, ?, ?, ?) ON CONFLICT(engine, version, goos, goarch) DO UPDATE SET archive_sha256=excluded.archive_sha256,
		install_dir=excluded.install_dir, installed_at=excluded.installed_at`, record.Engine, record.Version, record.GOOS, record.GOARCH,
		record.ArchiveSHA256, record.InstallDir, record.InstalledAt)
	return err
}

func (s *NodeStore) DeleteEngine(engine, version, goos, goarch string) error {
	_, err := s.db.Exec("DELETE FROM engines WHERE engine=? AND version=? AND goos=? AND goarch=?", engine, version, goos, goarch)
	return err
}

func (s *NodeStore) ListEngines() ([]EngineRecord, error) {
	rows, err := s.db.Query("SELECT engine, version, goos, goarch, archive_sha256, install_dir, installed_at FROM engines ORDER BY engine, version, goos, goarch")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []EngineRecord
	for rows.Next() {
		var record EngineRecord
		if err := rows.Scan(&record.Engine, &record.Version, &record.GOOS, &record.GOARCH, &record.ArchiveSHA256, &record.InstallDir, &record.InstalledAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) ListCapsules(browserID string) ([]CapsuleRecord, error) {
	rows, err := s.db.Query(`SELECT browser_id, state_seq, capsule_path, capsule_sha256, center_synced, s3_synced, created_at
		FROM outbox WHERE browser_id=? ORDER BY state_seq DESC`, browserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []CapsuleRecord
	for rows.Next() {
		var record CapsuleRecord
		var centerSynced, s3Synced int
		if err := rows.Scan(&record.BrowserID, &record.StateSeq, &record.Path, &record.SHA256, &centerSynced, &s3Synced, &record.CreatedAt); err != nil {
			return nil, err
		}
		record.CenterSynced = centerSynced != 0
		record.S3Synced = s3Synced != 0
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) AddImportedCapsule(record CapsuleRecord) error {
	_, err := s.db.Exec(`INSERT INTO outbox(state_seq, browser_id, capsule_path, capsule_sha256, center_synced, s3_synced, created_at)
		VALUES(?, ?, ?, ?, 1, 1, ?) ON CONFLICT(browser_id, state_seq) DO UPDATE SET capsule_path=excluded.capsule_path,
		capsule_sha256=excluded.capsule_sha256`, record.StateSeq, record.BrowserID, record.Path, record.SHA256, record.CreatedAt)
	return err
}

func (s *NodeStore) ListLocalTokens() ([]LocalTokenRecord, error) {
	rows, err := s.db.Query("SELECT token_hash, scopes_json, revoked_at FROM local_tokens ORDER BY token_hash")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []LocalTokenRecord
	for rows.Next() {
		var record LocalTokenRecord
		if err := rows.Scan(&record.TokenHash, &record.Scopes, &record.RevokedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *NodeStore) RevokeLocalTokenByPrefix(prefix string, revokedAt int64) (string, error) {
	var tokenHash string
	err := s.db.QueryRow("SELECT token_hash FROM local_tokens WHERE token_hash LIKE ? ORDER BY token_hash LIMIT 1", prefix+"%").Scan(&tokenHash)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec("UPDATE local_tokens SET revoked_at=? WHERE token_hash=?", revokedAt, tokenHash)
	return tokenHash, err
}

func (s *NodeStore) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO kv_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *NodeStore) GetSetting(key string) (string, error) {
	var value string
	err := s.db.QueryRow("SELECT value FROM kv_settings WHERE key=?", key).Scan(&value)
	return value, err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *NodeStore) LoadLocalProxy(proxyID string) (string, error) {
	var sealed []byte
	if err := s.db.QueryRow("SELECT password_cipher FROM local_proxies WHERE proxy_id=?", proxyID).Scan(&sealed); err != nil {
		return "", err
	}
	return s.OpenSecret(sealed)
}

func (s *NodeStore) SaveLocalToken(token, scopesJSON string) error {
	const prefix = "bpnode1."
	if len(token) <= len(prefix) || token[:len(prefix)] != prefix {
		return errors.New("token must use the bpnode1. prefix")
	}
	hash := sha256.Sum256([]byte(token))
	_, err := s.db.Exec("INSERT INTO local_tokens(token_hash, scopes_json) VALUES(?, ?)", hex.EncodeToString(hash[:]), scopesJSON)
	return err
}

func (s *NodeStore) RevokeLocalToken(token string, revokedAt int64) error {
	hash := sha256.Sum256([]byte(token))
	result, err := s.db.Exec("UPDATE local_tokens SET revoked_at=? WHERE token_hash=?", revokedAt, hex.EncodeToString(hash[:]))
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *NodeStore) ValidateLocalToken(token string) (LocalToken, error) {
	hash := sha256.Sum256([]byte(token))
	id := hex.EncodeToString(hash[:])
	var scopes string
	var revoked sql.NullInt64
	if err := s.db.QueryRow("SELECT scopes_json, revoked_at FROM local_tokens WHERE token_hash=?", id).Scan(&scopes, &revoked); err != nil {
		return LocalToken{}, err
	}
	if revoked.Valid {
		return LocalToken{}, errors.New("token revoked")
	}
	return LocalToken{ID: id, Scopes: scopes}, nil
}

func (s *NodeStore) AcquireAutomationLease(browserID, holder, tokenID string, ttl time.Duration) error {
	expiresAt := time.Now().Add(ttl).UnixNano()
	result, err := s.db.Exec(`INSERT INTO automation_leases(browser_id, holder, token_id, expires_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(browser_id) DO UPDATE SET holder=excluded.holder, token_id=excluded.token_id, expires_at=excluded.expires_at
		WHERE automation_leases.expires_at<=?`, browserID, holder, tokenID, expiresAt, time.Now().UnixNano())
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrStateConflict
	}
	return nil
}

func (s *NodeStore) ReleaseAutomationLease(browserID, holder string) error {
	_, err := s.db.Exec("DELETE FROM automation_leases WHERE browser_id=? AND holder=?", browserID, holder)
	return err
}

func (s *NodeStore) ReleaseAutomationLeasesByToken(tokenID string) error {
	_, err := s.db.Exec("DELETE FROM automation_leases WHERE token_id=?", tokenID)
	return err
}

func (s *NodeStore) CreateCredTicket(ticketID, sessionID, browserID, originDomain string, expiresAt int64) error {
	_, err := s.db.Exec(`INSERT INTO cred_tickets(ticket_id, session_id, browser_id, origin_domain, expires_at)
		VALUES(?, ?, ?, ?, ?)`, ticketID, sessionID, browserID, originDomain, expiresAt)
	return err
}

func (s *NodeStore) ConsumeCredTicket(ticketID, sessionID, browserID, originDomain string, now int64) error {
	result, err := s.db.Exec(`UPDATE cred_tickets SET consumed=1 WHERE ticket_id=? AND session_id=? AND browser_id=?
		AND origin_domain=? AND expires_at>? AND consumed=0`, ticketID, sessionID, browserID, originDomain, now)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrStateConflict
	}
	return nil
}
