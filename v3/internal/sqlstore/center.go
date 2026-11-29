package sqlstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type CenterNodeRecord struct {
	ID                string
	Name              string
	CertSerial        string
	PendingCertSerial string
	SigPubkey         []byte
	LastHeartbeat     int64
	CapabilitiesJSON  string
}

type CenterBrowserRecord struct {
	ID                  string
	OwnerNodeID         string
	OwnerEpoch          uint64
	LeasePolicy         string
	LeaseDeadlineUnix   int64
	ConfigRev           uint64
	ConflictJSON        string
	EpochConflictFenced bool
	LatestStateSeq      uint64
	LatestCapsulePath   string
	LatestCapsuleSHA256 string
	SnapshotJSON        string
	DesiredConfigCipher []byte
	UpdatedAt           int64
}

type MigrationRecord struct {
	ID           string
	BrowserID    string
	SourceNodeID string
	TargetNodeID string
	Stage        string
	NewEpoch     uint64
	StateSeq     uint64
	UpdatedAt    int64
}

type GlobalTemplateRecord struct {
	ID         string
	Name       string
	ConfigJSON string
	UpdatedAt  int64
}

type GlobalProxyRecord struct {
	ID        string
	Name      string
	Server    string
	Username  string
	UpdatedAt int64
}

func (s *CenterStore) UpsertNode(nodeID, name, certSerial string, sigPubkey []byte, capabilitiesJSON string, heartbeatUnix int64) error {
	_, err := s.db.Exec(`INSERT INTO nodes(node_id, name, cert_serial, sig_pubkey, last_heartbeat, capabilities_json)
		VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(node_id) DO UPDATE SET name=excluded.name, cert_serial=excluded.cert_serial,
		sig_pubkey=excluded.sig_pubkey, last_heartbeat=excluded.last_heartbeat, capabilities_json=excluded.capabilities_json`,
		nodeID, name, certSerial, sigPubkey, heartbeatUnix, capabilitiesJSON)
	return err
}

func (s *CenterStore) ListNodes() ([]CenterNodeRecord, error) {
	rows, err := s.db.Query(`SELECT node_id, name, cert_serial, COALESCE(pending_cert_serial, ''), sig_pubkey,
		COALESCE(last_heartbeat, 0), COALESCE(capabilities_json, '') FROM nodes ORDER BY node_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []CenterNodeRecord
	for rows.Next() {
		var record CenterNodeRecord
		if err := rows.Scan(&record.ID, &record.Name, &record.CertSerial, &record.PendingCertSerial, &record.SigPubkey,
			&record.LastHeartbeat, &record.CapabilitiesJSON); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) GetNode(nodeID string) (CenterNodeRecord, error) {
	var record CenterNodeRecord
	err := s.db.QueryRow(`SELECT node_id, name, cert_serial, COALESCE(pending_cert_serial, ''), sig_pubkey,
		COALESCE(last_heartbeat, 0), COALESCE(capabilities_json, '') FROM nodes WHERE node_id=?`, nodeID).Scan(
		&record.ID, &record.Name, &record.CertSerial, &record.PendingCertSerial, &record.SigPubkey,
		&record.LastHeartbeat, &record.CapabilitiesJSON)
	return record, err
}

func (s *CenterStore) RecordNodeHeartbeat(nodeID string, heartbeatUnix int64, capabilitiesJSON string) error {
	result, err := s.db.Exec(`UPDATE nodes SET last_heartbeat=?, capabilities_json=? WHERE node_id=?`, heartbeatUnix, capabilitiesJSON, nodeID)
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

func (s *CenterStore) RegisterNodeBrowser(browserID, ownerNodeID string, ownerEpoch uint64, leasePolicy string, leaseDeadlineUnix int64, snapshotJSON string) error {
	_, err := s.db.Exec(`INSERT INTO browsers(browser_id, owner_node_id, owner_epoch, lease_policy, lease_deadline_unix, snapshot_json, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, browserID, ownerNodeID, ownerEpoch, leasePolicy, leaseDeadlineUnix, snapshotJSON, nowUnix())
	return err
}

func (s *CenterStore) UpdateHeartbeatBrowser(browserID, nodeID string, ownerEpoch uint64, deadlineUnix int64, snapshotJSON string) error {
	result, err := s.db.Exec(`UPDATE browsers SET lease_deadline_unix=?, snapshot_json=CASE WHEN ?='' THEN snapshot_json ELSE ? END, updated_at=?
		WHERE browser_id=? AND owner_node_id=? AND owner_epoch=? AND epoch_conflict_fenced=0`,
		deadlineUnix, snapshotJSON, snapshotJSON, nowUnix(), browserID, nodeID, ownerEpoch)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrEpochExpired
	}
	return nil
}

func (s *CenterStore) RenewBrowserLease(browserID, nodeID string, ownerEpoch uint64, deadlineUnix int64) error {
	result, err := s.db.Exec(`UPDATE browsers SET lease_deadline_unix=?, updated_at=?
		WHERE browser_id=? AND owner_node_id=? AND owner_epoch=? AND epoch_conflict_fenced=0`,
		deadlineUnix, nowUnix(), browserID, nodeID, ownerEpoch)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrEpochExpired
	}
	return nil
}

func (s *CenterStore) IsCertRevoked(serial string) (bool, error) {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM revoked_certs WHERE cert_serial=?", serial).Scan(&count)
	return count != 0, err
}

func (s *CenterStore) ListBrowsers() ([]CenterBrowserRecord, error) {
	rows, err := s.db.Query(centerBrowserSelect + " ORDER BY updated_at DESC, browser_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []CenterBrowserRecord
	for rows.Next() {
		record, err := scanCenterBrowser(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) GetBrowser(browserID string) (CenterBrowserRecord, error) {
	return scanCenterBrowser(s.db.QueryRow(centerBrowserSelect+" WHERE browser_id=?", browserID))
}

func (s *CenterStore) DeleteBrowser(browserID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, table := range []string{"migrations", "config_ops", "cred_tickets"} {
		if _, err := tx.Exec("DELETE FROM "+table+" WHERE browser_id=?", browserID); err != nil {
			tx.Rollback()
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM browsers WHERE browser_id=?", browserID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) SyncCenterBrowserState(browserID, leasePolicy string, configRev uint64, leaseDeadlineUnix int64, stateSeq uint64, snapshotJSON string) error {
	_, err := s.db.Exec(`UPDATE browsers SET lease_policy=CASE WHEN ?='' THEN lease_policy ELSE ? END,
		config_rev=?, lease_deadline_unix=?, latest_state_seq=MAX(latest_state_seq, ?),
		snapshot_json=CASE WHEN ?='' THEN snapshot_json ELSE ? END, updated_at=? WHERE browser_id=?`,
		leasePolicy, leasePolicy, configRev, leaseDeadlineUnix, stateSeq, snapshotJSON, snapshotJSON, nowUnix(), browserID)
	return err
}

func (s *CenterStore) SaveDesiredBrowserConfig(browserID, configJSON string) error {
	sealed, err := s.SealSecret(configJSON)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("UPDATE browsers SET desired_config_cipher=?, updated_at=? WHERE browser_id=?", sealed, nowUnix(), browserID)
	return err
}

func (s *CenterStore) OpenDesiredBrowserConfig(ciphertext []byte) (string, error) {
	return s.OpenSecret(ciphertext)
}

const centerBrowserSelect = `SELECT browser_id, owner_node_id, owner_epoch, lease_policy, lease_deadline_unix,
	config_rev, COALESCE(conflict_json, ''), epoch_conflict_fenced, latest_state_seq,
	COALESCE(latest_capsule_path, ''), COALESCE(latest_capsule_sha256, ''), COALESCE(snapshot_json, ''), updated_at,
	COALESCE(desired_config_cipher, X'') FROM browsers`

type rowScanner interface {
	Scan(...interface{}) error
}

func scanCenterBrowser(row rowScanner) (CenterBrowserRecord, error) {
	var record CenterBrowserRecord
	var fenced int
	err := row.Scan(&record.ID, &record.OwnerNodeID, &record.OwnerEpoch, &record.LeasePolicy, &record.LeaseDeadlineUnix,
		&record.ConfigRev, &record.ConflictJSON, &fenced, &record.LatestStateSeq, &record.LatestCapsulePath,
		&record.LatestCapsuleSHA256, &record.SnapshotJSON, &record.UpdatedAt, &record.DesiredConfigCipher)
	record.EpochConflictFenced = fenced != 0
	return record, err
}

func (s *CenterStore) TransferImportedBrowser(browserID, nodeID string, ownerEpoch uint64) error {
	_, err := s.db.Exec(`UPDATE browsers SET owner_node_id=?, owner_epoch=?, lease_deadline_unix=0, updated_at=? WHERE browser_id=?`,
		nodeID, ownerEpoch, nowUnix(), browserID)
	return err
}

func (s *CenterStore) UpdateBrowserSnapshot(browserID string, leaseDeadlineUnix int64, stateSeq uint64, capsulePath, capsuleSHA256, snapshotJSON string) error {
	result, err := s.db.Exec(`UPDATE browsers SET lease_deadline_unix=?, latest_state_seq=?, latest_capsule_path=?,
		latest_capsule_sha256=?, snapshot_json=?, updated_at=? WHERE browser_id=?`, leaseDeadlineUnix, stateSeq,
		capsulePath, capsuleSHA256, snapshotJSON, nowUnix(), browserID)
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

func (s *CenterStore) ResolveBrowserConflict(browserID, opID string, acceptNode bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var conflictJSON sql.NullString
	var snapshotJSON string
	if err := tx.QueryRow("SELECT conflict_json, COALESCE(snapshot_json, '') FROM browsers WHERE browser_id=?", browserID).Scan(&conflictJSON, &snapshotJSON); err != nil {
		tx.Rollback()
		return err
	}
	conflicts := make([]configConflict, 0)
	if conflictJSON.Valid {
		if err := json.Unmarshal([]byte(conflictJSON.String), &conflicts); err != nil {
			tx.Rollback()
			return err
		}
	}
	remaining := make([]configConflict, 0, len(conflicts))
	found := false
	for _, conflict := range conflicts {
		if conflict.OpID == opID {
			found = true
			if acceptNode {
				snapshotJSON = conflict.SnapshotJSON
			}
			continue
		}
		remaining = append(remaining, conflict)
	}
	if !found {
		tx.Rollback()
		return sql.ErrNoRows
	}
	encoded, err := json.Marshal(remaining)
	if err != nil {
		tx.Rollback()
		return err
	}
	_, err = tx.Exec(`UPDATE browsers SET conflict_json=?, snapshot_json=?, config_rev=config_rev+?, updated_at=? WHERE browser_id=?`,
		string(encoded), snapshotJSON, boolInt(acceptNode), nowUnix(), browserID)
	if err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) ListMigrations() ([]MigrationRecord, error) {
	rows, err := s.db.Query(`SELECT migration_id, browser_id, source_node_id, target_node_id, stage, new_epoch, state_seq, updated_at
		FROM migrations ORDER BY updated_at DESC, migration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []MigrationRecord
	for rows.Next() {
		var record MigrationRecord
		if err := rows.Scan(&record.ID, &record.BrowserID, &record.SourceNodeID, &record.TargetNodeID, &record.Stage,
			&record.NewEpoch, &record.StateSeq, &record.UpdatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) GetMigration(migrationID string) (MigrationRecord, error) {
	var record MigrationRecord
	err := s.db.QueryRow(`SELECT migration_id, browser_id, source_node_id, target_node_id, stage, new_epoch, state_seq, updated_at
		FROM migrations WHERE migration_id=?`, migrationID).Scan(&record.ID, &record.BrowserID, &record.SourceNodeID,
		&record.TargetNodeID, &record.Stage, &record.NewEpoch, &record.StateSeq, &record.UpdatedAt)
	return record, err
}

func (s *CenterStore) SaveGlobalTemplate(id, name, configJSON string) error {
	_, err := s.db.Exec(`INSERT INTO global_templates(template_id, name, config_json, updated_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(template_id) DO UPDATE SET name=excluded.name, config_json=excluded.config_json, updated_at=excluded.updated_at`, id, name, configJSON, nowUnix())
	return err
}

func (s *CenterStore) GetGlobalTemplate(id string) (GlobalTemplateRecord, error) {
	var record GlobalTemplateRecord
	err := s.db.QueryRow("SELECT template_id, name, config_json, updated_at FROM global_templates WHERE template_id=?", id).Scan(
		&record.ID, &record.Name, &record.ConfigJSON, &record.UpdatedAt)
	return record, err
}

func (s *CenterStore) DeleteGlobalTemplate(id string) error {
	result, err := s.db.Exec("DELETE FROM global_templates WHERE template_id=?", id)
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

func (s *CenterStore) ListGlobalTemplates() ([]GlobalTemplateRecord, error) {
	rows, err := s.db.Query("SELECT template_id, name, config_json, updated_at FROM global_templates ORDER BY updated_at DESC, template_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []GlobalTemplateRecord
	for rows.Next() {
		var record GlobalTemplateRecord
		if err := rows.Scan(&record.ID, &record.Name, &record.ConfigJSON, &record.UpdatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) SaveGlobalProxy(id, name, server, username, password string) error {
	sealed, err := s.SealSecret(password)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO global_proxies(proxy_id, name, server, username, password_cipher, updated_at)
		VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(proxy_id) DO UPDATE SET name=excluded.name, server=excluded.server,
		username=excluded.username, password_cipher=excluded.password_cipher, updated_at=excluded.updated_at`, id, name, server, username, sealed, nowUnix())
	return err
}

func (s *CenterStore) DeleteGlobalProxy(id string) error {
	result, err := s.db.Exec("DELETE FROM global_proxies WHERE proxy_id=?", id)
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

func (s *CenterStore) ListGlobalProxies() ([]GlobalProxyRecord, error) {
	rows, err := s.db.Query("SELECT proxy_id, name, server, username, updated_at FROM global_proxies ORDER BY updated_at DESC, proxy_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []GlobalProxyRecord
	for rows.Next() {
		var record GlobalProxyRecord
		if err := rows.Scan(&record.ID, &record.Name, &record.Server, &record.Username, &record.UpdatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) GetGlobalProxy(id string) (GlobalProxyRecord, string, error) {
	var record GlobalProxyRecord
	var sealed []byte
	err := s.db.QueryRow("SELECT proxy_id, name, server, username, password_cipher, updated_at FROM global_proxies WHERE proxy_id=?", id).Scan(
		&record.ID, &record.Name, &record.Server, &record.Username, &sealed, &record.UpdatedAt)
	if err != nil {
		return GlobalProxyRecord{}, "", err
	}
	password, err := s.OpenSecret(sealed)
	return record, password, err
}

func (s *CenterStore) SaveMCPToken(token, scopesJSON string) error {
	if !strings.HasPrefix(token, "bpai1.") || !json.Valid([]byte(scopesJSON)) {
		return errors.New("invalid MCP token")
	}
	hash := sha256.Sum256([]byte(token))
	_, err := s.db.Exec("INSERT INTO mcp_tokens(token_hash, scopes_json) VALUES(?, ?)", hex.EncodeToString(hash[:]), scopesJSON)
	return err
}

func (s *CenterStore) ValidateMCPToken(token string) (LocalToken, error) {
	if !strings.HasPrefix(token, "bpai1.") {
		return LocalToken{}, errors.New("MCP token rejected")
	}
	hash := sha256.Sum256([]byte(token))
	id := hex.EncodeToString(hash[:])
	var scopes string
	var revoked sql.NullInt64
	var expiresAt int64
	err := s.db.QueryRow("SELECT scopes_json, revoked_at, COALESCE(expires_at, 0) FROM mcp_tokens WHERE token_hash=?", id).Scan(&scopes, &revoked, &expiresAt)
	if err != nil {
		return LocalToken{}, err
	}
	if revoked.Valid {
		return LocalToken{}, errors.New("MCP token revoked")
	}
	if expiresAt > 0 && nowUnix() >= expiresAt {
		return LocalToken{}, errors.New("MCP token expired")
	}
	return LocalToken{ID: id, Scopes: scopes}, nil
}

func (s *CenterStore) ListMCPTokens() ([]LocalTokenRecord, error) {
	rows, err := s.db.Query("SELECT token_hash, scopes_json, revoked_at FROM mcp_tokens ORDER BY token_hash")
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

func (s *CenterStore) RevokeMCPTokenByPrefix(prefix string, revokedAt int64) error {
	result, err := s.db.Exec("UPDATE mcp_tokens SET revoked_at=? WHERE token_hash LIKE ?", revokedAt, prefix+"%")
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

func (s *CenterStore) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO kv_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *CenterStore) GetSetting(key string) (string, error) {
	var value string
	err := s.db.QueryRow("SELECT value FROM kv_settings WHERE key=?", key).Scan(&value)
	return value, err
}

func (s *CenterStore) SaveEnrollToken(token string, expiresAt int64) error {
	hash := sha256.Sum256([]byte(token))
	_, err := s.db.Exec("INSERT INTO enroll_tokens(token_hash, expires_at) VALUES(?, ?)", hex.EncodeToString(hash[:]), expiresAt)
	return err
}

func (s *CenterStore) ConsumeEnrollToken(token string, now int64) error {
	hash := sha256.Sum256([]byte(token))
	result, err := s.db.Exec(`UPDATE enroll_tokens SET consumed_at=? WHERE token_hash=? AND expires_at>? AND consumed_at IS NULL`,
		now, hex.EncodeToString(hash[:]), now)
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

func (s *CenterStore) AddNode(nodeID, name, certSerial string, sigPubkey []byte) error {
	_, err := s.db.Exec(`INSERT INTO nodes(node_id, name, cert_serial, sig_pubkey) VALUES(?, ?, ?, ?)`, nodeID, name, certSerial, sigPubkey)
	return err
}

func (s *CenterStore) StageNodeCertRenewal(nodeID, pendingSerial string) error {
	result, err := s.db.Exec(`UPDATE nodes SET pending_cert_serial=? WHERE node_id=? AND COALESCE(pending_cert_serial, '')=''`, pendingSerial, nodeID)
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

func (s *CenterStore) CommitNodeCertRenewal(nodeID, confirmedSerial string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var oldSerial, pendingSerial string
	if err := tx.QueryRow("SELECT cert_serial, pending_cert_serial FROM nodes WHERE node_id=?", nodeID).Scan(&oldSerial, &pendingSerial); err != nil {
		tx.Rollback()
		return err
	}
	if pendingSerial == "" || pendingSerial != confirmedSerial {
		tx.Rollback()
		return ErrStateConflict
	}
	if _, err := tx.Exec("INSERT INTO revoked_certs(cert_serial, node_id, revoked_at) VALUES(?, ?, ?)", oldSerial, nodeID, nowUnix()); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec("UPDATE nodes SET cert_serial=pending_cert_serial, pending_cert_serial=NULL WHERE node_id=?", nodeID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) CreateBrowser(browserID, ownerNodeID, leasePolicy string, leaseDeadlineUnix int64) error {
	_, err := s.db.Exec(`INSERT INTO browsers(browser_id, owner_node_id, owner_epoch, lease_policy, lease_deadline_unix, updated_at)
		VALUES(?, ?, 1, ?, ?, ?)`, browserID, ownerNodeID, leasePolicy, leaseDeadlineUnix, nowUnix())
	return err
}

func (s *CenterStore) StartMigration(migrationID, browserID, targetNodeID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var sourceNodeID string
	var epoch uint64
	var fenced int
	var stateSeq uint64
	if err := tx.QueryRow(`SELECT owner_node_id, owner_epoch, epoch_conflict_fenced, latest_state_seq FROM browsers WHERE browser_id=?`, browserID).Scan(
		&sourceNodeID, &epoch, &fenced, &stateSeq); err != nil {
		tx.Rollback()
		return err
	}
	if fenced != 0 {
		tx.Rollback()
		return ErrFenced
	}
	_, err = tx.Exec(`INSERT INTO migrations(migration_id, browser_id, source_node_id, target_node_id, stage, new_epoch, state_seq, updated_at)
		VALUES(?, ?, ?, ?, 'preparing', ?, ?, ?)`, migrationID, browserID, sourceNodeID, targetNodeID, epoch+1, stateSeq, nowUnix())
	if err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) MarkMigrationSourceSealed(migrationID string, stateSeq uint64, capsulePath, sha256Hex string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var browserID string
	if err := tx.QueryRow(`SELECT browser_id FROM migrations WHERE migration_id=? AND stage='preparing'`, migrationID).Scan(&browserID); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`UPDATE migrations SET stage='source_stopped_and_sealed', state_seq=?, updated_at=? WHERE migration_id=?`, stateSeq, nowUnix(), migrationID); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`UPDATE browsers SET latest_state_seq=?, latest_capsule_path=?, latest_capsule_sha256=?, updated_at=? WHERE browser_id=?`,
		stateSeq, capsulePath, sha256Hex, nowUnix(), browserID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) MarkMigrationSourceFenced(migrationID string) error {
	result, err := s.db.Exec(`UPDATE migrations SET stage='source_fenced', updated_at=? WHERE migration_id=? AND stage='source_stopped_and_sealed'`, nowUnix(), migrationID)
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

func (s *CenterStore) ActivateMigrationTarget(migrationID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var browserID, targetNodeID string
	var nextEpoch uint64
	if err := tx.QueryRow(`SELECT browser_id, target_node_id, new_epoch FROM migrations WHERE migration_id=? AND stage='source_fenced'`, migrationID).Scan(
		&browserID, &targetNodeID, &nextEpoch); err != nil {
		tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return ErrStateConflict
		}
		return err
	}
	result, err := tx.Exec(`UPDATE browsers SET owner_node_id=?, owner_epoch=owner_epoch+1, updated_at=?
		WHERE browser_id=? AND owner_epoch=? AND epoch_conflict_fenced=0`, targetNodeID, nowUnix(), browserID, nextEpoch-1)
	if err != nil {
		tx.Rollback()
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		tx.Rollback()
		return err
	}
	if changed == 0 {
		tx.Rollback()
		return ErrStateConflict
	}
	if _, err := tx.Exec(`UPDATE migrations SET stage='target_activated', updated_at=? WHERE migration_id=?`, nowUnix(), migrationID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) FailoverBrowser(browserID, targetNodeID string, nowUnix int64, confirmAutonomousForce bool) (uint64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	var epoch uint64
	var policy string
	var deadline int64
	var fenced int
	if err := tx.QueryRow(`SELECT owner_epoch, lease_policy, lease_deadline_unix, epoch_conflict_fenced FROM browsers WHERE browser_id=?`, browserID).Scan(
		&epoch, &policy, &deadline, &fenced); err != nil {
		tx.Rollback()
		return 0, err
	}
	if fenced != 0 {
		tx.Rollback()
		return 0, ErrFenced
	}
	if policy == "strict_lease" && nowUnix < deadline+30 {
		tx.Rollback()
		return 0, ErrStateConflict
	}
	if policy == "offline_autonomous" && !confirmAutonomousForce {
		tx.Rollback()
		return 0, ErrStateConflict
	}
	if policy != "strict_lease" && policy != "offline_autonomous" {
		tx.Rollback()
		return 0, fmt.Errorf("unsupported lease policy %q", policy)
	}
	newEpoch := epoch + 1
	if _, err := tx.Exec("UPDATE browsers SET owner_epoch=?, owner_node_id=?, updated_at=? WHERE browser_id=?", newEpoch, targetNodeID, nowUnix, browserID); err != nil {
		tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newEpoch, nil
}

func (s *CenterStore) ReconcileNodeEpoch(browserID, nodeID string, nodeMaxSeenEpoch uint64) error {
	_, err := s.db.Exec(`UPDATE browsers SET epoch_conflict_fenced=1, updated_at=? WHERE browser_id=? AND owner_node_id=? AND owner_epoch<?`,
		nowUnix(), browserID, nodeID, nodeMaxSeenEpoch)
	return err
}

type configConflict struct {
	BaseRev      uint64 `json:"base_rev"`
	NewRev       uint64 `json:"new_rev"`
	OpID         string `json:"op_id"`
	SnapshotJSON string `json:"snapshot_json"`
}

func (s *CenterStore) SyncBrowserConfig(browserID string, ownerEpoch, baseRev, newRev uint64, opID, snapshotJSON string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var currentEpoch, currentRev uint64
	var conflictJSON sql.NullString
	if err := tx.QueryRow(`SELECT owner_epoch, config_rev, conflict_json FROM browsers WHERE browser_id=?`, browserID).Scan(&currentEpoch, &currentRev, &conflictJSON); err != nil {
		tx.Rollback()
		return err
	}
	if ownerEpoch != currentEpoch {
		tx.Rollback()
		return ErrEpochExpired
	}
	var seen int
	if err := tx.QueryRow("SELECT COUNT(*) FROM config_ops WHERE browser_id=? AND op_id=?", browserID, opID).Scan(&seen); err != nil {
		tx.Rollback()
		return err
	}
	if seen != 0 {
		return tx.Commit()
	}
	if baseRev != currentRev {
		conflicts := make([]configConflict, 0, 1)
		if conflictJSON.Valid {
			if err := json.Unmarshal([]byte(conflictJSON.String), &conflicts); err != nil {
				tx.Rollback()
				return err
			}
		}
		conflicts = append(conflicts, configConflict{BaseRev: baseRev, NewRev: newRev, OpID: opID, SnapshotJSON: snapshotJSON})
		encoded, err := json.Marshal(conflicts)
		if err != nil {
			tx.Rollback()
			return err
		}
		if _, err := tx.Exec("UPDATE browsers SET conflict_json=?, updated_at=? WHERE browser_id=?", string(encoded), nowUnix(), browserID); err != nil {
			tx.Rollback()
			return err
		}
		if _, err := tx.Exec("INSERT INTO config_ops(browser_id, op_id) VALUES(?, ?)", browserID, opID); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return ErrConfigConflict
	}
	if newRev != currentRev+1 {
		tx.Rollback()
		return ErrStateConflict
	}
	if _, err := tx.Exec(`UPDATE browsers SET config_rev=?, snapshot_json=?, updated_at=? WHERE browser_id=?`, newRev, snapshotJSON, nowUnix(), browserID); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec("INSERT INTO config_ops(browser_id, op_id) VALUES(?, ?)", browserID, opID); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) CreateCredTicket(ticketID, sessionID, browserID, originDomain string, expiresAt int64) error {
	_, err := s.db.Exec(`INSERT INTO cred_tickets(ticket_id, session_id, browser_id, origin_domain, expires_at)
		VALUES(?, ?, ?, ?, ?)`, ticketID, sessionID, browserID, originDomain, expiresAt)
	return err
}

func (s *CenterStore) ConsumeCredTicket(ticketID, sessionID, browserID, originDomain string, now int64) error {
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

type SecurityAuditRecord struct {
	ID        int64
	CreatedAt int64
	Event     string
	Actor     string
	Target    string
	Method    string
	RemoteIP  string
	UserAgent string
	OK        bool
	Reason    string
}

type CommandLogRecord struct {
	ID         int64
	CreatedAt  int64
	Actor      string
	Action     string
	NodeID     string
	BrowserID  string
	State      string
	ResultCode string
}

func (s *CenterStore) UpdateNodeName(nodeID, name string) error {
	result, err := s.db.Exec("UPDATE nodes SET name=? WHERE node_id=?", name, nodeID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *CenterStore) AppendSecurityAudit(rec SecurityAuditRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO security_audits(created_at, event, actor, target, method, remote_ip, user_agent, ok, reason)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`, rec.CreatedAt, rec.Event, rec.Actor, rec.Target, rec.Method, rec.RemoteIP, rec.UserAgent, rec.OK, rec.Reason); err != nil {
		return err
	}
	if err := trimLog(tx, "security_audits"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) ListSecurityAudits(filter string, limit int) ([]SecurityAuditRecord, error) {
	where := ""
	switch filter {
	case "":
	case "login":
		where = " WHERE event IN ('login_ok', 'login_denied')"
	case "denied":
		where = " WHERE ok=0"
	default:
		return nil, fmt.Errorf("invalid security audit filter %q", filter)
	}
	query := "SELECT id, created_at, event, actor, target, method, remote_ip, user_agent, ok, reason FROM security_audits"
	rows, err := s.db.Query(query+where+" ORDER BY id DESC LIMIT ?", logLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]SecurityAuditRecord, 0)
	for rows.Next() {
		var rec SecurityAuditRecord
		if err := rows.Scan(&rec.ID, &rec.CreatedAt, &rec.Event, &rec.Actor, &rec.Target, &rec.Method, &rec.RemoteIP, &rec.UserAgent, &rec.OK, &rec.Reason); err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, rows.Err()
}

func (s *CenterStore) AppendCommandLog(rec CommandLogRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO command_logs(created_at, actor, action, node_id, browser_id, state, result_code)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, rec.CreatedAt, rec.Actor, rec.Action, rec.NodeID, rec.BrowserID, rec.State, rec.ResultCode); err != nil {
		return err
	}
	if err := trimLog(tx, "command_logs"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *CenterStore) ListCommandLogs(beforeID int64, limit int) ([]CommandLogRecord, int64, error) {
	limit = logLimit(limit)
	rows, err := s.db.Query(`SELECT id, created_at, actor, action, node_id, browser_id, state, result_code
		FROM command_logs WHERE (?<=0 OR id<?) ORDER BY id DESC LIMIT ?`, beforeID, beforeID, limit+1)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	records := make([]CommandLogRecord, 0)
	for rows.Next() {
		var rec CommandLogRecord
		if err := rows.Scan(&rec.ID, &rec.CreatedAt, &rec.Actor, &rec.Action, &rec.NodeID, &rec.BrowserID, &rec.State, &rec.ResultCode); err != nil {
			return nil, 0, err
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(records) > limit {
		return records[:limit], records[limit-1].ID, nil
	}
	return records, 0, nil
}

const maxLogRows = 2000

func logLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	return min(limit, maxLogRows)
}

func trimLog(tx *sql.Tx, table string) error {
	_, err := tx.Exec("DELETE FROM "+table+" WHERE id <= (SELECT id FROM "+table+" ORDER BY id DESC LIMIT 1 OFFSET ?)", maxLogRows)
	return err
}
