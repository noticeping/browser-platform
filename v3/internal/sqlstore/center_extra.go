package sqlstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

type CenterMCPTokenRecord struct {
	TokenHash               string
	Label                   string
	Scopes                  string
	SecretPlain             string
	ExpiresAt               int64
	LastUsedAt              int64
	AllowCredentialFill     bool
	AllowAutomationSessions bool
	MaxAutomationSessions   int
	CreatedAt               int64
	RevokedAt               int64
}

func (s *CenterStore) SaveMCPTokenRich(token, label, scopesJSON string, expiresAt int64, allowCredFill, allowAutomationSessions bool, maxAutomationSessions ...int) error {
	if !strings.HasPrefix(token, "bpai1.") || !jsonValid(scopesJSON) {
		return errors.New("invalid MCP token")
	}
	maxSessions := 0
	if len(maxAutomationSessions) > 0 {
		maxSessions = maxAutomationSessions[0]
	}
	if maxSessions < 0 || maxSessions > 64 {
		return errors.New("invalid max automation sessions")
	}
	if !allowAutomationSessions {
		maxSessions = 0
	}
	hash := sha256.Sum256([]byte(token))
	sealed, err := s.SealSecret(token)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO mcp_tokens(token_hash, scopes_json, label, secret_cipher, expires_at, allow_credential_fill,
		allow_automation_sessions, max_automation_sessions, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hex.EncodeToString(hash[:]), scopesJSON, label, sealed, expiresAt, boolInt(allowCredFill),
		boolInt(allowAutomationSessions), maxSessions, nowUnix())
	return err
}

func (s *CenterStore) UpdateMCPToken(tokenHash, label, scopesJSON string, expiresAt int64, allowCredFill, allowAutomationSessions bool, maxAutomationSessions ...int) error {
	if !jsonValid(scopesJSON) {
		return errors.New("invalid MCP scopes")
	}
	maxSessions := 0
	if len(maxAutomationSessions) > 0 {
		maxSessions = maxAutomationSessions[0]
	}
	if maxSessions < 0 || maxSessions > 64 {
		return errors.New("invalid max automation sessions")
	}
	if !allowAutomationSessions {
		maxSessions = 0
	}
	result, err := s.db.Exec(`UPDATE mcp_tokens SET label=?, scopes_json=?, expires_at=?, allow_credential_fill=?,
		allow_automation_sessions=?, max_automation_sessions=? WHERE token_hash=?`, label, scopesJSON, expiresAt,
		boolInt(allowCredFill), boolInt(allowAutomationSessions), maxSessions, tokenHash)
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

func (s *CenterStore) GetMCPToken(prefixOrHash string) (CenterMCPTokenRecord, error) {
	rows, err := s.db.Query(`SELECT token_hash, COALESCE(label, ''), scopes_json, COALESCE(secret_cipher, X''),
		COALESCE(expires_at, 0), COALESCE(last_used_at, 0), COALESCE(allow_credential_fill, 0),
		COALESCE(allow_automation_sessions, 0), COALESCE(max_automation_sessions, 0), COALESCE(created_at, 0),
		COALESCE(revoked_at, 0)
		FROM mcp_tokens WHERE token_hash LIKE ? ORDER BY token_hash LIMIT 2`, prefixOrHash+"%")
	if err != nil {
		return CenterMCPTokenRecord{}, err
	}
	defer rows.Close()
	var record CenterMCPTokenRecord
	if !rows.Next() {
		return record, sql.ErrNoRows
	}
	var secretCipher []byte
	var allow, automation, revoked int64
	if err := rows.Scan(&record.TokenHash, &record.Label, &record.Scopes, &secretCipher, &record.ExpiresAt,
		&record.LastUsedAt, &allow, &automation, &record.MaxAutomationSessions, &record.CreatedAt, &revoked); err != nil {
		return CenterMCPTokenRecord{}, err
	}
	if rows.Next() {
		return CenterMCPTokenRecord{}, errors.New("MCP token prefix is ambiguous")
	}
	if err := rows.Err(); err != nil {
		return CenterMCPTokenRecord{}, err
	}
	record.AllowCredentialFill = allow != 0
	record.AllowAutomationSessions = automation != 0
	record.RevokedAt = revoked
	if len(secretCipher) > 0 {
		record.SecretPlain, err = s.OpenSecret(secretCipher)
	}
	return record, err
}

func (s *CenterStore) ListMCPTokensRich() ([]CenterMCPTokenRecord, error) {
	rows, err := s.db.Query(`SELECT token_hash, COALESCE(label, ''), scopes_json, COALESCE(secret_cipher, X''),
		COALESCE(expires_at, 0), COALESCE(last_used_at, 0), COALESCE(allow_credential_fill, 0),
		COALESCE(allow_automation_sessions, 0), COALESCE(max_automation_sessions, 0), COALESCE(created_at, 0),
		COALESCE(revoked_at, 0)
		FROM mcp_tokens ORDER BY created_at DESC, token_hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []CenterMCPTokenRecord
	for rows.Next() {
		var record CenterMCPTokenRecord
		var secretCipher []byte
		var allow, automation, revoked int64
		if err := rows.Scan(&record.TokenHash, &record.Label, &record.Scopes, &secretCipher, &record.ExpiresAt,
			&record.LastUsedAt, &allow, &automation, &record.MaxAutomationSessions, &record.CreatedAt, &revoked); err != nil {
			return nil, err
		}
		record.AllowCredentialFill, record.RevokedAt = allow != 0, revoked
		record.AllowAutomationSessions = automation != 0
		if len(secretCipher) > 0 {
			record.SecretPlain, err = s.OpenSecret(secretCipher)
			if err != nil {
				return nil, err
			}
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) DeleteMCPToken(prefixOrHash string) error {
	result, err := s.db.Exec("DELETE FROM mcp_tokens WHERE token_hash LIKE ?", prefixOrHash+"%")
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

func (s *CenterStore) TouchMCPTokenUsed(tokenHash string, usedAt int64) error {
	_, err := s.db.Exec("UPDATE mcp_tokens SET last_used_at=? WHERE token_hash=?", usedAt, tokenHash)
	return err
}

type MCPAuditRecord struct {
	ID          int64
	CreatedAt   int64
	SessionID   string
	TokenID     string
	TokenLabel  string
	BrowserID   string
	Tool        string
	ArgsSummary string
	DurationMs  int64
	RemoteIP    string
	OK          bool
	ErrorCode   string
	Summary     string
}

type MCPAuditFilter struct {
	BrowserID string
	TokenID   string
	Tool      string
	Result    string
	Query     string
	Limit     int
	Offset    int
}

func (s *CenterStore) AppendMCPAudit(record MCPAuditRecord) error {
	_, err := s.db.Exec(`INSERT INTO mcp_audits(created_at, session_id, token_id, token_label, browser_id, tool, args_summary,
		duration_ms, remote_ip, ok, error_code, summary) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.CreatedAt, record.SessionID, record.TokenID, record.TokenLabel, record.BrowserID, record.Tool, record.ArgsSummary,
		record.DurationMs, record.RemoteIP, boolInt(record.OK), record.ErrorCode, record.Summary)
	return err
}

func (s *CenterStore) ListMCPAudits(filter MCPAuditFilter) ([]MCPAuditRecord, error) {
	query := `SELECT id, created_at, session_id, token_id, token_label, browser_id, tool, args_summary,
		duration_ms, remote_ip, ok, error_code, summary FROM mcp_audits `
	where, arguments := mcpAuditWhere(filter)
	query += where
	query += " ORDER BY created_at DESC, id DESC"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		arguments = append(arguments, filter.Limit)
		if filter.Offset > 0 {
			query += " OFFSET ?"
			arguments = append(arguments, filter.Offset)
		}
	}
	rows, err := s.db.Query(query, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []MCPAuditRecord
	for rows.Next() {
		var record MCPAuditRecord
		var ok int
		if err := rows.Scan(&record.ID, &record.CreatedAt, &record.SessionID, &record.TokenID, &record.TokenLabel,
			&record.BrowserID, &record.Tool, &record.ArgsSummary, &record.DurationMs, &record.RemoteIP, &ok,
			&record.ErrorCode, &record.Summary); err != nil {
			return nil, err
		}
		record.OK = ok != 0
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) CountMCPAudits(filter MCPAuditFilter) (int, error) {
	where, arguments := mcpAuditWhere(filter)
	var total int
	err := s.db.QueryRow("SELECT COUNT(*) FROM mcp_audits "+where, arguments...).Scan(&total)
	return total, err
}

func mcpAuditWhere(filter MCPAuditFilter) (string, []interface{}) {
	where := "WHERE 1=1"
	arguments := make([]interface{}, 0, 7)
	if filter.BrowserID != "" {
		where += " AND browser_id=?"
		arguments = append(arguments, filter.BrowserID)
	}
	if filter.TokenID != "" {
		where += " AND token_id=?"
		arguments = append(arguments, filter.TokenID)
	}
	if filter.Tool != "" {
		where += " AND tool=?"
		arguments = append(arguments, filter.Tool)
	}
	if filter.Result == "ok" {
		where += " AND ok=1"
	}
	if filter.Result == "err" {
		where += " AND ok=0"
	}
	if filter.Query != "" {
		where += " AND (tool LIKE ? OR args_summary LIKE ? OR summary LIKE ? OR error_code LIKE ?)"
		match := "%" + filter.Query + "%"
		arguments = append(arguments, match, match, match, match)
	}
	return where, arguments
}

var (
	sessionAuditRetentionLimit = 10000
	sessionAuditTrimEvery      = 200
)

type SessionAuditRecord struct {
	ID          int64
	SessionID   string
	CreatedAt   int64
	EndedAt     int64
	DurationMs  int64
	TokenID     string
	TokenLabel  string
	NodeID      string
	NodeName    string
	Engine      string
	Protocol    string
	DisplayMode string
	Label       string
	RemoteIP    string
	OK          bool
	ErrorCode   string
	EndReason   string
	Summary     string
}

type SessionAuditFilter struct {
	TokenID string
	NodeID  string
	Engine  string
	Result  string
	Query   string
	Limit   int
	Offset  int
}

func (s *CenterStore) AppendSessionAudit(record SessionAuditRecord) error {
	result, err := s.db.Exec(`INSERT INTO session_audits(session_id, created_at, ended_at, duration_ms, token_id,
		token_label, node_id, node_name, engine, protocol, display_mode, label, remote_ip, ok, error_code,
		end_reason, summary) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.SessionID, record.CreatedAt, record.EndedAt, record.DurationMs, record.TokenID, record.TokenLabel,
		record.NodeID, record.NodeName, record.Engine, record.Protocol, record.DisplayMode, record.Label,
		record.RemoteIP, boolInt(record.OK), record.ErrorCode, record.EndReason, record.Summary)
	if err != nil {
		return err
	}
	if sessionAuditRetentionLimit <= 0 || sessionAuditTrimEvery <= 0 {
		return nil
	}
	lastID, err := result.LastInsertId()
	if err != nil || lastID%int64(sessionAuditTrimEvery) != 0 {
		return nil
	}
	_, _ = s.db.Exec(`DELETE FROM session_audits WHERE id <= (
		SELECT id FROM session_audits ORDER BY id DESC LIMIT 1 OFFSET ?
	)`, sessionAuditRetentionLimit)
	return nil
}

func (s *CenterStore) FinishSessionAudit(sessionID string, endedAt int64, endReason string) error {
	if sessionID == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE session_audits
		SET ended_at=?, duration_ms=MAX(0, (?-created_at)*1000), end_reason=?
		WHERE session_id=? AND ok=1 AND ended_at=0`, endedAt, endedAt, endReason, sessionID)
	return err
}

func (s *CenterStore) FinishMissingNodeSessionAudits(nodeID string, activeSessionIDs []string, endedAt int64, endReason string) error {
	if nodeID == "" {
		return nil
	}
	if len(activeSessionIDs) == 0 {
		_, err := s.db.Exec(`UPDATE session_audits
			SET ended_at=?, duration_ms=MAX(0, (?-created_at)*1000), end_reason=?
			WHERE node_id=? AND ok=1 AND ended_at=0`, endedAt, endedAt, endReason, nodeID)
		return err
	}
	placeholders := make([]string, len(activeSessionIDs))
	args := make([]interface{}, 0, 4+len(activeSessionIDs))
	args = append(args, endedAt, endedAt, endReason, nodeID)
	for index, sid := range activeSessionIDs {
		placeholders[index] = "?"
		args = append(args, sid)
	}
	query := `UPDATE session_audits
		SET ended_at=?, duration_ms=MAX(0, (?-created_at)*1000), end_reason=?
		WHERE node_id=? AND ok=1 AND ended_at=0 AND session_id NOT IN (` + strings.Join(placeholders, ",") + `)`
	_, err := s.db.Exec(query, args...)
	return err
}

func (s *CenterStore) ListSessionAudits(filter SessionAuditFilter) ([]SessionAuditRecord, error) {
	query := `SELECT id, session_id, created_at, ended_at, duration_ms, token_id, token_label, node_id, node_name,
		engine, protocol, display_mode, label, remote_ip, ok, error_code, end_reason, summary FROM session_audits `
	where, arguments := sessionAuditWhere(filter)
	query += where
	query += " ORDER BY created_at DESC, id DESC"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		arguments = append(arguments, filter.Limit)
		if filter.Offset > 0 {
			query += " OFFSET ?"
			arguments = append(arguments, filter.Offset)
		}
	}
	rows, err := s.db.Query(query, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []SessionAuditRecord
	for rows.Next() {
		var record SessionAuditRecord
		var ok int
		if err := rows.Scan(&record.ID, &record.SessionID, &record.CreatedAt, &record.EndedAt, &record.DurationMs,
			&record.TokenID, &record.TokenLabel, &record.NodeID, &record.NodeName, &record.Engine, &record.Protocol,
			&record.DisplayMode, &record.Label, &record.RemoteIP, &ok, &record.ErrorCode, &record.EndReason,
			&record.Summary); err != nil {
			return nil, err
		}
		record.OK = ok != 0
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) CountSessionAudits(filter SessionAuditFilter) (int, error) {
	where, arguments := sessionAuditWhere(filter)
	var total int
	err := s.db.QueryRow("SELECT COUNT(*) FROM session_audits "+where, arguments...).Scan(&total)
	return total, err
}

func sessionAuditWhere(filter SessionAuditFilter) (string, []interface{}) {
	where := "WHERE 1=1"
	arguments := make([]interface{}, 0, 8)
	if filter.TokenID != "" {
		where += " AND token_id=?"
		arguments = append(arguments, filter.TokenID)
	}
	if filter.NodeID != "" {
		where += " AND node_id=?"
		arguments = append(arguments, filter.NodeID)
	}
	if filter.Engine != "" {
		where += " AND engine=?"
		arguments = append(arguments, filter.Engine)
	}
	if filter.Result == "ok" {
		where += " AND ok=1"
	}
	if filter.Result == "running" {
		where += " AND ok=1 AND ended_at=0"
	}
	if filter.Result == "err" {
		where += " AND ok=0"
	}
	if filter.Query != "" {
		where += " AND (session_id LIKE ? OR label LIKE ? OR error_code LIKE ? OR end_reason LIKE ? OR summary LIKE ? OR token_label LIKE ? OR node_name LIKE ?)"
		match := "%" + filter.Query + "%"
		arguments = append(arguments, match, match, match, match, match, match, match)
	}
	return where, arguments
}

type OAuthClientRecord struct {
	ClientID         string
	ClientName       string
	RedirectURIsJSON string
	AuthMethod       string
	SecretPlain      string
	CreatedAt        int64
}

type OAuthGrantRecord struct {
	GrantID             string
	ClientID            string
	ClientName          string
	ScopesJSON          string
	AllowCredentialFill bool
	RefreshHash         string
	ExpiresAt           int64
	RevokedAt           int64
	CreatedAt           int64
	LastUsedAt          int64
}

func (s *CenterStore) SaveOAuthClient(record OAuthClientRecord) error {
	var secretCipher []byte
	if record.SecretPlain != "" {
		var err error
		secretCipher, err = s.SealSecret(record.SecretPlain)
		if err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, auth_method, secret_cipher, created_at)
		VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(client_id) DO UPDATE SET client_name=excluded.client_name,
		redirect_uris_json=excluded.redirect_uris_json, auth_method=excluded.auth_method,
		secret_cipher=COALESCE(excluded.secret_cipher, oauth_clients.secret_cipher)`,
		record.ClientID, record.ClientName, record.RedirectURIsJSON, record.AuthMethod, secretCipher, record.CreatedAt)
	return err
}

func (s *CenterStore) GetOAuthClient(clientID string) (OAuthClientRecord, error) {
	var record OAuthClientRecord
	var secretCipher []byte
	err := s.db.QueryRow(`SELECT client_id, client_name, redirect_uris_json, auth_method, COALESCE(secret_cipher, X''), created_at
		FROM oauth_clients WHERE client_id=?`, clientID).Scan(&record.ClientID, &record.ClientName,
		&record.RedirectURIsJSON, &record.AuthMethod, &secretCipher, &record.CreatedAt)
	if err != nil {
		return OAuthClientRecord{}, err
	}
	if len(secretCipher) > 0 {
		record.SecretPlain, err = s.OpenSecret(secretCipher)
	}
	return record, err
}

func (s *CenterStore) CreateOAuthGrant(record OAuthGrantRecord) error {
	_, err := s.db.Exec(`INSERT INTO oauth_grants(grant_id, client_id, client_name, scopes_json, allow_credential_fill,
		refresh_hash, expires_at, revoked_at, created_at, last_used_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.GrantID, record.ClientID, record.ClientName, record.ScopesJSON, boolInt(record.AllowCredentialFill),
		record.RefreshHash, record.ExpiresAt, record.RevokedAt, record.CreatedAt, record.LastUsedAt)
	return err
}

func (s *CenterStore) ListOAuthGrants() ([]OAuthGrantRecord, error) {
	rows, err := s.db.Query(`SELECT grant_id, client_id, client_name, scopes_json, allow_credential_fill, refresh_hash,
		expires_at, COALESCE(revoked_at, 0), created_at, last_used_at FROM oauth_grants ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []OAuthGrantRecord
	for rows.Next() {
		var record OAuthGrantRecord
		var allow int
		if err := rows.Scan(&record.GrantID, &record.ClientID, &record.ClientName, &record.ScopesJSON, &allow,
			&record.RefreshHash, &record.ExpiresAt, &record.RevokedAt, &record.CreatedAt, &record.LastUsedAt); err != nil {
			return nil, err
		}
		record.AllowCredentialFill = allow != 0
		records = append(records, record)
	}
	return records, rows.Err()
}

func (s *CenterStore) GetOAuthGrant(grantID string) (OAuthGrantRecord, error) {
	var record OAuthGrantRecord
	var allow int
	err := s.db.QueryRow(`SELECT grant_id, client_id, client_name, scopes_json, allow_credential_fill, refresh_hash,
		expires_at, COALESCE(revoked_at, 0), created_at, last_used_at FROM oauth_grants WHERE grant_id=?`, grantID).
		Scan(&record.GrantID, &record.ClientID, &record.ClientName, &record.ScopesJSON, &allow, &record.RefreshHash,
			&record.ExpiresAt, &record.RevokedAt, &record.CreatedAt, &record.LastUsedAt)
	record.AllowCredentialFill = allow != 0
	return record, err
}

func (s *CenterStore) RotateOAuthRefresh(grantID, oldHash, newHash string, usedAt int64) (bool, error) {
	result, err := s.db.Exec(`UPDATE oauth_grants SET refresh_hash=?, last_used_at=? WHERE grant_id=? AND refresh_hash=? AND revoked_at=0 AND expires_at>?`,
		newHash, usedAt, grantID, oldHash, usedAt)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed != 0, err
}

func (s *CenterStore) RevokeOAuthGrant(grantID string, revokedAt int64) error {
	result, err := s.db.Exec("UPDATE oauth_grants SET revoked_at=? WHERE grant_id=? AND revoked_at=0", revokedAt, grantID)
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

func (s *CenterStore) DeleteOAuthGrant(grantID string) error {
	_, err := s.db.Exec("DELETE FROM oauth_grants WHERE grant_id=?", grantID)
	return err
}

func (s *CenterStore) TouchOAuthGrantUsed(grantID string, usedAt int64) error {
	_, err := s.db.Exec("UPDATE oauth_grants SET last_used_at=? WHERE grant_id=?", usedAt, grantID)
	return err
}

func jsonValid(value string) bool {
	return json.Valid([]byte(value))
}
