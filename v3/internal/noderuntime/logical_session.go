package noderuntime

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/osutil"
)

type LogicalCookie struct {
	Name         string `json:"name"`
	Value        string `json:"value"`
	Domain       string `json:"domain"`
	Path         string `json:"path"`
	Secure       bool   `json:"secure,omitempty"`
	HTTPOnly     bool   `json:"http_only,omitempty"`
	SameSite     string `json:"same_site,omitempty"`
	ExpiresUnix  int64  `json:"expires_unix,omitempty"`
	HostOnly     bool   `json:"host_only,omitempty"`
	PartitionKey string `json:"partition_key,omitempty"`
}

const pendingSessionPrefix = "pending_session:"

func (m *Manager) PrepareOpenedCapsule(browserID, profileDir, policyJSON string, opened capsule.OpenResult) error {
	policy := ParseBrowserPolicy(policyJSON)
	pendingKey := pendingSessionPrefix + browserID
	if policy.SessionMode == "account_round" {
		if err := m.config.Store.DeleteSetting(pendingKey); err != nil {
			return err
		}
		if opened.Manifest.OriginPlatform != "" && opened.Manifest.OriginPlatform != m.hostOS() {
			if err := os.RemoveAll(filepath.Join(profileDir, "engine-data")); err != nil {
				return err
			}
			return osutil.EnsurePrivateDir(filepath.Join(profileDir, "engine-data"))
		}
		return nil
	}
	if opened.Manifest.OriginPlatform == "" || opened.Manifest.OriginPlatform == m.hostOS() {
		if err := m.config.Store.DeleteSetting(pendingKey); err != nil {
			return err
		}
		entries, err := os.ReadDir(filepath.Join(profileDir, "engine-data"))
		if errors.Is(err, os.ErrNotExist) {
			entries = nil
			err = nil
		}
		if err != nil {
			return err
		}
		if len(entries) == 0 && len(opened.SessionFiles) > 0 {
			return m.storePendingSessionFiles(pendingKey, opened.SessionFiles)
		}
		return nil
	}
	engineDataDir := filepath.Join(profileDir, "engine-data")
	if err := os.RemoveAll(engineDataDir); err != nil {
		return err
	}
	if err := osutil.EnsurePrivateDir(engineDataDir); err != nil {
		return err
	}
	if len(opened.SessionFiles) == 0 {
		return m.config.Store.DeleteSetting(pendingKey)
	}
	return m.storePendingSessionFiles(pendingKey, opened.SessionFiles)
}

func (m *Manager) storePendingSessionFiles(key string, files map[string][]byte) error {
	encoded, err := json.Marshal(files)
	if err != nil {
		return err
	}
	sealed, err := m.config.Store.SealSecret(string(encoded))
	if err != nil {
		return err
	}
	return m.config.Store.SetSetting(key, base64.StdEncoding.EncodeToString(sealed))
}

func (m *Manager) pendingSessionFiles(browserID string) (map[string][]byte, error) {
	encoded, err := m.config.Store.GetSetting(pendingSessionPrefix + browserID)
	if errors.Is(err, sql.ErrNoRows) || encoded == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	plain, err := m.config.Store.OpenSecret(sealed)
	if err != nil {
		return nil, err
	}
	var files map[string][]byte
	if err := json.Unmarshal([]byte(plain), &files); err != nil {
		return nil, err
	}
	return files, nil
}

func (m *Manager) RefreshLogicalSession(ctx context.Context, browserID string) {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil || entry.roundProfileDir != "" {
		return
	}
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil || ParseBrowserPolicy(browser.Config.PolicyJSON).SessionMode == "account_round" {
		return
	}
	target, ok := m.peekProtocolTarget(browserID, entry)
	if !ok {
		return
	}
	refreshCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	files, err := target.ExportLogicalSession(refreshCtx)
	if err != nil {
		return
	}
	m.mu.Lock()
	if m.running[browserID] == entry && entry.roundProfileDir == "" {
		entry.capturedSession = files
	}
	m.mu.Unlock()
}

func extractOfflineSessionFiles(engine, hostOS, profileDir string) (map[string][]byte, int, error) {
	var cookiePath string
	if engine == "camoufox" {
		cookiePath = filepath.Join(profileDir, "engine-data", "cookies.sqlite")
	}
	if engine == "chromix" {
		cookiePath = filepath.Join(profileDir, "engine-data", "Default", "Network", "Cookies")
		if _, err := os.Stat(cookiePath); errors.Is(err, os.ErrNotExist) {
			cookiePath = filepath.Join(profileDir, "engine-data", "Default", "Cookies")
		}
	}
	if cookiePath == "" {
		return nil, 0, nil
	}
	if _, err := os.Stat(cookiePath); errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	temporary, err := os.MkdirTemp("", ".bp-cookie-read-*")
	if err != nil {
		return nil, 0, err
	}
	defer os.RemoveAll(temporary)
	copyPath := filepath.Join(temporary, filepath.Base(cookiePath))
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := copySessionSQLiteFile(cookiePath+suffix, copyPath+suffix); err != nil {
			return nil, 0, err
		}
	}
	uri := (&url.URL{Scheme: "file", Path: copyPath}).String() + "?mode=ro"
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	if engine == "camoufox" {
		return readFirefoxCookies(db)
	}
	return readChromixCookies(db, hostOS, filepath.Join(profileDir, "engine-data", "Local State"))
}

func copySessionSQLiteFile(source, destination string) error {
	input, err := os.Open(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.Create(destination)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func readFirefoxCookies(db *sql.DB) (map[string][]byte, int, error) {
	rows, err := db.Query(`SELECT name, value, host, path, expiry, isSecure, isHttpOnly, sameSite, originAttributes FROM moz_cookies`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	cookies := make([]LogicalCookie, 0)
	for rows.Next() {
		var cookie LogicalCookie
		var expiry, secure, httpOnly, sameSite int64
		var originAttributes string
		if err := rows.Scan(&cookie.Name, &cookie.Value, &cookie.Domain, &cookie.Path, &expiry, &secure, &httpOnly, &sameSite, &originAttributes); err != nil {
			return nil, 0, err
		}
		cookie.HostOnly = !strings.HasPrefix(cookie.Domain, ".")
		cookie.PartitionKey = firefoxPartitionKey(originAttributes)
		cookie.Secure = secure != 0
		cookie.HTTPOnly = httpOnly != 0
		if expiry > 0 {
			cookie.ExpiresUnix = expiry
		}
		if sameSite == 1 {
			cookie.SameSite = "Lax"
		}
		if sameSite == 2 {
			cookie.SameSite = "Strict"
		}
		if sameSite == 3 {
			cookie.SameSite = "None"
		}
		cookies = append(cookies, cookie)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return encodeLogicalCookies(cookies), 0, nil
}

func readChromixCookies(db *sql.DB, hostOS, localStatePath string) (map[string][]byte, int, error) {
	var version int64
	_ = db.QueryRow(`SELECT value FROM meta WHERE key='version'`).Scan(&version)
	rows, err := db.Query(`SELECT host_key, name, value, path, expires_utc, is_secure, is_httponly, samesite, encrypted_value, top_frame_site_key FROM cookies`)
	if err != nil {
		rows, err = db.Query(`SELECT host_key, name, value, path, expires_utc, is_secure, is_httponly, samesite, encrypted_value, '' FROM cookies`)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	cookies := make([]LogicalCookie, 0)
	skipped := 0
	for rows.Next() {
		var cookie LogicalCookie
		var expires, secure, httpOnly, sameSite int64
		var encrypted []byte
		if err := rows.Scan(&cookie.Domain, &cookie.Name, &cookie.Value, &cookie.Path, &expires, &secure, &httpOnly, &sameSite, &encrypted, &cookie.PartitionKey); err != nil {
			return nil, skipped, err
		}
		if cookie.Value == "" && len(encrypted) != 0 {
			plain, ok := decryptChromixValue(encrypted, hostOS, cookie.Domain, version, localStatePath)
			if !ok {
				skipped++
				continue
			}
			cookie.Value = string(plain)
		}
		if cookie.Value == "" {
			continue
		}
		cookie.HostOnly = !strings.HasPrefix(cookie.Domain, ".")
		cookie.Secure = secure != 0
		cookie.HTTPOnly = httpOnly != 0
		if expires > 0 {
			unix := expires/1_000_000 - 11644473600
			if unix > 0 {
				cookie.ExpiresUnix = unix
			}
		}
		cookie.SameSite = chromeSameSite(sameSite)
		cookies = append(cookies, cookie)
	}
	if err := rows.Err(); err != nil {
		return nil, skipped, err
	}
	return encodeLogicalCookies(cookies), skipped, nil
}

func encodeLogicalCookies(cookies []LogicalCookie) map[string][]byte {
	if len(cookies) == 0 {
		return nil
	}
	encoded, _ := json.Marshal(cookies)
	return map[string][]byte{"cookies.json": encoded}
}

func chromeSameSite(value int64) string {
	if value == 0 {
		return "None"
	}
	if value == 1 {
		return "Lax"
	}
	if value == 2 {
		return "Strict"
	}
	return ""
}

func writeLogicalCookiesSQLite(engine, userDataDir string, files map[string][]byte) error {
	var cookies []LogicalCookie
	if err := json.Unmarshal(files["cookies.json"], &cookies); err != nil {
		return err
	}
	if engine == "camoufox" {
		path := filepath.Join(userDataDir, "cookies.sqlite")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS moz_cookies (
			id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, value TEXT NOT NULL,
			host TEXT NOT NULL, path TEXT NOT NULL, expiry INTEGER NOT NULL, lastAccessed INTEGER NOT NULL DEFAULT 0,
			creationTime INTEGER NOT NULL DEFAULT 0, isSecure INTEGER NOT NULL, isHttpOnly INTEGER NOT NULL,
			inBrowserElement INTEGER NOT NULL DEFAULT 0, sameSite INTEGER NOT NULL DEFAULT 0, rawSameSite INTEGER NOT NULL DEFAULT 0,
			schemeMap INTEGER NOT NULL DEFAULT 0)`); err != nil {
			return err
		}
		if _, err := db.Exec(`DELETE FROM moz_cookies`); err != nil {
			return err
		}
		for _, cookie := range cookies {
			host := cookie.Domain
			if !cookie.HostOnly && !strings.HasPrefix(host, ".") {
				host = "." + host
			}
			if _, err := db.Exec(`INSERT INTO moz_cookies(originAttributes,name,value,host,path,expiry,isSecure,isHttpOnly,sameSite)
				VALUES(?,?,?,?,?,?,?,?,?)`, firefoxOriginAttributes(cookie.PartitionKey), cookie.Name, cookie.Value, host, cookie.Path, cookie.ExpiresUnix,
				boolToInt(cookie.Secure), boolToInt(cookie.HTTPOnly), firefoxSameSite(cookie.SameSite)); err != nil {
				return err
			}
		}
		return nil
	}
	if engine != "chromix" {
		return fmt.Errorf("unsupported engine %q", engine)
	}
	path := filepath.Join(userDataDir, "Default", "Cookies")
	if _, err := os.Stat(filepath.Join(userDataDir, "Default", "Network", "Cookies")); err == nil {
		path = filepath.Join(userDataDir, "Default", "Network", "Cookies")
	}
	if err := osutil.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS cookies (
		creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL,
		value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL,
		is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL,
		has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL,
		samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL,
		last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL,
		has_cross_site_ancestor INTEGER NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT OR REPLACE INTO meta(key,value) VALUES('version',24),('last_compatible_version',24)`); err != nil {
		return err
	}
	if _, err := db.Exec(`DELETE FROM cookies`); err != nil {
		return err
	}
	now := time.Now().AddDate(-1, 0, 0).UnixMicro()
	for _, cookie := range cookies {
		host := cookie.Domain
		if !cookie.HostOnly && !strings.HasPrefix(host, ".") {
			host = "." + host
		}
		expires := int64(0)
		if cookie.ExpiresUnix > 0 {
			expires = (cookie.ExpiresUnix + 11644473600) * 1_000_000
		}
		sourceScheme := 1
		if cookie.Secure {
			sourceScheme = 2
		}
		if _, err := db.Exec(`INSERT INTO cookies(creation_utc,host_key,top_frame_site_key,name,value,encrypted_value,path,expires_utc,
			is_secure,is_httponly,last_access_utc,has_expires,is_persistent,priority,samesite,source_scheme,source_port,last_update_utc,source_type,has_cross_site_ancestor)
			VALUES(?,?,?,?,?,X'',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, now, host, cookie.PartitionKey, cookie.Name, cookie.Value, cookie.Path, expires,
			boolToInt(cookie.Secure), boolToInt(cookie.HTTPOnly), now, boolToInt(cookie.ExpiresUnix > 0), boolToInt(cookie.ExpiresUnix > 0),
			1, chromeSameSiteValue(cookie.SameSite), sourceScheme, -1, now, 0, 0); err != nil {
			return err
		}
	}
	return nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func firefoxSameSite(value string) int {
	if value == "Lax" {
		return 1
	}
	if value == "Strict" {
		return 2
	}
	if value == "None" {
		return 3
	}
	return 0
}

func chromeSameSiteValue(value string) int {
	if value == "None" {
		return 0
	}
	if value == "Lax" {
		return 1
	}
	if value == "Strict" {
		return 2
	}
	return -1
}

func validateLogicalOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == ""
}

func logicalOrigin(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func expiresTime(unix int64) float64 {
	if unix <= 0 {
		return 0
	}
	return float64(unix)
}

func setSessionHashPrefix(value []byte, hostKey string) ([]byte, bool) {
	if len(value) < sha256.Size {
		return nil, false
	}
	expected := sha256.Sum256([]byte(hostKey))
	for index, current := range expected {
		if value[index] != current {
			return nil, false
		}
	}
	return value[sha256.Size:], true
}

func partitionSite(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var key struct {
		TopLevelSite string `json:"topLevelSite"`
		SourceOrigin string `json:"sourceOrigin"`
	}
	_ = json.Unmarshal(raw, &key)
	if key.TopLevelSite == "" {
		return key.SourceOrigin
	}
	return key.TopLevelSite
}

func cookieExpiryUnix(value json.RawMessage) int64 {
	if len(value) == 0 || string(value) == "null" {
		return 0
	}
	var number float64
	if json.Unmarshal(value, &number) == nil && number > 0 {
		return int64(number)
	}
	var integer int64
	_ = json.Unmarshal(value, &integer)
	return integer
}

func parseSameSite(value string) string {
	if strings.EqualFold(value, "lax") {
		return "Lax"
	}
	if strings.EqualFold(value, "strict") {
		return "Strict"
	}
	if strings.EqualFold(value, "none") {
		return "None"
	}
	return ""
}

func firefoxPartitionKey(originAttributes string) string {
	attributes, err := url.ParseQuery(strings.TrimPrefix(originAttributes, "^"))
	if err != nil {
		return ""
	}
	scheme, site, ok := strings.Cut(strings.Trim(attributes.Get("partitionKey"), "()"), ",")
	if !ok || scheme == "" || site == "" {
		return ""
	}
	return scheme + "://" + site
}

func firefoxOriginAttributes(partitionKey string) string {
	parsed, err := url.Parse(partitionKey)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	values := url.Values{}
	values.Set("partitionKey", "("+parsed.Scheme+","+parsed.Host+")")
	return "^" + values.Encode()
}

func clearSessionFiles(files map[string][]byte) {
	for name, value := range files {
		clear(value)
		delete(files, name)
	}
}
