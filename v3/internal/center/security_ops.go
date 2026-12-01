package center

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/sqlstore"
)

const adminTOTPSetting = "admin_totp_json"
const recoveryPassphraseConfiguredSetting = "recovery_passphrase_configured"

type TOTPStatus struct {
	Enabled       bool
	EnabledAt     int64
	RecoveryCount int
}

type adminTOTP struct {
	Enabled        bool     `json:"enabled"`
	Secret         string   `json:"secret"`
	EnabledAt      int64    `json:"enabled_at"`
	LastStep       int64    `json:"last_step"`
	RecoveryHashes []string `json:"recovery_hashes"`
}

type pendingTOTPSetup struct {
	secret  string
	expires time.Time
}

type pendingLogin struct {
	passwordHash string
	next         string
	remoteIP     string
	expires      time.Time
}

func (s *Server) loadTOTP() (adminTOTP, error) {
	var state adminTOTP
	raw, err := s.store.GetSetting(adminTOTPSetting)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && raw == "") {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	sealed, err := hex.DecodeString(raw)
	if err != nil {
		return state, err
	}
	decoded, err := s.store.OpenSecret(sealed)
	if err != nil {
		return state, err
	}
	err = json.Unmarshal([]byte(decoded), &state)
	return state, err
}

func (s *Server) saveTOTP(state adminTOTP) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	sealed, err := s.store.SealSecret(string(data))
	if err != nil {
		return err
	}
	return s.store.SetSetting(adminTOTPSetting, hex.EncodeToString(sealed))
}

func (s *Server) TOTPStatus() TOTPStatus {
	state, err := s.loadTOTP()
	if err != nil {
		log.Print("center: TOTP state unavailable")
	}
	return TOTPStatus{Enabled: state.Enabled, EnabledAt: state.EnabledAt, RecoveryCount: len(state.RecoveryHashes)}
}

func (s *Server) StartTOTPSetup(sessionID string) (secret, formatted, otpauthURI string, qrSVG template.HTML, err error) {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	state, err := s.loadTOTP()
	if err != nil {
		return "", "", "", "", err
	}
	if state.Enabled {
		return "", "", "", "", errTOTPAlreadyOn
	}
	secret, err = GenerateTOTPSecret()
	if err != nil {
		return "", "", "", "", err
	}
	uri := TOTPProvisioningURI(totpIssuer, "admin", secret)
	svg, err := RenderQRSVG(uri)
	if err != nil {
		return "", "", "", "", err
	}
	now := s.now()
	for id, setup := range s.pendingTOTPSetups {
		if !now.Before(setup.expires) {
			delete(s.pendingTOTPSetups, id)
		}
	}
	s.pendingTOTPSetups[sessionID] = pendingTOTPSetup{secret: secret, expires: now.Add(totpSetupTTL)}
	return secret, formatSecretGroups(secret), uri, svg, nil
}

func (s *Server) CancelTOTPSetup(sessionID string) {
	s.totpMu.Lock()
	delete(s.pendingTOTPSetups, sessionID)
	s.totpMu.Unlock()
}

func (s *Server) PendingTOTPSetup(sessionID string) (secret, formatted string, qrSVG template.HTML, ok bool) {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	setup, found := s.pendingTOTPSetups[sessionID]
	if !found || !s.now().Before(setup.expires) {
		delete(s.pendingTOTPSetups, sessionID)
		return "", "", "", false
	}
	uri := TOTPProvisioningURI(totpIssuer, "admin", setup.secret)
	svg, err := RenderQRSVG(uri)
	if err != nil {
		return "", "", "", false
	}
	return setup.secret, formatSecretGroups(setup.secret), svg, true
}

func (s *Server) ConfirmTOTPSetup(sessionID, code string) ([]string, error) {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	setup, ok := s.pendingTOTPSetups[sessionID]
	now := s.now()
	if !ok || !now.Before(setup.expires) {
		delete(s.pendingTOTPSetups, sessionID)
		return nil, errors.New("TOTP setup expired")
	}
	step, valid := VerifyTOTP(setup.secret, code, now, 0)
	if !valid {
		return nil, errTOTPInvalid
	}
	codes, hashes, err := GenerateRecoveryCodes(totpRecoveryCount)
	if err != nil {
		return nil, err
	}
	state := adminTOTP{Enabled: true, Secret: setup.secret, EnabledAt: now.Unix(), LastStep: step, RecoveryHashes: hashes}
	if err := s.saveTOTP(state); err != nil {
		return nil, err
	}
	clear(s.pendingTOTPSetups)
	s.auditSecurity(nil, "totp_enabled", "password+totp", "", true)
	return codes, nil
}

func (s *Server) DisableTOTP(currentPassword, code string) error {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	hash, err := s.store.GetSetting("admin_password_hash")
	if err != nil {
		return err
	}
	if !checkPassword(currentPassword, hash) {
		return errors.New("invalid admin password")
	}
	state, err := s.loadTOTP()
	if err != nil {
		return err
	}
	method, err := state.verify(code, s.now())
	if err != nil {
		return err
	}
	if err := s.store.SetSetting(adminTOTPSetting, ""); err != nil {
		return err
	}
	s.auditSecurity(nil, "totp_disabled", method, "", true)
	return nil
}

func (s *Server) VerifyAdminTOTP(code string) (method string, err error) {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	state, err := s.loadTOTP()
	if err != nil {
		return "", err
	}
	method, err = state.verify(code, s.now())
	if err != nil {
		return "", err
	}
	return method, s.saveTOTP(state)
}

func (state *adminTOTP) verify(code string, now time.Time) (string, error) {
	if !state.Enabled {
		return "", errTOTPNotEnabled
	}
	if step, ok := VerifyTOTP(state.Secret, code, now, state.LastStep); ok {
		state.LastStep = step
		return "password+totp", nil
	}
	if index := matchRecoveryHash(state.RecoveryHashes, code); index >= 0 {
		state.RecoveryHashes = append(state.RecoveryHashes[:index], state.RecoveryHashes[index+1:]...)
		return "password+recovery", nil
	}
	return "", errTOTPInvalid
}

func (s *Server) LoginSessionMinutes() int {
	raw, err := s.store.GetSetting("login_session_minutes")
	if err != nil {
		return 1440
	}
	minutes, err := strconv.Atoi(raw)
	if err != nil || minutes < 5 || minutes > 10080 {
		return 1440
	}
	return minutes
}

func (s *Server) SaveLoginSessionMinutes(minutes int) error {
	if minutes < 5 || minutes > 10080 {
		return errors.New("session duration must be between 5 and 10080 minutes")
	}
	return s.store.SetSetting("login_session_minutes", strconv.Itoa(minutes))
}

type CenterCertsView struct {
	NotAfter    time.Time
	DaysLeft    int
	Fingerprint string
	Alert       bool
}

func (s *Server) CenterCertStatus() CenterCertsView {
	cert := s.ca.certificate
	days := int(cert.NotAfter.Sub(s.now()) / (24 * time.Hour))
	sum := sha256.Sum256(cert.Raw)
	return CenterCertsView{NotAfter: cert.NotAfter, DaysLeft: days, Fingerprint: hex.EncodeToString(sum[:]), Alert: days <= 30}
}

func (s *Server) HasConfiguredRecoveryPassphrase() bool {
	value, _ := s.store.GetSetting(recoveryPassphraseConfiguredSetting)
	return value == "1"
}

func (s *Server) updateRecoveryPassphrase(passphrase string) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	slot, err := capsule.RewrapVaultKey(s.encKeyID, s.vaultKey.PrivateKey, passphrase)
	if err != nil {
		return err
	}
	stored := storedVault{EncKeyID: s.encKeyID, PublicKey: s.vaultKey.PublicKey, PrivateKey: s.vaultKey.PrivateKey, PassSlot: slot}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(s.cfg.Dir, ".vault-*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(encoded); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, filepath.Join(s.cfg.Dir, "vault_key.json")); err != nil {
		return err
	}
	s.vaultKey.PassSlot = slot
	return s.store.SetSetting(recoveryPassphraseConfiguredSetting, "1")
}

func requestIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func clientIP(r *http.Request) string {
	remote := requestIP(r.RemoteAddr)
	if !remoteIsLoopback(r.RemoteAddr) {
		return remote
	}
	forwarded := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for index := len(forwarded) - 1; index >= 0; index-- {
		address, err := netip.ParseAddr(strings.TrimSpace(forwarded[index]))
		if err == nil {
			return address.String()
		}
	}
	address, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP")))
	if err == nil {
		return address.String()
	}
	return remote
}

func (s *Server) auditSecurity(r *http.Request, event, method, reason string, ok bool) {
	record := sqlstore.SecurityAuditRecord{CreatedAt: s.now().Unix(), Event: event, Actor: "admin", Method: method, Reason: reason, OK: ok}
	if r != nil {
		record.RemoteIP = clientIP(r)
		record.UserAgent = r.UserAgent()
	}
	if err := s.store.AppendSecurityAudit(record); err != nil {
		log.Print("center: security audit write failed")
	}
}
