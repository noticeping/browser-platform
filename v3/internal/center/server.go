package center

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
)

type Config struct {
	Dir                     string
	PanelOrigin             string
	ListenPort              string
	DNSListen               string
	DNSPublisher            nodedns.Publisher
	AdminPassword           string
	RecoveryPassphrase      string
	StateBackupTick         time.Duration
	AllowLoopbackCertHeader bool
	Now                     func() time.Time
	CredBrokerURL           string
	CredBrokerToken         string
	UpstreamAPIBase         string
	OnSelfRestart           func(string)
	ReleaseRepo             string
	ReleaseAPIBase          string
	SelfUpdateExecutable    string
	SelfUpdateContainerized *bool
	SelfUpdateRestartDelay  time.Duration
	JumpCAPEM               string
}

type centerSession struct {
	ExpiresAt     int64
	CSRF          string
	MintedEnroll  string
	MintedToken   string
	RecoveryCodes []string
	Notice        string
	NoticeTone    string
}

type centerMcpSession struct {
	TokenID string
	Nodes   map[string]string
}

type Server struct {
	cfg               Config
	store             *sqlstore.CenterStore
	dnsStore          *nodedns.MemoryStore
	dnsPublisher      nodedns.Publisher
	ca                *certificateAuthority
	vaultKey          capsule.VaultKeyPair
	encKeyID          string
	initialPassword   string
	secureCookie      bool
	panelHost         string
	panelAuthority    string
	httpClient        *http.Client
	errLog            *log.Logger
	mu                sync.Mutex
	sessions          map[string]centerSession
	mcpSessions       map[string]*centerMcpSession
	totpMu            sync.Mutex
	pendingTOTPSetups map[string]pendingTOTPSetup
	loginMu           sync.Mutex
	pendingLogins     map[string]pendingLogin
	loginFailures     map[string][]time.Time
	loginSweepAt      time.Time
	vaultMu           sync.Mutex
	backupMu          sync.Mutex
	backupMu2         sync.RWMutex
	remoteSink        backupsink.Sink
	stopBg            chan struct{}
	bgWG              sync.WaitGroup
	stateBackupMu     sync.Mutex
	stateBackupTick   time.Duration
	tunnelMu          sync.Mutex
	tunnelPools       map[string]*nodeTunnelPool
	tunnelClients     map[string]*http.Client
	centerViews       map[string]map[string]context.CancelFunc
	autoSessMu        sync.Mutex
	autoSessions      map[string]*centerAutomationSession
	autoSessCancels   map[string]map[string]context.CancelFunc
	autoTokenInflight map[string]int
	oauthMu           sync.Mutex
	oauthCodes        map[string]oauthAuthorizationCode
	oauthSigningKey   [32]byte
	proxyMetaMu       sync.Mutex
	jumpMu            sync.Mutex
	activeJumpGrants  map[string]centerJumpGrant
	jumpResyncAt      map[string]time.Time
	credBroker        *CredBrokerClient
	upstreamChecker   *engines.UpstreamChecker
	releaseChecker    *selfupdate.Checker
	updater           *selfupdate.Updater
}

func New(cfg Config) (*Server, error) {
	if cfg.Dir == "" {
		cfg.Dir = "./bp-center-data"
	}
	if cfg.PanelOrigin == "" {
		cfg.PanelOrigin = "http://127.0.0.1:17990"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.StateBackupTick <= 0 {
		cfg.StateBackupTick = time.Minute
	}
	origin, err := url.Parse(cfg.PanelOrigin)
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("invalid center panel origin")
	}
	if cfg.ListenPort == "" {
		cfg.ListenPort = origin.Port()
	}
	if err := osutil.EnsurePrivateDir(cfg.Dir); err != nil {
		return nil, err
	}
	store, err := sqlstore.OpenCenterStore(cfg.Dir)
	if err != nil {
		return nil, err
	}
	ca, err := loadCA(filepath.Join(cfg.Dir, "ca.json"), cfg.Now())
	if err != nil {
		store.Close()
		return nil, err
	}
	vaultKey, encKeyID, vaultCreated, err := loadVault(filepath.Join(cfg.Dir, "vault_key.json"), cfg.RecoveryPassphrase)
	if err != nil {
		store.Close()
		return nil, err
	}
	initialPassword, err := loadAdminPassword(store, cfg.AdminPassword)
	if err != nil {
		store.Close()
		clear(vaultKey.PrivateKey)
		return nil, err
	}
	s := &Server{
		cfg: cfg, store: store, ca: ca, vaultKey: vaultKey, encKeyID: encKeyID, initialPassword: initialPassword,
		secureCookie: origin.Scheme == "https", panelHost: origin.Hostname(), panelAuthority: origin.Host,
		httpClient: &http.Client{Timeout: 30 * time.Second}, errLog: osutil.NewRateLimitedErrorLog(os.Stderr, time.Minute, 256), sessions: make(map[string]centerSession),
		mcpSessions: make(map[string]*centerMcpSession), tunnelPools: make(map[string]*nodeTunnelPool),
		tunnelClients: make(map[string]*http.Client), centerViews: make(map[string]map[string]context.CancelFunc),
		autoSessions: make(map[string]*centerAutomationSession), autoSessCancels: make(map[string]map[string]context.CancelFunc),
		autoTokenInflight: make(map[string]int),
		pendingTOTPSetups: make(map[string]pendingTOTPSetup),
		pendingLogins:     make(map[string]pendingLogin), loginFailures: make(map[string][]time.Time),
		stopBg:          make(chan struct{}),
		stateBackupTick: cfg.StateBackupTick,
		oauthCodes:       make(map[string]oauthAuthorizationCode),
		activeJumpGrants: make(map[string]centerJumpGrant),
		jumpResyncAt:     make(map[string]time.Time),
		upstreamChecker:  engines.NewUpstreamChecker(cfg.UpstreamAPIBase, 15*time.Minute),
		releaseChecker:  selfupdate.NewChecker(cfg.ReleaseRepo, cfg.ReleaseAPIBase, 15*time.Minute),
		updater: selfupdate.NewUpdater(selfupdate.UpdaterConfig{
			Component: "center", Executable: cfg.SelfUpdateExecutable,
			Containerized: cfg.SelfUpdateContainerized, RestartDelay: cfg.SelfUpdateRestartDelay, OnRestart: cfg.OnSelfRestart,
		}),
	}
	if cfg.DNSPublisher == nil {
		s.dnsStore = nodedns.NewMemoryStore()
		s.dnsPublisher = s.dnsStore
	}
	if cfg.DNSPublisher != nil {
		s.dnsPublisher = cfg.DNSPublisher
	}
	if cfg.RecoveryPassphrase != "" && !s.HasConfiguredRecoveryPassphrase() {
		if vaultCreated {
			err = s.store.SetSetting(recoveryPassphraseConfiguredSetting, "1")
		}
		if !vaultCreated {
			err = s.updateRecoveryPassphrase(cfg.RecoveryPassphrase)
		}
		if err != nil {
			s.Close()
			return nil, err
		}
	}
	if err := s.loadOAuthSigningKey(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.loadBackupSink(); err != nil {
		s.Close()
		return nil, err
	}
	s.credBroker = NewCredBrokerClient(CredBrokerConfig{URL: cfg.CredBrokerURL, Token: cfg.CredBrokerToken})
	if err := s.reconcileAllNodeDNS(); err != nil {
		s.Close()
		return nil, err
	}
	s.bgWG.Add(1)
	go s.centerStateBackupLoop()
	return s, nil
}

func (s *Server) DNSProvider() nodedns.Provider {
	return s.dnsStore
}

func (s *Server) DNSListenAddr() string {
	return s.cfg.DNSListen
}

func loadAdminPassword(store *sqlstore.CenterStore, configured string) (string, error) {
	hash, err := store.GetSetting("admin_password_hash")
	if err == nil {
		return "", nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	password := configured
	initial := ""
	if password == "" {
		var random string
		random, err = randomToken(18)
		if err != nil {
			return "", err
		}
		password = random
		initial = password
	}
	hash, err = hashPassword(password)
	if err != nil {
		return "", err
	}
	return initial, store.SetSetting("admin_password_hash", hash)
}

func (s *Server) loadBackupSink() error {
	config := s.GetCenterBackupConfig()
	secret := ""
	if config.Kind == "s3" {
		var err error
		secret, err = s.store.LoadS3SecretKey()
		if err != nil {
			return err
		}
	}
	sink, err := centerBackupSink(config, secret)
	if err != nil {
		return err
	}
	s.remoteSink = sink
	return nil
}

func (s *Server) InitialPassword() string {
	return s.initialPassword
}

func (s *Server) NodeTLSConfig() (*tls.Config, error) {
	serverCert, err := s.ca.IssueServerCert(nil, s.now())
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.ca.certificate)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Time:         s.now,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

func (s *Server) NodeMTLSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v3/nodes/") {
			s.handleNodeAPI(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v3/capsules/") {
			s.handleCapsuleAPI(w, r)
			return
		}
		if r.URL.Path == "/api/v3/recovery-dek" {
			s.handleRecoveryDEK(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func (s *Server) Close() error {
	close(s.stopBg)
	s.bgWG.Wait()
	s.autoSessMu.Lock()
	automationCancels := make([]context.CancelFunc, 0)
	for _, connections := range s.autoSessCancels {
		for _, cancel := range connections {
			automationCancels = append(automationCancels, cancel)
		}
	}
	s.autoSessCancels = make(map[string]map[string]context.CancelFunc)
	s.autoSessions = make(map[string]*centerAutomationSession)
	s.autoTokenInflight = make(map[string]int)
	s.autoSessMu.Unlock()
	for _, cancel := range automationCancels {
		cancel()
	}
	s.tunnelMu.Lock()
	pools := make([]*nodeTunnelPool, 0, len(s.tunnelPools))
	for _, pool := range s.tunnelPools {
		pools = append(pools, pool)
	}
	clients := make([]*http.Client, 0, len(s.tunnelClients))
	for _, client := range s.tunnelClients {
		clients = append(clients, client)
	}
	viewCancels := make([]context.CancelFunc, 0)
	for _, views := range s.centerViews {
		for _, cancel := range views {
			viewCancels = append(viewCancels, cancel)
		}
	}
	s.centerViews = make(map[string]map[string]context.CancelFunc)
	s.tunnelMu.Unlock()
	for _, cancel := range viewCancels {
		cancel()
	}
	for _, pool := range pools {
		pool.close()
	}
	for _, client := range clients {
		client.CloseIdleConnections()
	}
	clear(s.vaultKey.PrivateKey)
	clear(s.ca.privateKey)
	clear(s.oauthSigningKey[:])
	return s.store.Close()
}

func (s *Server) now() time.Time {
	return s.cfg.Now()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/sessions" || strings.HasPrefix(r.URL.Path, "/api/v1/sessions/") {
		s.handleAutomationSessionsAPI(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/sessions/") {
		s.handleAdminSessionRoute(w, r)
		return
	}
	if r.URL.Path == "/api/direct-credentials/list" || r.URL.Path == "/api/direct-credentials/resolve" {
		s.handleDirectCredentials(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/.well-known/") || strings.HasPrefix(r.URL.Path, "/oauth/") {
		s.handleOAuth(w, r)
		return
	}
	if r.URL.Path == "/api/v3/enroll" {
		s.handleEnroll(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v3/nodes/") {
		s.handleNodeAPI(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v3/capsules/") {
		s.handleCapsuleAPI(w, r)
		return
	}
	if r.URL.Path == "/api/v3/recovery-dek" {
		s.handleRecoveryDEK(w, r)
		return
	}
	if r.URL.Path == "/mcp" {
		s.handleMCP(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/view/") {
		s.handleCenterView(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/assets/") || r.URL.Path == "/favicon.ico" {
		uikit.ServeAsset(w, r)
		return
	}
	if r.URL.Path == "/login" {
		s.handleLogin(w, r)
		return
	}
	if r.URL.Path == "/login/totp" {
		s.handleLoginTOTP(w, r)
		return
	}
	sessionID, session, ok := s.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if r.URL.Path == "/capsules/import" {
			r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
		}
		if r.FormValue("csrf") != session.CSRF {
			http.Error(w, "CSRF validation failed", http.StatusForbidden)
			return
		}
		s.handlePagePost(w, r, sessionID)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.handlePageGet(w, r, sessionID, session.CSRF)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.renderLogin(w, safeNextPath(r.URL.Query().Get("next")), "")
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now, ip := s.now(), clientIP(r)
	if s.rateLimitKey(w, r, ip, "login_denied", now) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.failRateLimitKey(r, ip, "login_denied", "invalid_form", now)
		s.renderLogin(w, "/", "登录请求无效")
		return
	}
	next := safeNextPath(r.FormValue("next"))
	hash, err := s.store.GetSetting("admin_password_hash")
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	if !checkPassword(r.PostForm.Get("password"), hash) {
		s.failRateLimitKey(r, ip, "login_denied", "invalid_password", now)
		s.renderLogin(w, next, "密码错误，请重试")
		return
	}
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	state, err := s.loadTOTP()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	if state.Enabled {
		challenge, err := randomToken(32)
		if err != nil {
			http.Error(w, "login unavailable", http.StatusServiceUnavailable)
			return
		}
		for id, pending := range s.pendingLogins {
			if !now.Before(pending.expires) {
				delete(s.pendingLogins, id)
			}
		}
		s.pendingLogins[challenge] = pendingLogin{passwordHash: hash, next: next, remoteIP: ip, expires: now.Add(totpLoginTTL)}
		s.renderLoginTOTP(w, challenge, "")
		return
	}
	s.completeLogin(w, r, next, "password")
}

func (s *Server) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now, ip := s.now(), clientIP(r)
	if s.rateLimitKey(w, r, ip, "login_denied", now) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.failRateLimitKey(r, ip, "login_denied", "invalid_form", now)
		http.Error(w, "invalid login", http.StatusBadRequest)
		return
	}
	challenge := r.PostForm.Get("challenge")
	if challenge == "" {
		challenge = r.PostForm.Get("next")
	}
	pending, found := s.pendingLogins[challenge]
	if !found || pending.remoteIP != ip || !now.Before(pending.expires) {
		if found && !now.Before(pending.expires) {
			delete(s.pendingLogins, challenge)
		}
		s.failRateLimitKey(r, ip, "login_denied", "totp_expired", now)
		s.renderLogin(w, "/", "二次验证已超时，请重新登录")
		return
	}
	hash, err := s.store.GetSetting("admin_password_hash")
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	if pending.passwordHash != hash {
		delete(s.pendingLogins, challenge)
		s.failRateLimitKey(r, ip, "login_denied", "credentials_changed", now)
		s.renderLogin(w, safeNextPath(pending.next), "请重新登录")
		return
	}
	code := r.PostForm.Get("code")
	if code == "" {
		code = r.PostForm.Get("password")
	}
	method, err := s.VerifyAdminTOTP(code)
	if errors.Is(err, errTOTPInvalid) {
		s.failRateLimitKey(r, ip, "login_denied", "totp_invalid", now)
		s.renderLoginTOTP(w, challenge, "验证码或备用恢复码无效，请重试")
		return
	}
	if errors.Is(err, errTOTPNotEnabled) {
		delete(s.pendingLogins, challenge)
		s.failRateLimitKey(r, ip, "login_denied", "credentials_changed", now)
		s.renderLogin(w, safeNextPath(pending.next), "请重新登录")
		return
	}
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	delete(s.pendingLogins, challenge)
	s.completeLogin(w, r, pending.next, method)
}

func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, next, method string) {
	sessionID, err := randomToken(32)
	if err != nil {
		http.Error(w, "session creation failed", http.StatusInternalServerError)
		return
	}
	csrf, err := randomToken(32)
	if err != nil {
		http.Error(w, "session creation failed", http.StatusInternalServerError)
		return
	}
	minutes := s.LoginSessionMinutes()
	now := s.now()
	expires := now.Add(time.Duration(minutes) * time.Minute)
	s.mu.Lock()
	s.sessions[sessionID] = centerSession{CSRF: csrf, ExpiresAt: expires.Unix()}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "bp_center_session", Value: sessionID, Path: "/", HttpOnly: true,
		Secure: s.secureCookie, SameSite: http.SameSiteLaxMode, Expires: expires, MaxAge: minutes * 60})
	s.auditSecurity(r, "login_ok", method, "", true)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

const loginFailureWindow = 15 * time.Minute

const maxLoginFailureKeys = 4096

func (s *Server) rateLimitKey(w http.ResponseWriter, r *http.Request, key, event string, now time.Time) bool {
	cutoff := now.Add(-loginFailureWindow)
	if !now.Before(s.loginSweepAt) {
		for address, failures := range s.loginFailures {
			if len(failures) == 0 || !failures[len(failures)-1].After(cutoff) {
				delete(s.loginFailures, address)
			}
		}
		s.loginSweepAt = now.Add(loginFailureWindow)
	}
	if _, found := s.loginFailures[key]; !found && len(s.loginFailures) >= maxLoginFailureKeys {
		oldestKey := ""
		var oldestFailure time.Time
		for address, failures := range s.loginFailures {
			lastFailure := failures[len(failures)-1]
			if oldestKey == "" || lastFailure.Before(oldestFailure) {
				oldestKey, oldestFailure = address, lastFailure
			}
		}
		delete(s.loginFailures, oldestKey)
	}
	failures := s.loginFailures[key]
	for len(failures) > 0 && !failures[0].After(cutoff) {
		failures = failures[1:]
	}
	if len(failures) == 0 {
		delete(s.loginFailures, key)
	}
	if len(failures) > 0 {
		s.loginFailures[key] = failures
	}
	if len(failures) < 8 {
		return false
	}
	s.auditSecurity(r, event, "", "rate_limited", false)
	w.Header().Set("Retry-After", strconv.Itoa(int(failures[0].Add(loginFailureWindow).Sub(now)/time.Second)+1))
	http.Error(w, "登录失败次数过多，请稍后再试", http.StatusTooManyRequests)
	return true
}

func (s *Server) failRateLimitKey(r *http.Request, key, event, reason string, now time.Time) {
	s.loginFailures[key] = append(s.loginFailures[key], now)
	s.auditSecurity(r, event, "", reason, false)
}

func (s *Server) renderLoginTOTP(w http.ResponseWriter, challenge, message string) {
	w.Header().Set("Cache-Control", "no-store")
	_ = uikit.RenderLogin(w, http.StatusOK, uikit.LoginView{
		AppTitle: "Browser Platform", RoleTitle: "多节点管理中心", PageTitle: "二次验证",
		Subtitle:   "请输入 6 位动态验证码或备用恢复码",
		InputLabel: "验证码 / 恢复码", InputPlaceholder: "请输入验证码或恢复码",
		InputType: "text", InputAutocomplete: "one-time-code",
		ActionURL: "/login/totp", Next: challenge, ButtonLabel: "验证并登录", Error: message,
		Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
	})
}

func safeNextPath(raw string) string {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n") ||
		raw == "/login" || strings.HasPrefix(raw, "/login?") || strings.HasPrefix(raw, "/login/") ||
		raw == "/logout" || strings.HasPrefix(raw, "/logout?") {
		return "/"
	}
	return raw
}

func loginRedirectWithNext(r *http.Request) string {
	next := safeNextPath(r.URL.RequestURI())
	if next == "/" {
		return "/login"
	}
	return "/login?next=" + url.QueryEscape(next)
}

func (s *Server) renderLogin(w http.ResponseWriter, next, message string) {
	w.Header().Set("Cache-Control", "no-store")
	if next == "/" {
		next = ""
	}
	_ = uikit.RenderLogin(w, http.StatusOK, uikit.LoginView{
		AppTitle: "Browser Platform", RoleTitle: "多节点管理中心", PageTitle: "登录",
		Subtitle: "请输入中心管理员密码", ActionURL: "/login", Next: next, ButtonLabel: "登录", Error: message,
		Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
	})
}

func (s *Server) session(r *http.Request) (string, centerSession, bool) {
	cookie, err := r.Cookie("bp_center_session")
	if err != nil {
		return "", centerSession{}, false
	}
	s.mu.Lock()
	session, ok := s.sessions[cookie.Value]
	expired := ok && s.now().Unix() >= session.ExpiresAt
	if expired {
		delete(s.sessions, cookie.Value)
	}
	s.mu.Unlock()
	if expired {
		s.CancelTOTPSetup(cookie.Value)
		s.closeCenterViews("session:" + cookie.Value)
		return "", centerSession{}, false
	}
	return cookie.Value, session, ok
}

func (s *Server) setFlash(sessionID, notice, tone string) {
	s.mu.Lock()
	session := s.sessions[sessionID]
	session.Notice = notice
	session.NoticeTone = tone
	s.sessions[sessionID] = session
	s.mu.Unlock()
}

func (s *Server) setEnrollFlash(sessionID, token string) {
	s.mu.Lock()
	session := s.sessions[sessionID]
	session.MintedEnroll = token
	s.sessions[sessionID] = session
	s.mu.Unlock()
}

func (s *Server) setMCPFlash(sessionID, token string) {
	s.mu.Lock()
	session := s.sessions[sessionID]
	session.MintedToken = token
	s.sessions[sessionID] = session
	s.mu.Unlock()
}

func (s *Server) setRecoveryCodesFlash(sessionID string, codes []string) {
	s.mu.Lock()
	session := s.sessions[sessionID]
	session.RecoveryCodes = append([]string(nil), codes...)
	s.sessions[sessionID] = session
	s.mu.Unlock()
}

func (s *Server) takeFlash(sessionID string) centerSession {
	s.mu.Lock()
	session := s.sessions[sessionID]
	flash := session
	session.Notice = ""
	session.NoticeTone = ""
	session.MintedEnroll = ""
	session.MintedToken = ""
	session.RecoveryCodes = nil
	s.sessions[sessionID] = session
	s.mu.Unlock()
	return flash
}

func (s *Server) logout(w http.ResponseWriter, sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
	s.CancelTOTPSetup(sessionID)
	s.closeCenterViews("session:" + sessionID)
	s.auditSecurity(nil, "logout", "", "", true)
	http.SetCookie(w, &http.Cookie{Name: "bp_center_session", Value: "", Path: "/", HttpOnly: true, Secure: s.secureCookie, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	w.Header().Set("Location", "/login")
	w.WriteHeader(http.StatusSeeOther)
}
