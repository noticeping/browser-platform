package nodeweb

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/displayauth"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/mcpserver"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
	"browser-platform/v3/internal/viewwidget"
	"golang.org/x/crypto/argon2"
)

type Config struct {
	Dir                string
	PanelOrigin        string
	ListenPort         string
	Backend            string
	AdminPassword      string
	RecoveryPassphrase string
	EngineRoot         string
	RuntimeBackend     noderuntime.RuntimeBackend
	Store              *sqlstore.NodeStore
	Plugins            map[string]engines.Plugin
	IdleCheckInterval  time.Duration
}

type Server struct {
	cfg                      Config
	store                    *sqlstore.NodeStore
	manager                  *noderuntime.Manager
	vaultKey                 capsule.VaultKeyPair
	encKeyID                 string
	signer                   capsule.Signer
	display                  *displayauth.Service
	mcp                      *mcpserver.Server
	tunnelMCPToken           string
	initialPass              string
	secureCookie             bool
	mu                       sync.Mutex
	collabMu                 sync.Mutex
	collabStates             map[string]noderuntime.CollabState
	collabNotify             map[string]chan struct{}
	sessions                 map[string]string
	closed                   bool
	stopSync                 chan struct{}
	syncCtx                  context.Context
	syncCancel               context.CancelFunc
	syncWG                   sync.WaitGroup
	centerSyncMu             sync.Mutex
	dispatchedCreateMu       sync.Mutex
	syncClientMu             sync.Mutex
	syncClient               *http.Client
	syncClientKey            string
	lastSentSnapshots        map[string][32]byte
	centerSyncNotify         chan struct{}
	heartbeatIntervalChanged chan struct{}
	heartbeatIntervalMu      sync.RWMutex
	heartbeatInterval        time.Duration
	backupMu                 sync.Mutex
	vaultMu                  sync.Mutex
	tunnelMu                 sync.Mutex
	tunnelConns              map[*registeredTunnelConn]struct{}
	tunnelServers            map[*http.Server]struct{}
	directTicketMu           sync.Mutex
	usedDirectTickets        map[string]int64
	directCredMeta           map[string]directViewerCred
	idleCheckInterval        time.Duration
	engineInstaller          *engines.Installer
}

type persistedIdentity struct {
	ID         string                  `json:"id"`
	PrivateKey []byte                  `json:"private_key"`
	PublicKey  []byte                  `json:"public_key"`
	EncKeyID   string                  `json:"enc_key_id"`
	PassSlot   *capsule.PassphraseSlot `json:"pass_slot"`
}

type persistedSigner struct {
	ID         string `json:"id"`
	PrivateKey []byte `json:"private_key"`
}

type proxyConfig struct {
	Mode               localrelay.Mode `json:"mode"`
	UpstreamAddr       string          `json:"upstream_addr"`
	Username           string          `json:"username"`
	Password           string          `json:"password"`
	UsernameSuffixMode string          `json:"username_suffix_mode"`
	CAPEM              string          `json:"ca_pem"`
}

type mcpController struct{ server *Server }
type mcpTargets struct{ server *Server }
type unavailableTarget struct{}

type nodeMCPTokenValidator struct {
	store       *sqlstore.NodeStore
	tunnelToken string
}

func (v nodeMCPTokenValidator) ValidateBearer(token string) (mcpserver.TokenClaims, error) {
	if v.tunnelToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(v.tunnelToken)) == 1 {
		return mcpserver.TokenClaims{ID: "center-tunnel", Scopes: []string{"*"}}, nil
	}
	return (mcpserver.NodeTokenValidator{Store: v.store}).ValidateBearer(token)
}

func New(cfg Config) (*Server, error) {
	if cfg.Dir == "" {
		cfg.Dir = "./bp-node-data"
	}
	if cfg.PanelOrigin == "" {
		cfg.PanelOrigin = "http://127.0.0.1:17980"
	}
	originURL, originErr := url.Parse(cfg.PanelOrigin)
	if originErr != nil || originURL.Scheme == "" || originURL.Host == "" || originURL.Path != "" || originURL.RawQuery != "" || originURL.Fragment != "" {
		return nil, errors.New("invalid panel origin")
	}
	if cfg.ListenPort == "" {
		cfg.ListenPort = originURL.Port()
	}
	if cfg.Backend == "" {
		cfg.Backend = "native"
	}
	if cfg.Backend != "native" && cfg.Backend != "docker" {
		return nil, errors.New("backend must be native or docker")
	}
	if cfg.EngineRoot == "" {
		cfg.EngineRoot = filepath.Join(cfg.Dir, "engines")
	}
	if err := osutil.EnsurePrivateDir(cfg.Dir); err != nil {
		return nil, err
	}
	store := cfg.Store
	if store == nil {
		var err error
		store, err = sqlstore.OpenNodeStore(cfg.Dir)
		if err != nil {
			return nil, err
		}
	}
	heartbeatInterval := time.Duration(noderuntime.DefaultHeartbeatIntervalSeconds) * time.Second
	defaultsJSON, defaultsErr := store.GetSetting("browser_defaults_json")
	if defaultsErr == nil {
		heartbeatInterval = time.Duration(noderuntime.ParseBrowserDefaults(defaultsJSON).HeartbeatIntervalSeconds) * time.Second
	}
	if defaultsErr != nil && !errors.Is(defaultsErr, sql.ErrNoRows) {
		store.Close()
		return nil, defaultsErr
	}
	signer, err := loadSigner(filepath.Join(cfg.Dir, "signer.json"))
	if err != nil {
		store.Close()
		return nil, err
	}
	passphrase := cfg.RecoveryPassphrase
	if passphrase == "" {
		passphrase, err = randomHex(20)
		if err != nil {
			store.Close()
			return nil, err
		}
	}
	vault, encKeyID, err := loadVault(filepath.Join(cfg.Dir, "vault_key.json"), passphrase)
	if err != nil {
		store.Close()
		return nil, err
	}
	adminPassword, err := store.GetSetting("admin_password_hash")
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		store.Close()
		return nil, err
	}
	initialPassword := ""
	if errors.Is(err, sql.ErrNoRows) {
		adminPassword = cfg.AdminPassword
		if adminPassword == "" {
			adminPassword, err = randomPassword()
			if err != nil {
				store.Close()
				return nil, err
			}
			initialPassword = adminPassword
		}
		hashed, hashErr := hashPassword(adminPassword)
		if hashErr != nil {
			store.Close()
			return nil, hashErr
		}
		if err := store.SetSetting("admin_password_hash", hashed); err != nil {
			store.Close()
			return nil, err
		}
	}
	backend := cfg.RuntimeBackend
	if backend == nil {
		backend, err = newRuntimeBackend(cfg)
		if err != nil {
			store.Close()
			return nil, err
		}
	}
	cfg.RuntimeBackend = backend
	var remote backupsink.Sink
	remote, err = configuredSink(store, cfg.Dir)
	if err != nil {
		store.Close()
		return nil, err
	}
	display, err := displayauth.New(displayauth.Config{AllowedOrigin: cfg.PanelOrigin})
	if err != nil {
		store.Close()
		return nil, err
	}
	centerVaultPublicKey := []byte(nil)
	enrollmentJSON, enrollmentErr := store.GetSetting("enrollment_json")
	if enrollmentErr == nil {
		var enrollment centerEnrollment
		if err := json.Unmarshal([]byte(enrollmentJSON), &enrollment); err != nil {
			store.Close()
			return nil, err
		}
		if enrollment.CenterVaultPub != "" {
			centerVaultPublicKey, err = hex.DecodeString(enrollment.CenterVaultPub)
			if err != nil || len(centerVaultPublicKey) != 32 {
				store.Close()
				return nil, errors.New("invalid center vault public key in enrollment")
			}
		}
	}
	if enrollmentErr != nil && !errors.Is(enrollmentErr, sql.ErrNoRows) {
		store.Close()
		return nil, enrollmentErr
	}
	publicVaultKey := capsule.VaultKeyPair{PublicKey: append([]byte(nil), vault.PublicKey...), CenterPublicKey: centerVaultPublicKey, PassSlot: vault.PassSlot}
	publicVault := publicVaultKey.PublicOnly()
	manager, err := noderuntime.NewManager(noderuntime.ManagerConfig{
		Signer: signer, VaultPub: publicVault, EncKeyID: encKeyID, Store: store, RemoteSink: remote,
		Backend: backend, EngineRoot: cfg.EngineRoot, ProfileRoot: filepath.Join(cfg.Dir, "profiles"),
		RuntimeRoot: filepath.Join(cfg.Dir, "runtime"), CapsulesDir: filepath.Join(cfg.Dir, "capsules"),
		Plugins: cfg.Plugins, OnExit: display.RemoveBackend,
	})
	if err != nil {
		store.Close()
		return nil, err
	}
	parsedOrigin, err := url.Parse(cfg.PanelOrigin)
	if err != nil {
		manager.Close()
		store.Close()
		return nil, err
	}
	syncCtx, syncCancel := context.WithCancel(context.Background())
	server := &Server{cfg: cfg, store: store, manager: manager, vaultKey: vault, encKeyID: encKeyID, signer: signer,
		display: display, secureCookie: strings.EqualFold(parsedOrigin.Scheme, "https"), sessions: make(map[string]string),
		stopSync: make(chan struct{}), syncCtx: syncCtx, syncCancel: syncCancel,
		lastSentSnapshots: make(map[string][32]byte), centerSyncNotify: make(chan struct{}, 1),
		heartbeatIntervalChanged: make(chan struct{}, 1), heartbeatInterval: heartbeatInterval,
		collabStates: make(map[string]noderuntime.CollabState), collabNotify: make(map[string]chan struct{}),
		tunnelConns: make(map[*registeredTunnelConn]struct{}), tunnelServers: make(map[*http.Server]struct{}),
		usedDirectTickets: make(map[string]int64), directCredMeta: make(map[string]directViewerCred),
		idleCheckInterval: cfg.IdleCheckInterval}
	if server.idleCheckInterval <= 0 {
		server.idleCheckInterval = 15 * time.Second
	}
	tunnelMCPToken, err := randomHex(32)
	if err != nil {
		syncCancel()
		manager.Close()
		store.Close()
		return nil, err
	}
	server.tunnelMCPToken = tunnelMCPToken
	server.engineInstaller = engines.NewInstaller(cfg.EngineRoot, func(ctx context.Context, req engines.InstallRequest, installDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := store.SaveEngine(sqlstore.EngineRecord{Engine: req.Engine, Version: req.Version, GOOS: req.GOOS,
			GOARCH: req.GOARCH, InstallDir: installDir, InstalledAt: time.Now().Unix()}); err != nil {
			return err
		}
		server.notifyCenterSync()
		return nil
	})
	mcp, err := mcpserver.New(mcpserver.Config{PanelOrigin: cfg.PanelOrigin, ListenPort: cfg.ListenPort,
		Store: store, Tokens: nodeMCPTokenValidator{store: store, tunnelToken: tunnelMCPToken}, Targets: mcpTargets{server: server},
		Instances: mcpController{server: server}})
	if err != nil {
		syncCancel()
		manager.Close()
		store.Close()
		return nil, err
	}
	server.mcp = mcp
	server.initialPass = initialPassword
	server.startCenterSync()
	if dockerBackend, ok := backend.(*noderuntime.DockerBackend); ok {
		server.syncWG.Add(1)
		go func() {
			defer server.syncWG.Done()
			dockerBackend.PrepullImages(server.syncCtx)
		}()
	}
	server.syncWG.Add(1)
	go server.idleWatcher()
	return server, nil
}

func newRuntimeBackend(cfg Config) (noderuntime.RuntimeBackend, error) {
	if cfg.Backend == "docker" {
		workerImages := map[string]string{
			"xvnc":    strings.TrimSpace(os.Getenv("BP_DOCKER_WORKER_IMAGE_XVNC")),
			"selkies": strings.TrimSpace(os.Getenv("BP_DOCKER_WORKER_IMAGE_SELKIES")),
		}
		if workerImages["xvnc"] == "" && workerImages["selkies"] == "" {
			driver := strings.TrimSpace(os.Getenv("BP_DOCKER_DISPLAY_DRIVER"))
			if driver == "" {
				driver = "xvnc"
			}
			if driver != "xvnc" && driver != "selkies" {
				return nil, fmt.Errorf("invalid Docker display driver %q", driver)
			}
			workerImage := strings.TrimSpace(os.Getenv("BP_DOCKER_WORKER_IMAGE"))
			if workerImage == "" {
				workerImage = "bp-worker:v3-" + driver
			}
			workerImages[driver] = workerImage
		}
		relayImage := os.Getenv("BP_DOCKER_RELAY_IMAGE")
		if relayImage == "" {
			relayImage = "bp-relay:v3"
		}
		return noderuntime.NewDockerBackend(noderuntime.DockerBackendConfig{
			GuardRelayImage: relayImage, WorkerImages: workerImages,
			ContainerEngine:  noderuntime.NewDockerEngine(os.Getenv("BP_DOCKER_SOCKET")),
			ContainerDataDir: cfg.Dir, HostDataDir: strings.TrimSpace(os.Getenv("BP_HOST_DATA_DIR")),
		})
	}
	xvnc := noderuntime.CommandConfig{Executable: os.Getenv("BP_XVNC_LAUNCHER")}
	if xvnc.Executable == "" {
		xvnc.Executable = os.Getenv("BP_DISPLAY_LAUNCHER")
	}
	selkies := noderuntime.CommandConfig{Executable: os.Getenv("BP_SELKIES_LAUNCHER")}
	if xvnc.Executable == "" && selkies.Executable == "" {
		fallback := noderuntime.CommandConfig{Executable: "/bin/sh",
			Args: []string{"-c", "trap 'exit 0' INT TERM; while :; do sleep 1; done", "bp-display"}}
		if runtime.GOOS == "windows" {
			fallback = noderuntime.CommandConfig{Executable: os.Getenv("COMSPEC"), Args: []string{"/C", "ping", "-t", "127.0.0.1"}}
			if fallback.Executable == "" {
				fallback.Executable = "cmd.exe"
			}
		}
		xvnc, selkies = fallback, fallback
	}
	return noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{
		EngineRoot: cfg.EngineRoot, XvncCommand: xvnc, SelkiesCommand: selkies,
	})
}

func (s *Server) availableDisplayDrivers() []string {
	if backend, ok := s.cfg.RuntimeBackend.(interface{ AvailableDisplayDrivers() []string }); ok {
		return backend.AvailableDisplayDrivers()
	}
	return []string{}
}

func loadSigner(path string) (capsule.Signer, error) {
	var stored persistedSigner
	data, err := readIdentityFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &stored); err != nil {
			return capsule.Signer{}, err
		}
		return capsule.Signer{SigKeyID: stored.ID, PrivateKey: ed25519.PrivateKey(stored.PrivateKey)}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return capsule.Signer{}, err
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return capsule.Signer{}, err
	}
	id, err := randomHex(16)
	if err != nil {
		return capsule.Signer{}, err
	}
	data, err = json.Marshal(persistedSigner{ID: id, PrivateKey: privateKey})
	if err != nil {
		return capsule.Signer{}, err
	}
	if err := writeIdentityFile(path, data); err != nil {
		return capsule.Signer{}, err
	}
	return capsule.Signer{SigKeyID: id, PrivateKey: privateKey}, nil
}

func loadVault(path, passphrase string) (capsule.VaultKeyPair, string, error) {
	data, err := readIdentityFile(path)
	if err == nil {
		var stored persistedIdentity
		if err := json.Unmarshal(data, &stored); err != nil {
			return capsule.VaultKeyPair{}, "", err
		}
		return capsule.VaultKeyPair{PublicKey: stored.PublicKey, PrivateKey: stored.PrivateKey, PassSlot: stored.PassSlot}, stored.EncKeyID, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return capsule.VaultKeyPair{}, "", err
	}
	id, err := randomHex(16)
	if err != nil {
		return capsule.VaultKeyPair{}, "", err
	}
	vault, err := capsule.GenerateVaultKey(id, passphrase)
	if err != nil {
		return capsule.VaultKeyPair{}, "", err
	}
	data, err = json.Marshal(persistedIdentity{ID: id, PrivateKey: vault.PrivateKey, PublicKey: vault.PublicKey, EncKeyID: id, PassSlot: vault.PassSlot})
	if err != nil {
		return capsule.VaultKeyPair{}, "", err
	}
	if err := writeIdentityFile(path, data); err != nil {
		return capsule.VaultKeyPair{}, "", err
	}
	return vault, id, nil
}

func readIdentityFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return data, nil
}

func writeIdentityFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	return file.Close()
}

func (s *Server) InitialPassword() string { return s.initialPass }

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopSync)
	s.mu.Unlock()
	s.syncCancel()
	s.engineInstaller.Close()
	s.closeCenterTunnels()
	s.manager.Close()
	s.syncWG.Wait()
	s.syncClientMu.Lock()
	if s.syncClient != nil {
		s.syncClient.CloseIdleConnections()
		s.syncClient = nil
		s.syncClientKey = ""
	}
	s.syncClientMu.Unlock()
	clear(s.vaultKey.PrivateKey)
	clear(s.signer.PrivateKey)
	return s.store.Close()
}

func (s *Server) idleWatcher() {
	defer s.syncWG.Done()
	ticker := time.NewTicker(s.idleCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.syncCtx.Done():
			return
		case now := <-ticker.C:
			s.stopIdleBrowsers(now)
		}
	}
}

func (s *Server) stopIdleBrowsers(now time.Time) {
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		return
	}
	defaultsRaw, err := s.store.GetSetting("browser_defaults_json")
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return
	}
	defaults := noderuntime.ParseBrowserDefaults(defaultsRaw)
	if noderuntime.ValidateBrowserDefaults(defaults) != nil {
		return
	}
	for _, browser := range browsers {
		if browser.RunState != "running" || s.GetCollabState(browser.ID).Owner == "human" ||
			s.display.ActiveViewers(browser.ID) != 0 || s.store.HasActiveAutomationLease(browser.ID, now) {
			continue
		}
		policy := noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON)
		if noderuntime.ValidateBrowserPolicy(policy) != nil {
			continue
		}
		idleMode, idleMinutes := policy.IdleMode, policy.IdleMinutes
		if idleMode == "inherit" {
			idleMode, idleMinutes = defaults.GlobalIdleMode, defaults.GlobalIdleMinutes
		}
		if idleMode != "disconnected" || idleMinutes < 1 {
			continue
		}
		idleSince := s.manager.StartedAt(browser.ID)
		if disconnected := s.display.LastDisconnectedAt(browser.ID); disconnected.After(idleSince) {
			idleSince = disconnected
		}
		if idleSince.IsZero() || now.Sub(idleSince) < time.Duration(idleMinutes)*time.Minute {
			continue
		}
		ctx, cancel := context.WithTimeout(s.syncCtx, 5*time.Second)
		if err := s.manager.Stop(ctx, browser.ID); err == nil {
			s.notifyCenterSync()
		}
		cancel()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/assets/" || strings.HasPrefix(r.URL.Path, "/assets/") || r.URL.Path == "/favicon.ico" {
		uikit.ServeAsset(w, r)
		return
	}
	if r.URL.Path == "/mcp" {
		s.mcp.ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/view/handoff" {
		s.handleHandoff(w, r)
		return
	}
	if r.URL.Path == "/view/center-handoff" {
		s.handleCenterHandoff(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/view/") {
		s.handleViewer(w, r)
		return
	}
	if r.URL.Path == "/login" {
		if r.Method == http.MethodGet {
			s.renderLogin(w, "")
			return
		}
		if r.Method == http.MethodPost {
			s.login(w, r)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/capsules/import" && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
	}
	sessionID, csrf, ok := s.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if r.FormValue("csrf") != csrf {
			http.Error(w, "CSRF validation failed", http.StatusForbidden)
			return
		}
		s.routePost(w, r, sessionID)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.routeGet(w, r, csrf)
}

func (s *Server) session(r *http.Request) (string, string, bool) {
	cookie, err := r.Cookie("bp_node_session")
	if err != nil {
		return "", "", false
	}
	s.mu.Lock()
	csrf, ok := s.sessions[cookie.Value]
	s.mu.Unlock()
	return cookie.Value, csrf, ok
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !checkPassword(r.FormValue("password"), mustSetting(s.store, "admin_password_hash")) {
		s.renderLogin(w, "密码错误，请重试")
		return
	}
	sessionID, err := randomHex(32)
	if err != nil {
		http.Error(w, "session creation failed", http.StatusInternalServerError)
		return
	}
	csrf, err := randomHex(32)
	if err != nil {
		http.Error(w, "session creation failed", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	s.sessions[sessionID] = csrf
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "bp_node_session", Value: sessionID, Path: "/", HttpOnly: true, Secure: s.secureCookie, SameSite: http.SameSiteLaxMode})
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) renderLogin(w http.ResponseWriter, message string) {
	_ = uikit.RenderLogin(w, http.StatusOK, uikit.LoginView{
		RoleTitle: "自治节点工作台", PageTitle: "登录", Subtitle: "请输入节点管理员密码",
		ActionURL: "/login", ButtonLabel: "登录", Error: message,
		Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
	})
}

func (s *Server) routeGet(w http.ResponseWriter, r *http.Request, csrf string) {
	switch r.URL.Path {
	case "/":
		s.renderWorkbench(w, csrf)
	case "/presets":
		s.renderPresets(w, csrf)
	case "/engines":
		s.renderEngines(w, csrf)
	case "/settings":
		s.renderSettings(w, csrf, "")
	default:
		if strings.HasPrefix(r.URL.Path, "/browsers/") {
			s.handleBrowserGet(w, r, csrf)
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Server) routePost(w http.ResponseWriter, r *http.Request, sessionID string) {
	if r.URL.Path == "/logout" {
		s.mu.Lock()
		delete(s.sessions, sessionID)
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "bp_node_session", Value: "", Path: "/", HttpOnly: true, Secure: s.secureCookie, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/browsers" {
		s.createBrowser(w, r)
		return
	}
	if r.URL.Path == "/capsules/import" {
		s.importCapsule(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/browsers/") {
		s.handleBrowserPost(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/presets/") {
		s.handlePresetsPost(w, r)
		return
	}
	if r.URL.Path == "/engines" {
		s.saveEngine(w, r)
		return
	}
	if r.URL.Path == "/settings/backup" {
		s.saveBackup(w, r)
		return
	}
	if r.URL.Path == "/settings/backup/sqlite" {
		s.backupSQLite(w, r)
		return
	}
	if r.URL.Path == "/tokens" {
		s.mintToken(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/tokens/") && strings.HasSuffix(r.URL.Path, "/revoke") {
		s.revokeToken(w, r)
		return
	}
	if r.URL.Path == "/settings/appearance" {
		s.saveAppearance(w, r)
		return
	}
	if r.URL.Path == "/settings/password" {
		s.changePassword(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleHandoff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != s.cfg.PanelOrigin {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}
	handoff, err := s.display.ExchangeHandoff(r.URL.Query().Get("code"))
	if err != nil {
		http.Error(w, "handoff rejected", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, handoff.Cookie)
	next := r.URL.Query().Get("next")
	if strings.HasPrefix(next, "/view/") && !strings.HasPrefix(next, "//") {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleViewer(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/view/"), "/", 2)
	if len(parts) == 0 || parts[0] == "" || parts[0] == "handoff" {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 {
		http.Redirect(w, r, "/view/"+parts[0]+"/", http.StatusTemporaryRedirect)
		return
	}
	browserID := parts[0]
	subpath := ""
	if len(parts) > 1 {
		subpath = parts[1]
	}
	if strings.HasPrefix(subpath, "_bp/") {
		s.handleDirectViewerWidgetAPI(w, r, browserID, strings.TrimPrefix(subpath, "_bp/"))
		return
	}
	proxy := s.display.ProxyHandler(browserID)
	r.URL.Path = "/" + subpath
	isWS := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	if isWS || (subpath != "" && subpath != "index.html") {
		proxy.ServeHTTP(w, r)
		return
	}
	sessionID, ok := s.display.ValidateSession(r, browserID)
	if !ok {
		proxy.ServeHTTP(w, r)
		return
	}
	r.Header.Del("Accept-Encoding")
	r.Header.Del("If-None-Match")
	r.Header.Del("If-Modified-Since")
	recorder := newHTMLInjectRecorder()
	proxy.ServeHTTP(recorder, r)
	body := []byte(recorder.body.String())
	if recorder.status == http.StatusOK && strings.Contains(strings.ToLower(recorder.header.Get("Content-Type")), "text/html") {
		body = viewwidget.InjectHTML(body, s.directWidgetConfig(browserID, sessionID))
		recorder.header.Set("Content-Length", strconv.Itoa(len(body)))
		recorder.header.Del("Content-Encoding")
		recorder.header.Set("Cache-Control", "no-store")
	}
	for k, vals := range recorder.header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(recorder.status)
	_, _ = w.Write(body)
}

func (s *Server) directWidgetConfig(browserID, sessionID string) viewwidget.InjectConfig {
	cfg := viewwidget.InjectConfig{BrowserID: browserID, BrowserName: browserID}
	if browser, err := s.store.LoadBrowser(browserID); err == nil {
		if browser.Config.Name != "" {
			cfg.BrowserName = browser.Config.Name
		}
		cfg.SessionMode = noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON).SessionMode
	}
	s.directTicketMu.Lock()
	cred, ok := s.directCredMeta[sessionID]
	s.directTicketMu.Unlock()
	if ok && cred.ExpiresAt > time.Now().Unix() {
		cfg.CredOrigin = cred.CenterOrigin
		cfg.CredToken = cred.CredToken
	}
	return cfg
}

func (s *Server) handleDirectViewerWidgetAPI(w http.ResponseWriter, r *http.Request, browserID, endpoint string) {
	if _, ok := s.display.ValidateSession(r, browserID); !ok {
		http.Error(w, "viewer session required", http.StatusUnauthorized)
		return
	}
	if viewwidget.ServeJS(w, endpoint) {
		return
	}
	if r.Method == http.MethodPost {
		origins := r.Header.Values("Origin")
		if len(origins) > 0 && (len(origins) != 1 || origins[0] != s.cfg.PanelOrigin) {
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
	}
	switch endpoint {
	case "collab":
		if r.Method == http.MethodGet {
			writeNodeJSON(w, http.StatusOK, s.GetCollabState(browserID))
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action string `json:"action"`
			Reason string `json:"reason"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil || req.Action == "" {
			http.Error(w, "invalid collab action", http.StatusBadRequest)
			return
		}
		state, err := s.ApplyCollabAction(browserID, req.Action, req.Reason)
		if err != nil {
			http.Error(w, "collab action failed", http.StatusConflict)
			return
		}
		writeNodeJSON(w, http.StatusOK, state)
	case "round":
		if r.Method == http.MethodGet {
			st, err := s.manager.AccountRoundStatus(browserID)
			if err != nil {
				http.Error(w, "round status unavailable", http.StatusConflict)
				return
			}
			writeNodeJSON(w, http.StatusOK, st)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action     string `json:"action"`
			AccountKey string `json:"account_key"`
			RoundID    string `json:"round_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil {
			http.Error(w, "invalid round request", http.StatusBadRequest)
			return
		}
		if req.Action == "close" {
			st, err := s.manager.CloseAccountRound(r.Context(), browserID)
			if err != nil {
				http.Error(w, "round close failed", http.StatusConflict)
				return
			}
			writeNodeJSON(w, http.StatusOK, st)
			return
		}
		roundID := strings.TrimSpace(req.RoundID)
		if roundID == "" {
			roundID = "r-" + strconv.FormatInt(time.Now().Unix(), 10)
		}
		unlock := noderuntime.UnlockMaterial{}
		if browser, loadErr := s.store.LoadBrowser(browserID); loadErr == nil && browser.StateSeq > 0 {
			path := filepath.Join(s.cfg.Dir, "capsules", browserID, capsuleName(browser.StateSeq))
			if file, openErr := os.Open(path); openErr == nil {
				header, inspectErr := capsule.InspectHeader(file)
				file.Close()
				if inspectErr == nil {
					if dek, unwrapErr := capsule.UnwrapDEK(header, s.vaultKey.PrivateKey); unwrapErr == nil {
						unlock = noderuntime.UnlockMaterial{DEK: dek}
					}
				}
			}
		}
		st, err := s.manager.OpenAccountRound(r.Context(), browserID, roundID, strings.TrimSpace(req.AccountKey), unlock)
		if err != nil {
			http.Error(w, "round open failed", http.StatusConflict)
			return
		}
		if socketPath := s.manager.DisplaySocketPath(browserID); socketPath != "" {
			var masterToken string
			if token, readErr := os.ReadFile(filepath.Join(s.cfg.Dir, "runtime", browserID, "display", "master-token")); readErr == nil {
				masterToken = string(token)
			}
			var fingerprint noderuntime.FingerprintConfig
			if browser, loadErr := s.store.LoadBrowser(browserID); loadErr == nil {
				_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
			}
			s.display.SetBackend(browserID, displayauth.Backend{SocketPath: socketPath, MasterToken: masterToken, DPR: fingerprint.Display.DPR})
		}
		writeNodeJSON(w, http.StatusOK, st)
	case "scaling":
		s.centerScaling(w, r, browserID)
	case "ime":
		s.proxyDisplayInternal(w, r, browserID, "/_internal/ime", 1<<16)
	case "clipboard":
		s.proxyDisplayInternal(w, r, browserID, "/_internal/clipboard", 16<<20)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) centerScaling(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method == http.MethodGet {
		sc, err := s.display.GetScaling(browserID)
		if err != nil {
			http.Error(w, "display backend unavailable", http.StatusBadGateway)
			return
		}
		writeNodeJSON(w, http.StatusOK, sc)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Percent  int    `json:"percent"`
		Revision uint64 `json:"revision"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil {
		http.Error(w, "invalid scaling payload", http.StatusBadRequest)
		return
	}
	sc, err := s.display.SetScaling(browserID, req.Percent, req.Revision)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, displayauth.ErrScalingConflict) {
			status = http.StatusConflict
		}
		http.Error(w, err.Error(), status)
		return
	}
	s.applyDisplayScaling(browserID, sc.Percent)
	writeNodeJSON(w, http.StatusOK, sc)
}

func (s *Server) applyDisplayScaling(browserID string, percent int) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil || browser.Config.DisplayDriver != "xvnc" {
		return
	}
	socketPath := s.manager.DisplaySocketPath(browserID)
	if socketPath == "" {
		return
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	request, err := http.NewRequest(http.MethodPost, "http://bp-display/_internal/scaling", strings.NewReader(fmt.Sprintf(`{"percent":%d}`, percent)))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return
	}
	response.Body.Close()
}

func (s *Server) proxyDisplayInternal(w http.ResponseWriter, r *http.Request, browserID, internalPath string, maxBytes int64) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil || browser.Config.DisplayDriver != "xvnc" {
		http.Error(w, "display backend unavailable", http.StatusBadGateway)
		return
	}
	socketPath := s.manager.DisplaySocketPath(browserID)
	if socketPath == "" {
		http.Error(w, "display backend unavailable", http.StatusBadGateway)
		return
	}
	var body io.Reader
	if r.Method == http.MethodPost {
		raw, readErr := io.ReadAll(io.LimitReader(r.Body, maxBytes))
		if readErr != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		body = strings.NewReader(string(raw))
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://bp-display"+internalPath, body)
	if err != nil {
		http.Error(w, "display request failed", http.StatusInternalServerError)
		return
	}
	if r.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "display backend unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxBytes))
}

type htmlInjectRecorder struct {
	header http.Header
	status int
	body   strings.Builder
}

func newHTMLInjectRecorder() *htmlInjectRecorder {
	return &htmlInjectRecorder{header: make(http.Header), status: http.StatusOK}
}

func (r *htmlInjectRecorder) Header() http.Header { return r.header }
func (r *htmlInjectRecorder) WriteHeader(code int) {
	r.status = code
}
func (r *htmlInjectRecorder) Write(p []byte) (int, error) {
	return r.body.Write(p)
}

func (s *Server) renderWorkbench(w http.ResponseWriter, csrf string) {
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		http.Error(w, "browser list failed", http.StatusInternalServerError)
		return
	}
	templates, err := s.store.ListLocalTemplates()
	if err != nil {
		http.Error(w, "template list failed", http.StatusInternalServerError)
		return
	}
	proxies, err := s.store.ListLocalProxies()
	if err != nil {
		http.Error(w, "proxy list failed", http.StatusInternalServerError)
		return
	}
	view := WorkbenchView{CSRF: csrf, IsolationLabel: s.cfg.Backend, Regions: fptemplates.BuiltinRegions(), Displays: fptemplates.BuiltinDisplays()}
	for _, record := range templates {
		var fingerprint noderuntime.FingerprintConfig
		_ = json.Unmarshal([]byte(record.ConfigJSON), &fingerprint)
		view.CustomTemplates = append(view.CustomTemplates, PresetOption{ID: record.ID, Name: record.Name, Summary: fingerprint.Region.Name + " · " + fingerprint.Display.Name})
	}
	for _, record := range proxies {
		view.LocalProxies = append(view.LocalProxies, PresetOption{ID: record.ID, Name: record.Name, Summary: record.Server})
	}
	allTags := make(map[string]bool)
	runningCount := 0
	cachedCount := 0
	for _, browser := range browsers {
		row := s.browserRow(browser)
		view.Browsers = append(view.Browsers, row)
		if row.RunState == "running" {
			runningCount++
		}
		if row.CacheMode == "local_cached" {
			cachedCount++
		}
		for _, tag := range row.Tags {
			allTags[tag] = true
		}
	}
	for tag := range allTags {
		view.AllTags = append(view.AllTags, tag)
	}
	sort.Strings(view.AllTags)
	meta := s.pageMeta(csrf, "browsers", "浏览器工作台", "管理此节点上的浏览器实例、指纹配置与加密胶囊。", "/")
	meta.Stats = []uikit.StatCard{
		{Label: "本地浏览器", Value: strconv.Itoa(len(browsers)), Sub: "当前节点登记实例", Icon: "browser"},
		{Label: "运行中", Value: strconv.Itoa(runningCount), Sub: "活跃受保护进程", Icon: "play", Tone: "green"},
		{Label: "本地热缓存", Value: strconv.Itoa(cachedCount), Sub: "0ms 秒开就绪", Icon: "shield"},
		{Label: "运行后端", Value: s.cfg.Backend, Sub: "自治节点隔离引擎", Icon: "node"},
	}
	_ = RenderWorkbenchPage(w, http.StatusOK, meta, view)
}

func (s *Server) renderPresets(w http.ResponseWriter, csrf string) {
	templates, err := s.store.ListLocalTemplates()
	if err != nil {
		http.Error(w, "template list failed", http.StatusInternalServerError)
		return
	}
	proxies, err := s.store.ListLocalProxies()
	if err != nil {
		http.Error(w, "proxy list failed", http.StatusInternalServerError)
		return
	}
	view := PresetsView{CSRF: csrf, Regions: fptemplates.BuiltinRegions(), Displays: fptemplates.BuiltinDisplays()}
	for _, record := range templates {
		var fingerprint noderuntime.FingerprintConfig
		_ = json.Unmarshal([]byte(record.ConfigJSON), &fingerprint)
		view.Templates = append(view.Templates, LocalTemplateRow{ID: record.ID, Name: record.Name,
			Summary: fingerprint.Region.Name + " · " + fingerprint.Display.Name, UpdatedText: time.Unix(record.UpdatedAt, 0).Format(time.RFC3339)})
	}
	for _, record := range proxies {
		view.Proxies = append(view.Proxies, LocalProxyRow{ID: record.ID, Name: record.Name, Server: record.Server,
			Username: record.Username, UpdatedText: time.Unix(record.UpdatedAt, 0).Format(time.RFC3339)})
	}
	_ = RenderPresetsPage(w, http.StatusOK, s.pageMeta(csrf, "presets", "本地模板与代理", "仅保存在当前节点的模板与加密代理池。", "/presets"), view)
}

func (s *Server) renderEngines(w http.ResponseWriter, csrf string) {
	records, err := s.store.ListEngines()
	if err != nil {
		http.Error(w, "engine list failed", http.StatusInternalServerError)
		return
	}
	configJSON, _ := s.store.GetSetting("backup_config_json")
	var backup backupConfig
	_ = json.Unmarshal([]byte(configJSON), &backup)
	s3BucketField := backup.Bucket
	if backup.Region != "" && backup.Bucket != "" {
		s3BucketField = backup.Region + "/" + backup.Bucket
	}
	view := EnginesBackupView{CSRF: csrf, HostGOOS: runtime.GOOS, HostGOARCH: runtime.GOARCH,
		BackupKind: backup.Kind, LocalBackupDir: backup.LocalDir, S3Endpoint: backup.Endpoint, S3Region: backup.Region,
		S3Bucket: s3BucketField, S3Prefix: backup.Prefix, S3AccessKey: backup.AccessKey, EnrollHint: "bp-node enroll --dir " + s.cfg.Dir + " --center <url> --token <one-time-token>"}
	if _, err := s.store.LoadS3SecretKey(); err == nil {
		view.S3HasSecret = true
	}
	if enrollment, err := s.store.GetSetting("enrollment_json"); err == nil {
		var details struct {
			CenterURL string `json:"center_url"`
			NodeID    string `json:"node_id"`
		}
		_ = json.Unmarshal([]byte(enrollment), &details)
		view.Enrolled, view.CenterURL, view.NodeID = details.CenterURL != "", details.CenterURL, details.NodeID
	}
	for _, record := range records {
		view.Engines = append(view.Engines, EngineRow{Engine: record.Engine, Version: record.Version, GOOS: record.GOOS,
			GOARCH: record.GOARCH, InstallDir: record.InstallDir, InstalledText: time.Unix(record.InstalledAt, 0).Format(time.RFC3339)})
	}
	_ = RenderEnginesPage(w, http.StatusOK, s.pageMeta(csrf, "engines", "引擎与云备份", "登记运行引擎并配置加密胶囊备份目标。", "/engines"), view)
}

func (s *Server) renderSettings(w http.ResponseWriter, csrf, minted string) {
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		http.Error(w, "browser list failed", http.StatusInternalServerError)
		return
	}
	tokens, err := s.store.ListLocalTokens()
	if err != nil {
		http.Error(w, "token list failed", http.StatusInternalServerError)
		return
	}
	palette := settingOr(s.store, "palette", "ocean")
	theme := settingOr(s.store, "theme", "light")
	view := SettingsView{CSRF: csrf, Palette: palette, Theme: theme, MintedToken: minted, MCPEndpoint: strings.TrimRight(s.cfg.PanelOrigin, "/") + "/mcp"}
	view.MCPSnippet = `{"url":"` + view.MCPEndpoint + `","headers":{"Authorization":"Bearer bpnode1.<token>"}}`
	for _, browser := range browsers {
		view.Browsers = append(view.Browsers, PresetOption{ID: browser.ID, Name: browser.Config.Name, Summary: browser.Config.Engine})
	}
	for _, record := range tokens {
		scopes := ""
		_ = json.Unmarshal([]byte(record.Scopes), &scopes)
		var ids []string
		_ = json.Unmarshal([]byte(record.Scopes), &ids)
		if len(ids) > 0 {
			scopes = strings.Join(ids, ", ")
		}
		if scopes == "" {
			scopes = record.Scopes
		}
		short := record.TokenHash
		if len(short) > 12 {
			short = short[:12]
		}
		status, tone := "有效", "success"
		if record.RevokedAt.Valid {
			status, tone = "已吊销", "neutral"
		}
		view.Tokens = append(view.Tokens, TokenRow{TokenHash: record.TokenHash, TokenHashShort: short, ScopesText: scopes,
			StatusText: status, StatusTone: tone, Revoked: record.RevokedAt.Valid})
	}
	_ = RenderSettingsPage(w, http.StatusOK, s.pageMeta(csrf, "settings", "MCP 令牌与外观", "管理节点令牌、工作台外观与管理员凭据。", "/settings"), view)
}

func (s *Server) handleBrowserGet(w http.ResponseWriter, r *http.Request, csrf string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/browsers/"), "/")
	if len(parts) > 1 && parts[1] == "view" {
		browser, err := s.store.LoadBrowser(parts[0])
		if err != nil || browser.RunState != "running" {
			http.NotFound(w, r)
			return
		}
		code := s.display.IssueHandoff(parts[0], "node-admin", 30*time.Second)
		action := "/view/handoff?code=" + url.QueryEscape(code) + "&next=" + url.QueryEscape("/view/"+parts[0]+"/")
		_ = uikit.RenderHandoff(w, http.StatusOK, uikit.HandoffView{Label: browser.Config.Name, BrowserID: parts[0], NodeLabel: "自治节点",
			ModeBadge: browser.Config.DisplayDriver, ActionURL: action, Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light")})
		return
	}
	if len(parts) >= 2 && parts[1] == "capsules" {
		if len(parts) == 3 && parts[2] == "latest" {
			browser, err := s.store.LoadBrowser(parts[0])
			if err != nil || browser.StateSeq == 0 {
				http.NotFound(w, r)
				return
			}
			s.downloadCapsule(w, r, parts[0], browser.StateSeq)
			return
		}
		if len(parts) == 3 {
			seq, err := strconv.ParseUint(parts[2], 10, 64)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			s.downloadCapsule(w, r, parts[0], seq)
			return
		}
	}
	if len(parts) != 1 {
		http.NotFound(w, r)
		return
	}
	browser, err := s.store.LoadBrowser(parts[0])
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var fingerprint noderuntime.FingerprintConfig
	_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
	var resin struct {
		RoundID    string `json:"round_id"`
		AccountKey string `json:"account_key"`
	}
	_ = json.Unmarshal([]byte(browser.Config.ResinJSON), &resin)
	view := BrowserDetailView{CSRF: csrf, Browser: s.browserRow(browser), Timezone: fingerprint.Region.Timezone,
		Languages: strings.Join(fingerprint.Region.Languages, ", "), Resolution: fmt.Sprintf("%dx%d", fingerprint.Display.Width, fingerprint.Display.Height),
		HardwareSummary: fmt.Sprintf("%d 核 · %d GB", fingerprint.Persona.HWConcurrency, fingerprint.Persona.DeviceMemory),
		ActiveRoundID:   resin.RoundID, ActiveAccountKey: resin.AccountKey, SupportsWebStream: true,
		SupportsScaling: browser.RunState == "running" && browser.Config.DisplayDriver == "selkies", Regions: fptemplates.BuiltinRegions(), Displays: fptemplates.BuiltinDisplays()}
	proxies, err := s.store.ListLocalProxies()
	if err != nil {
		http.Error(w, "proxy list failed", http.StatusInternalServerError)
		return
	}
	for _, proxy := range proxies {
		view.LocalProxies = append(view.LocalProxies, PresetOption{ID: proxy.ID, Name: proxy.Name, Summary: proxy.Server})
	}
	capsules, err := s.store.ListCapsules(parts[0])
	if err != nil {
		http.Error(w, "capsule list failed", http.StatusInternalServerError)
		return
	}
	for _, record := range capsules {
		info, err := os.Stat(record.Path)
		if err != nil {
			continue
		}
		sha := record.SHA256
		if len(sha) > 12 {
			sha = sha[:12]
		}
		view.Capsules = append(view.Capsules, CapsuleRowView{StateSeq: record.StateSeq, FileName: filepath.Base(record.Path),
			SHA256Short: sha, SizeText: formatBytes(info.Size()), CreatedText: time.Unix(record.CreatedAt, 0).Format(time.RFC3339),
			CenterSynced: record.CenterSynced, S3Synced: record.S3Synced})
	}
	_ = RenderBrowserDetailPage(w, http.StatusOK, s.pageMeta(csrf, "browsers", browser.Config.Name, "浏览器实例详情与运行控制。", "/browsers/"+parts[0]), view)
}

func (s *Server) downloadCapsule(w http.ResponseWriter, r *http.Request, browserID string, seq uint64) {
	path := filepath.Join(s.cfg.Dir, "capsules", browserID, fmt.Sprintf("seq-%020d.bpbundle", seq))
	file, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	fileInfo, err := file.Stat()
	if err != nil {
		http.Error(w, "capsule metadata unavailable", http.StatusInternalServerError)
		return
	}
	browserName := ""
	if browser, loadErr := s.store.LoadBrowser(browserID); loadErr == nil {
		browserName = browser.Config.Name
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", capsule.DownloadDisposition(browserName, browserID, seq, fileInfo.ModTime()))
	_, _ = io.Copy(w, file)
}

func formatBytes(size int64) string {
	if size < 1024 {
		return strconv.FormatInt(size, 10) + " B"
	}
	return fmt.Sprintf("%.1f KiB", float64(size)/1024)
}

func (s *Server) handleBrowserPost(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/browsers/"), "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	browserID, action := parts[0], parts[1]
	switch action {
	case "start":
		s.startBrowser(w, r, browserID)
	case "stop":
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := s.manager.Stop(ctx, browserID); err != nil {
			http.Error(w, "browser stop failed", http.StatusConflict)
			return
		}
		s.notifyCenterSync()
		http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
	case "config":
		s.updateConfig(w, r, browserID)
	case "round":
		if err := s.manager.SwitchRound(browserID, r.FormValue("round_id"), r.FormValue("account_key")); err != nil {
			http.Error(w, "round update failed", http.StatusConflict)
			return
		}
		s.notifyCenterSync()
		http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
	case "scaling":
		percent, _ := strconv.Atoi(r.FormValue("percent"))
		revision, _ := strconv.ParseUint(r.FormValue("expected_rev"), 10, 64)
		scaling, err := s.display.SetScaling(browserID, percent, revision)
		if err != nil {
			http.Error(w, "scaling update failed", http.StatusConflict)
			return
		}
		s.applyDisplayScaling(browserID, scaling.Percent)
		http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
	case "extract-template":
		s.extractTemplate(w, r, browserID)
	case "extract-proxy":
		s.extractProxy(w, r, browserID)
	case "delete":
		if err := s.store.DeleteBrowser(browserID); err != nil {
			http.Error(w, "browser cannot be deleted while active", http.StatusConflict)
			return
		}
		_ = os.RemoveAll(filepath.Join(s.cfg.Dir, "profiles", browserID))
		s.notifyCenterSync()
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) startBrowser(w http.ResponseWriter, r *http.Request, browserID string) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.startRuntime(ctx, browserID, r.FormValue("passphrase")); err != nil {
		http.Error(w, "browser start failed: "+err.Error(), http.StatusConflict)
		return
	}
	s.notifyCenterSync()
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) updateConfig(w http.ResponseWriter, r *http.Request, browserID string) {
	proxyCipher, err := s.browserProxy(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	err = s.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.Name = strings.TrimSpace(r.FormValue("name"))
		config.DisplayDriver = s.activationDisplayDriver(r.FormValue("display_driver"), "")
		if regionID := r.FormValue("region_id"); regionID != "" {
			region, ok := findRegion(regionID)
			if !ok {
				return errors.New("invalid region")
			}
			var fingerprint noderuntime.FingerprintConfig
			if err := json.Unmarshal([]byte(config.FingerprintJSON), &fingerprint); err != nil {
				return err
			}
			fingerprint.Region = region
			encoded, err := json.Marshal(fingerprint)
			if err != nil {
				return err
			}
			config.FingerprintJSON = string(encoded)
		}
		if displayID := r.FormValue("display_id"); displayID != "" {
			display, ok := findDisplay(displayID)
			if !ok {
				return errors.New("invalid display")
			}
			var fingerprint noderuntime.FingerprintConfig
			if err := json.Unmarshal([]byte(config.FingerprintJSON), &fingerprint); err != nil {
				return err
			}
			fingerprint.Display = display
			encoded, err := json.Marshal(fingerprint)
			if err != nil {
				return err
			}
			config.FingerprintJSON = string(encoded)
		}
		if r.FormValue("proxy_id") != "" || r.FormValue("custom_proxy_url") != "" {
			config.ProxyCipher = proxyCipher
		}
		config.CacheMode = r.FormValue("cache_mode")
		config.LeasePolicy = r.FormValue("lease_policy")
		tagsJSON, _ := json.Marshal(splitTags(r.FormValue("tags")))
		config.TagsJSON = string(tagsJSON)
		config.Notes = r.FormValue("notes")
		return nil
	})
	if err != nil {
		http.Error(w, "browser configuration update failed", http.StatusConflict)
		return
	}
	s.notifyCenterSync()
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) extractTemplate(w http.ResponseWriter, r *http.Request, browserID string) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	id, _ := randomHex(12)
	if err := s.store.SaveLocalTemplate(id, r.FormValue("template_name"), browser.Config.FingerprintJSON); err != nil {
		http.Error(w, "template save failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) extractProxy(w http.ResponseWriter, r *http.Request, browserID string) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil || len(browser.Config.ProxyCipher) == 0 {
		http.Error(w, "browser has no proxy to extract", http.StatusBadRequest)
		return
	}
	encoded, err := s.store.OpenSecret(browser.Config.ProxyCipher)
	if err != nil {
		http.Error(w, "proxy decryption failed", http.StatusInternalServerError)
		return
	}
	var proxy proxyConfig
	if err := json.Unmarshal([]byte(encoded), &proxy); err != nil {
		http.Error(w, "proxy config invalid", http.StatusInternalServerError)
		return
	}
	id, _ := randomHex(12)
	server := string(proxy.Mode) + "://" + proxy.UpstreamAddr
	if err := s.store.SaveLocalProxy(id, r.FormValue("proxy_name"), server, proxy.Username, proxy.Password); err != nil {
		http.Error(w, "proxy save failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) importCapsule(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "capsule upload is invalid or too large", http.StatusBadRequest)
		return
	}
	upload, _, err := r.FormFile("capsule")
	if err != nil {
		http.Error(w, "capsule file is required", http.StatusBadRequest)
		return
	}
	defer upload.Close()
	temporary, err := os.CreateTemp(s.cfg.Dir, ".import-*.bpbundle")
	if err != nil {
		http.Error(w, "capsule staging failed", http.StatusInternalServerError)
		return
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(temporary, hasher), upload); err != nil {
		temporary.Close()
		http.Error(w, "capsule upload failed", http.StatusBadRequest)
		return
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		http.Error(w, "capsule staging failed", http.StatusInternalServerError)
		return
	}
	if err := temporary.Close(); err != nil {
		http.Error(w, "capsule staging failed", http.StatusInternalServerError)
		return
	}
	file, err := os.Open(temporaryPath)
	if err != nil {
		http.Error(w, "capsule staging failed", http.StatusInternalServerError)
		return
	}
	header, err := capsule.InspectHeader(file)
	file.Close()
	if err != nil {
		http.Error(w, "capsule header is invalid", http.StatusBadRequest)
		return
	}
	profileDir := filepath.Join(s.cfg.Dir, "profiles", header.BrowserID)
	if err := osutil.EnsurePrivateDir(filepath.Dir(profileDir)); err != nil {
		http.Error(w, "profile directory unavailable", http.StatusInternalServerError)
		return
	}
	file, err = os.Open(temporaryPath)
	if err != nil {
		http.Error(w, "capsule staging failed", http.StatusInternalServerError)
		return
	}
	opened, err := s.openImportedCapsule(file, header, profileDir, r.FormValue("passphrase"))
	file.Close()
	if err != nil {
		_ = os.RemoveAll(profileDir)
		http.Error(w, "capsule could not be opened", http.StatusUnauthorized)
		return
	}
	manifest := opened.Manifest
	fingerprint := string(manifest.Fingerprint)
	if !json.Valid([]byte(fingerprint)) {
		fallbackFingerprint, _ := json.Marshal(noderuntime.FingerprintConfig{Seed: uint64(time.Now().UnixNano()), Region: fptemplates.BuiltinRegions()[0],
			Display: fptemplates.BuiltinDisplays()[0], OSPersona: "linux"})
		fingerprint = string(fallbackFingerprint)
	}
	resin := string(manifest.ResinState)
	if !json.Valid([]byte(resin)) {
		resin = `{"sequence":1,"active":true}`
	}
	policy := string(manifest.Policy)
	if !json.Valid([]byte(policy)) {
		policy = "{}"
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = manifest.Name
	}
	if name == "" {
		name = header.BrowserID
	}
	proxyCipher := []byte(nil)
	if manifest.Proxy != "" {
		var proxy proxyConfig
		if json.Unmarshal([]byte(manifest.Proxy), &proxy) == nil && proxy.Mode != "" {
			proxyCipher, err = s.sealProxy(proxy)
			if err != nil {
				http.Error(w, "proxy import failed", http.StatusInternalServerError)
				return
			}
		}
	}
	var policyFields struct {
		CacheMode   string `json:"cache_mode"`
		LeasePolicy string `json:"lease_policy"`
	}
	_ = json.Unmarshal([]byte(policy), &policyFields)
	if policyFields.CacheMode != "ephemeral_cache" {
		policyFields.CacheMode = "local_cached"
	}
	if policyFields.LeasePolicy != "strict_lease" {
		policyFields.LeasePolicy = "offline_autonomous"
	}
	tagsJSON, _ := json.Marshal(manifest.Tags)
	browser := sqlstore.NodeBrowser{ID: header.BrowserID, OwnerEpoch: header.OwnerEpoch, StateSeq: header.StateSeq, RunState: "stopped",
		Config: sqlstore.BrowserConfig{Name: name, Engine: manifest.Engine, EngineVersion: manifest.EngineVersion,
			DisplayDriver: s.activationDisplayDriver("", ""), CacheMode: policyFields.CacheMode, LeasePolicy: policyFields.LeasePolicy,
			ProxyCipher: proxyCipher, FingerprintJSON: fingerprint, ResinJSON: resin, PolicyJSON: policy, TagsJSON: string(tagsJSON), Notes: manifest.Notes}}
	capsuleDir := filepath.Join(s.cfg.Dir, "capsules", header.BrowserID)
	if err := osutil.EnsurePrivateDir(capsuleDir); err != nil {
		http.Error(w, "capsule directory unavailable", http.StatusInternalServerError)
		return
	}
	destination := filepath.Join(capsuleDir, fmt.Sprintf("seq-%020d.bpbundle", header.StateSeq))
	if err := copyFile(temporaryPath, destination); err != nil {
		http.Error(w, "capsule save failed", http.StatusInternalServerError)
		return
	}
	browser.Config.Engine = manifest.Engine
	if err := s.store.UpsertImportedBrowser(browser); err != nil {
		os.Remove(destination)
		http.Error(w, "browser import failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.AddImportedCapsule(sqlstore.CapsuleRecord{BrowserID: header.BrowserID, StateSeq: header.StateSeq,
		Path: destination, SHA256: hex.EncodeToString(hasher.Sum(nil)), CreatedAt: time.Now().Unix()}); err != nil {
		http.Error(w, "capsule index failed", http.StatusInternalServerError)
		return
	}
	s.notifyCenterSync()
	if browser.Config.CacheMode == "ephemeral_cache" {
		if err := os.RemoveAll(profileDir); err != nil {
			http.Error(w, "ephemeral profile cleanup failed", http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/browsers/"+header.BrowserID, http.StatusSeeOther)
}

func copyFile(sourcePath, destinationPath string) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	destination, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(destination, source); err != nil {
		destination.Close()
		return err
	}
	if err := destination.Sync(); err != nil {
		destination.Close()
		return err
	}
	return destination.Close()
}

func (s *Server) handlePresetsPost(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/presets/"), "/")
	if len(parts) == 1 && parts[0] == "templates" {
		fingerprint, err := templateFromForm(r)
		if err != nil {
			http.Error(w, "invalid fingerprint template", http.StatusBadRequest)
			return
		}
		encoded, _ := json.Marshal(fingerprint)
		id, _ := randomHex(12)
		if err := s.store.SaveLocalTemplate(id, r.FormValue("name"), string(encoded)); err != nil {
			http.Error(w, "template save failed", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/presets", http.StatusSeeOther)
		return
	}
	if len(parts) == 3 && parts[0] == "templates" && parts[2] == "delete" {
		_ = s.store.DeleteLocalTemplate(parts[1])
		http.Redirect(w, r, "/presets", http.StatusSeeOther)
		return
	}
	if len(parts) == 1 && parts[0] == "proxies" {
		server := strings.TrimSpace(r.FormValue("server"))
		parsed, err := url.Parse(server)
		if err != nil || parsed.Host == "" || parsed.Scheme != "socks5" && parsed.Scheme != "http" && parsed.Scheme != "https" {
			http.Error(w, "invalid proxy server URL", http.StatusBadRequest)
			return
		}
		id, _ := randomHex(12)
		if err := s.store.SaveLocalProxy(id, r.FormValue("name"), server, r.FormValue("username"), r.FormValue("password")); err != nil {
			http.Error(w, "proxy save failed", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/presets", http.StatusSeeOther)
		return
	}
	if len(parts) == 3 && parts[0] == "proxies" && parts[2] == "delete" {
		_ = s.store.DeleteLocalProxy(parts[1])
		http.Redirect(w, r, "/presets", http.StatusSeeOther)
		return
	}
	http.NotFound(w, r)
}

func templateFromForm(r *http.Request) (noderuntime.FingerprintConfig, error) {
	region, ok := findRegion(r.FormValue("region_id"))
	if !ok {
		return noderuntime.FingerprintConfig{}, errors.New("invalid region")
	}
	display, ok := findDisplay(r.FormValue("display_id"))
	if !ok {
		return noderuntime.FingerprintConfig{}, errors.New("invalid display")
	}
	seed, err := randomHex(8)
	if err != nil {
		return noderuntime.FingerprintConfig{}, err
	}
	seedValue, _ := strconv.ParseUint(seed, 16, 64)
	return noderuntime.FingerprintConfig{Seed: seedValue, Persona: fptemplates.DeriveRoundPersona("template", "chromix", "default", ""),
		Region: region, Display: display, OSPersona: r.FormValue("os_persona")}, nil
}

func (s *Server) saveEngine(w http.ResponseWriter, r *http.Request) {
	engine := r.FormValue("engine")
	version := strings.TrimSpace(r.FormValue("version"))
	platform := strings.Split(r.FormValue("platform"), "/")
	if engine != "chromix" && engine != "camoufox" || version == "" || len(platform) != 2 || platform[0] == "" || platform[1] == "" {
		http.Error(w, "invalid engine registration", http.StatusBadRequest)
		return
	}
	if err := s.store.SaveEngine(sqlstore.EngineRecord{Engine: engine, Version: version, GOOS: platform[0], GOARCH: platform[1],
		InstallDir: r.FormValue("install_dir"), InstalledAt: time.Now().Unix()}); err != nil {
		http.Error(w, "engine registration failed", http.StatusInternalServerError)
		return
	}
	s.notifyCenterSync()
	http.Redirect(w, r, "/engines", http.StatusSeeOther)
}

func (s *Server) saveBackup(w http.ResponseWriter, r *http.Request) {
	config := backupConfig{Kind: r.FormValue("kind"), LocalDir: r.FormValue("local_dir"), Endpoint: r.FormValue("s3_endpoint"),
		Bucket: r.FormValue("s3_bucket"), AccessKey: r.FormValue("s3_access_key")}
	config.Region, config.Bucket = "us-east-1", strings.TrimSpace(config.Bucket)
	if first, second, ok := strings.Cut(config.Bucket, "/"); ok {
		config.Region, config.Bucket = first, second
	}
	if err := s.updateBackupSettings(config, r.FormValue("s3_secret_key")); err != nil {
		http.Error(w, "backup settings save failed", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/engines", http.StatusSeeOther)
}

func (s *Server) backupSQLite(w http.ResponseWriter, r *http.Request) {
	if err := osutil.EnsurePrivateDir(filepath.Join(s.cfg.Dir, "backups")); err != nil {
		http.Error(w, "backup directory unavailable", http.StatusInternalServerError)
		return
	}
	name, err := randomHex(8)
	if err != nil {
		http.Error(w, "backup name generation failed", http.StatusInternalServerError)
		return
	}
	path := filepath.Join(s.cfg.Dir, "backups", "node-"+name+".db")
	if err := s.store.BackupVacuumInto(path); err != nil {
		http.Error(w, "SQLite backup failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="node-`+name+`.db"`)
	http.ServeFile(w, r, path)
}

func (s *Server) mintToken(w http.ResponseWriter, r *http.Request) {
	random, err := randomHex(32)
	if err != nil {
		http.Error(w, "token generation failed", http.StatusInternalServerError)
		return
	}
	token := "bpnode1." + random
	scope := r.FormValue("scope_browser_id")
	if scope == "" {
		scope = "*"
	}
	scopes, _ := json.Marshal([]string{scope})
	if err := s.store.SaveLocalToken(token, string(scopes)); err != nil {
		http.Error(w, "token save failed", http.StatusInternalServerError)
		return
	}
	_, csrf, _ := s.session(r)
	s.renderSettings(w, csrf, token)
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/tokens/"), "/")
	if len(parts) != 2 || parts[1] != "revoke" || len(parts[0]) < 1 || len(parts[0]) > 64 {
		http.NotFound(w, r)
		return
	}
	if _, err := hex.DecodeString(parts[0]); err != nil {
		http.Error(w, "invalid token prefix", http.StatusBadRequest)
		return
	}
	tokenID, err := s.store.RevokeLocalTokenByPrefix(parts[0], time.Now().Unix())
	if err != nil {
		http.Error(w, "token not found", http.StatusNotFound)
		return
	}
	_ = s.mcp.RevokeToken(tokenID)
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) saveAppearance(w http.ResponseWriter, r *http.Request) {
	palette := settingOr(s.store, "palette", "ocean")
	if r.FormValue("palette") != "" {
		palette = uikit.NormalizePalette(r.FormValue("palette"))
	}
	theme := settingOr(s.store, "theme", "light")
	if r.FormValue("theme") != "" {
		theme = uikit.NormalizeTheme(r.FormValue("theme"))
	}
	if r.FormValue("theme") == "toggle" {
		theme = uikit.ToggleTheme(settingOr(s.store, "theme", "light"))
	}
	if err := s.store.SetSetting("palette", palette); err != nil {
		http.Error(w, "appearance save failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.SetSetting("theme", theme); err != nil {
		http.Error(w, "appearance save failed", http.StatusInternalServerError)
		return
	}
	next := r.FormValue("return")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/settings"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("new_password")
	if len(password) < 8 {
		http.Error(w, "password must contain at least 8 characters", http.StatusBadRequest)
		return
	}
	recovery := r.FormValue("recovery_passphrase")
	if recovery != "" && len([]rune(recovery)) < 12 {
		http.Error(w, "recovery passphrase must contain at least 12 characters", http.StatusBadRequest)
		return
	}
	hashed, err := hashPassword(password)
	if err != nil {
		http.Error(w, "password update failed", http.StatusInternalServerError)
		return
	}
	if recovery != "" {
		if err := s.updateRecoveryPassphrase(recovery); err != nil {
			http.Error(w, "recovery passphrase update failed", http.StatusInternalServerError)
			return
		}
	}
	if err := s.store.SetSetting("admin_password_hash", hashed); err != nil {
		http.Error(w, "password update failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) updateRecoveryPassphrase(passphrase string) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	slot, err := capsule.RewrapVaultKey(s.encKeyID, s.vaultKey.PrivateKey, passphrase)
	if err != nil {
		return err
	}
	stored := persistedIdentity{ID: s.encKeyID, PrivateKey: s.vaultKey.PrivateKey, PublicKey: s.vaultKey.PublicKey, EncKeyID: s.encKeyID, PassSlot: slot}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	path := filepath.Join(s.cfg.Dir, "vault_key.json")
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
	if err := os.Rename(name, path); err != nil {
		return err
	}
	s.vaultKey.PassSlot = slot
	s.manager.SetVaultPassphraseSlot(slot)
	return nil
}

func (s *Server) startRuntime(ctx context.Context, browserID, passphrase string) error {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		return err
	}
	unlock := noderuntime.UnlockMaterial{Passphrase: passphrase}
	if browser.StateSeq > 0 {
		path := filepath.Join(s.cfg.Dir, "capsules", browserID, fmt.Sprintf("seq-%020d.bpbundle", browser.StateSeq))
		file, openErr := os.Open(path)
		if openErr == nil {
			header, inspectErr := capsule.InspectHeader(file)
			file.Close()
			if inspectErr == nil && header.EncKeyID == s.encKeyID {
				unlock.DEK, err = capsule.UnwrapDEK(header, s.vaultKey.PrivateKey)
				if err != nil {
					return err
				}
			}
		}
	}
	handle, err := s.manager.Start(ctx, browserID, unlock)
	if err != nil {
		return err
	}
	var masterToken string
	if token, err := os.ReadFile(filepath.Join(s.cfg.Dir, "runtime", browserID, "display", "master-token")); err == nil {
		masterToken = string(token)
	}
	var fingerprint noderuntime.FingerprintConfig
	_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
	s.display.SetBackend(browserID, displayauth.Backend{SocketPath: handle.DisplaySocketPath(), MasterToken: masterToken, DPR: fingerprint.Display.DPR})
	return nil
}

func (controller mcpController) List(context.Context) ([]mcpserver.BrowserInfo, error) {
	browsers, err := controller.server.store.ListBrowsers()
	if err != nil {
		return nil, err
	}
	result := make([]mcpserver.BrowserInfo, 0, len(browsers))
	for _, browser := range browsers {
		result = append(result, mcpserver.BrowserInfo{ID: browser.ID, State: browser.RunState, Running: browser.RunState == "running"})
	}
	return result, nil
}

func (controller mcpController) Start(ctx context.Context, browserID string) error {
	if err := controller.server.startRuntime(ctx, browserID, ""); err != nil {
		return err
	}
	if err := controller.server.markAutoStartedByAI(browserID); err != nil {
		return err
	}
	controller.server.notifyCenterSync()
	return nil
}

func (controller mcpController) Stop(ctx context.Context, browserID string) error {
	if err := controller.server.manager.Stop(ctx, browserID); err != nil {
		return err
	}
	controller.server.notifyCenterSync()
	return nil
}

func (controller mcpController) Status(ctx context.Context, browserID string) (mcpserver.BrowserInfo, error) {
	_ = ctx
	browser, err := controller.server.store.LoadBrowser(browserID)
	if err != nil {
		return mcpserver.BrowserInfo{}, err
	}
	return mcpserver.BrowserInfo{ID: browser.ID, State: browser.RunState, Running: browser.RunState == "running"}, nil
}

func (controller mcpController) SwitchProxyRound(_ context.Context, browserID, roundID string) error {
	if err := controller.server.manager.SwitchRound(browserID, roundID, ""); err != nil {
		return err
	}
	controller.server.notifyCenterSync()
	return nil
}

func (controller mcpController) CollabOwner(_ context.Context, browserID string) (string, error) {
	return controller.server.GetCollabState(browserID).Owner, nil
}

func (controller mcpController) CollabHandoff(_ context.Context, browserID, reason string) error {
	_, err := controller.server.ApplyCollabAction(browserID, "request_handoff", reason)
	return err
}

func (controller mcpController) WaitForHuman(ctx context.Context, browserID string, timeout time.Duration) error {
	return controller.server.WaitForHuman(ctx, browserID, timeout)
}

func (controller mcpController) EndOperation(ctx context.Context, browserID string, restoreState bool) error {
	return controller.server.EndCollabOperation(ctx, browserID, restoreState)
}

func (targets mcpTargets) Target(browserID string) (mcpserver.AutomationTarget, error) {
	if _, err := targets.server.store.LoadBrowser(browserID); err != nil {
		return nil, err
	}
	if display := targets.server.manager.DisplayEnv(browserID); display != "" {
		return noderuntime.NewX11Target(display), nil
	}
	return unavailableTarget{}, nil
}

func (unavailableTarget) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{Lifecycle: true}
}

func (unavailableTarget) Screenshot(context.Context) ([]byte, error) {
	return nil, errors.New("automation target unavailable")
}
func (unavailableTarget) Click(context.Context, int, int, string) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) Move(context.Context, int, int) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) Drag(context.Context, int, int, int, int, string) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) TypeText(context.Context, string) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) PressKey(context.Context, string) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) Scroll(context.Context, int, int, int, int) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) Navigate(context.Context, string) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) WaitStable(context.Context) error {
	return errors.New("automation target unavailable")
}
func (unavailableTarget) GetClipboard(context.Context) (string, error) {
	return "", errors.New("automation target unavailable")
}
func (unavailableTarget) SetClipboard(context.Context, string) error {
	return errors.New("automation target unavailable")
}

func (s *Server) browserRow(browser sqlstore.NodeBrowser) BrowserRowView {
	var fingerprint noderuntime.FingerprintConfig
	_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
	tags := []string{}
	_ = json.Unmarshal([]byte(browser.Config.TagsJSON), &tags)
	proxySummary := "直连"
	if len(browser.Config.ProxyCipher) > 0 {
		proxyRaw, err := s.store.OpenSecret(browser.Config.ProxyCipher)
		if err == nil {
			var proxy proxyConfig
			if json.Unmarshal([]byte(proxyRaw), &proxy) == nil {
				proxySummary = proxy.UpstreamAddr
			}
		}
	}
	engineLabel := browser.Config.Engine
	if browser.Config.Engine == "chromix" {
		engineLabel = "Chromix FP3"
	}
	if browser.Config.Engine == "camoufox" {
		engineLabel = "Camoufox"
	}
	cacheLabel := "本地热缓存"
	if browser.Config.CacheMode == "ephemeral_cache" {
		cacheLabel = "隐私即焚"
	}
	leaseLabel := "离线自治"
	if browser.Config.LeasePolicy == "strict_lease" {
		leaseLabel = "严格租约"
	}
	stateLabel, stateTone := "已停止", "neutral"
	if browser.RunState == "running" {
		stateLabel, stateTone = "运行中", "success"
	}
	if browser.RunState == "sealing_local" {
		stateLabel, stateTone = "本地封存中", "info"
	}
	if browser.Fenced {
		stateLabel, stateTone = "已围栏隔离", "danger"
	}
	tagsCSV := strings.Join(tags, ",")
	return BrowserRowView{ID: browser.ID, Name: browser.Config.Name, Engine: browser.Config.Engine, EngineLabel: engineLabel,
		EngineVersion: browser.Config.EngineVersion, DisplayDriver: browser.Config.DisplayDriver, DisplayLabel: browser.Config.DisplayDriver,
		RegionName: fingerprint.Region.Name, DisplayModeName: fingerprint.Display.Name, OSPersona: fingerprint.OSPersona,
		ProxySummary: proxySummary, CacheMode: browser.Config.CacheMode, CacheLabel: cacheLabel, LeasePolicy: browser.Config.LeasePolicy,
		LeaseLabel: leaseLabel, RunState: browser.RunState, StateLabel: stateLabel, StateTone: stateTone, Tags: tags,
		TagsCSV: tagsCSV, Notes: browser.Config.Notes, StateSeq: browser.StateSeq, OwnerEpoch: browser.OwnerEpoch,
		ConfigRev: browser.ConfigRev, Fenced: browser.Fenced, NeedsPassphrase: s.needsPassphrase(browser)}
}

func (s *Server) openImportedCapsule(file *os.File, header capsule.PublicHeader, profileDir, passphrase string) (capsule.OpenResult, error) {
	if header.EncKeyID != s.encKeyID {
		return capsule.OpenWithPassphrase(file, passphrase, profileDir, capsule.Limits{})
	}
	dek, err := capsule.UnwrapDEK(header, s.vaultKey.PrivateKey)
	if err != nil {
		return capsule.OpenResult{}, err
	}
	defer clear(dek)
	return capsule.OpenWithDEK(file, dek, profileDir, capsule.Limits{})
}

func (s *Server) needsPassphrase(browser sqlstore.NodeBrowser) bool {
	if browser.StateSeq == 0 {
		return false
	}
	if info, err := os.Stat(filepath.Join(s.cfg.Dir, "profiles", browser.ID)); err == nil && info.IsDir() {
		return false
	}
	path := filepath.Join(s.cfg.Dir, "capsules", browser.ID, fmt.Sprintf("seq-%020d.bpbundle", browser.StateSeq))
	file, err := os.Open(path)
	if err != nil {
		return true
	}
	defer file.Close()
	header, err := capsule.InspectHeader(file)
	return err != nil || header.EncKeyID != s.encKeyID
}

func (s *Server) pageMeta(csrf, nav, title, subtitle, refresh string) PageMeta {
	return PageMeta{Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
		ActiveNav: nav, PageTitle: title, Subtitle: subtitle, CSRF: csrf, RefreshURL: refresh, ModeBadge: s.cfg.Backend}
}

func settingOr(store *sqlstore.NodeStore, key, fallback string) string {
	value, err := store.GetSetting(key)
	if err != nil || value == "" {
		return fallback
	}
	return value
}

func mustSetting(store *sqlstore.NodeStore, key string) string {
	value, _ := store.GetSetting(key)
	return value
}

func (s *Server) createBrowser(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid browser form", http.StatusBadRequest)
		return
	}
	id, err := randomHex(12)
	if err != nil {
		http.Error(w, "browser ID generation failed", http.StatusInternalServerError)
		return
	}
	engine := r.FormValue("engine")
	if engine != "chromix" && engine != "camoufox" {
		http.Error(w, "unsupported engine", http.StatusBadRequest)
		return
	}
	region, ok := findRegion(r.FormValue("region_id"))
	if !ok {
		http.Error(w, "invalid region", http.StatusBadRequest)
		return
	}
	display, ok := findDisplay(r.FormValue("display_id"))
	if !ok {
		http.Error(w, "invalid display", http.StatusBadRequest)
		return
	}
	fingerprint := noderuntime.FingerprintConfig{Seed: deterministicSeed(id), Region: region, Display: display, OSPersona: r.FormValue("os_persona")}
	if templateID := r.FormValue("custom_template_id"); templateID != "" {
		record, err := s.store.GetLocalTemplate(templateID)
		if err != nil {
			http.Error(w, "template not found", http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal([]byte(record.ConfigJSON), &fingerprint); err != nil {
			http.Error(w, "invalid template config", http.StatusInternalServerError)
			return
		}
		fingerprint.Seed = deterministicSeed(id)
	}
	fingerprint.Persona = fptemplates.DeriveRoundPersona(id, engine, "round-1", "")
	if engine == "chromix" {
		fingerprint.Persona.FingerprintSeed = fingerprint.Seed
	}
	fingerprintJSON, err := json.Marshal(fingerprint)
	if err != nil {
		http.Error(w, "fingerprint serialization failed", http.StatusInternalServerError)
		return
	}
	proxyCipher, err := s.browserProxy(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tagsJSON, _ := json.Marshal(splitTags(r.FormValue("tags")))
	resinJSON, _ := json.Marshal(map[string]string{"round_id": "round-1", "account_key": ""})
	cacheMode := r.FormValue("cache_mode")
	if cacheMode != "ephemeral_cache" {
		cacheMode = "local_cached"
	}
	leasePolicy := r.FormValue("lease_policy")
	if leasePolicy != "strict_lease" {
		leasePolicy = "offline_autonomous"
	}
	policyJSON, _ := json.Marshal(map[string]string{"display_mode": display.Mode,
		"cache_mode": cacheMode, "lease_policy": leasePolicy})
	config := sqlstore.BrowserConfig{Name: strings.TrimSpace(r.FormValue("name")), Engine: engine,
		DisplayDriver: s.activationDisplayDriver(r.FormValue("display_driver"), ""),
		CacheMode:     cacheMode, LeasePolicy: leasePolicy, ProxyCipher: proxyCipher, FingerprintJSON: string(fingerprintJSON),
		ResinJSON: string(resinJSON), PolicyJSON: string(policyJSON), TagsJSON: string(tagsJSON), Notes: r.FormValue("notes")}
	if config.Name == "" {
		config.Name = id
	}
	if err := s.store.CreateBrowser(id, 1); err != nil {
		http.Error(w, "browser creation failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.UpdateBrowserConfig(id, func(current *sqlstore.BrowserConfig) error { *current = config; return nil }); err != nil {
		http.Error(w, "browser configuration failed", http.StatusInternalServerError)
		return
	}
	s.notifyCenterSync()
	http.Redirect(w, r, "/browsers/"+id, http.StatusSeeOther)
}

func (s *Server) browserProxy(r *http.Request) ([]byte, error) {
	if proxyID := r.FormValue("proxy_id"); proxyID != "" && proxyID != "__direct__" {
		record, password, err := s.store.GetLocalProxy(proxyID)
		if err != nil {
			return nil, errors.New("proxy not found")
		}
		return s.sealProxy(proxyConfig{Mode: proxyMode(record.Server), UpstreamAddr: proxyAddress(record.Server), Username: record.Username, Password: password})
	}
	if raw := strings.TrimSpace(r.FormValue("custom_proxy_url")); raw != "" {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			return nil, errors.New("invalid proxy URL")
		}
		username, password := "", ""
		if parsed.User != nil {
			username = parsed.User.Username()
			password, _ = parsed.User.Password()
		}
		return s.sealProxy(proxyConfig{Mode: proxyMode(raw), UpstreamAddr: parsed.Host, Username: username, Password: password})
	}
	return nil, nil
}

func (s *Server) sealProxy(proxy proxyConfig) ([]byte, error) {
	encoded, err := json.Marshal(proxy)
	if err != nil {
		return nil, err
	}
	return s.store.SealSecret(string(encoded))
}

func proxyMode(raw string) localrelay.Mode {
	if strings.HasPrefix(strings.ToLower(raw), "http://") || strings.HasPrefix(strings.ToLower(raw), "https://") {
		return localrelay.ModeHTTP
	}
	return localrelay.ModeSOCKS5
}

func proxyAddress(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return parsed.Host
}

func findRegion(id string) (fptemplates.RegionTemplate, bool) {
	for _, item := range fptemplates.BuiltinRegions() {
		if item.ID == id {
			return item, true
		}
	}
	return fptemplates.RegionTemplate{}, false
}

func findDisplay(id string) (fptemplates.DisplayTemplate, bool) {
	for _, item := range fptemplates.BuiltinDisplays() {
		if item.ID == id {
			return item, true
		}
	}
	return fptemplates.DisplayTemplate{}, false
}

func splitTags(value string) []string {
	seen := make(map[string]bool)
	var tags []string
	for _, value := range strings.Split(value, ",") {
		tag := strings.TrimSpace(value)
		if tag != "" && !seen[tag] {
			seen[tag] = true
			tags = append(tags, tag)
		}
	}
	return tags
}

func deterministicSeed(id string) uint64 {
	sum := sha256.Sum256([]byte("browser-platform-v3-seed\x00" + id))
	seed := uint64(sum[0])<<56 | uint64(sum[1])<<48 | uint64(sum[2])<<40 | uint64(sum[3])<<32 |
		uint64(sum[4])<<24 | uint64(sum[5])<<16 | uint64(sum[6])<<8 | uint64(sum[7])
	if seed == 0 {
		return 1
	}
	return seed
}

func randomHex(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func randomPassword() (string, error) {
	value, err := randomHex(8)
	if err != nil {
		return "", err
	}
	return value[:16], nil
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 2, 32*1024, 2, 32)
	return "argon2id$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(hash), nil
}

func checkPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 3 || parts[0] != "argon2id" {
		return false
	}
	salt, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	wanted, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, 2, 32*1024, 2, uint32(len(wanted)))
	return subtle.ConstantTimeCompare(actual, wanted) == 1
}

func configuredSink(store *sqlstore.NodeStore, dir string) (backupsink.Sink, error) {
	configJSON, err := store.GetSetting("backup_config_json")
	if errors.Is(err, sql.ErrNoRows) || configJSON == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var config backupConfig
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return nil, err
	}
	var secret string
	if config.Kind == "s3" {
		secret, err = store.LoadS3SecretKey()
		if err != nil {
			return nil, err
		}
	}
	return config.sink(secret)
}

func (s *Server) updateBackupSettings(config backupConfig, secret string) error {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	resolved := secret
	if config.Kind == "s3" && resolved == "" {
		var err error
		resolved, err = s.store.LoadS3SecretKey()
		if err != nil {
			return err
		}
	}
	sink, err := config.sink(resolved)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return err
	}
	if err := s.store.SaveBackupSettings("backup_config_json", string(encoded), secret); err != nil {
		return err
	}
	s.manager.SetRemoteSink(sink)
	return nil
}

type backupConfig struct {
	Kind      string `json:"kind"`
	LocalDir  string `json:"local_dir"`
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
	AccessKey string `json:"access_key"`
}

func (config backupConfig) sink(secret string) (backupsink.Sink, error) {
	if config.Kind == "local" && config.LocalDir != "" {
		return backupsink.NewLocalSink(config.LocalDir), nil
	}
	if config.Kind != "s3" {
		return nil, nil
	}
	return backupsink.NewS3Sink(backupsink.S3Config{Endpoint: config.Endpoint, Bucket: config.Bucket, Region: config.Region,
		AccessKey: config.AccessKey, SecretKey: secret, Prefix: config.Prefix})
}
