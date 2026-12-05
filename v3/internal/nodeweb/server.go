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
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/displayauth"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/mcpserver"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/nodetls"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/viewwidget"
)

type Config struct {
	Dir                     string
	PanelOrigin             string
	ListenPort              string
	TLSListen               string
	ACMEHTTPClient          *http.Client
	ACMEPropagationDelay    time.Duration
	Backend                 string
	RecoveryPassphrase      string
	EngineRoot              string
	RuntimeBackend          noderuntime.RuntimeBackend
	Store                   *sqlstore.NodeStore
	Plugins                 map[string]engines.Plugin
	IdleCheckInterval       time.Duration
	AIIdleTTL               time.Duration
	OnSelfRestart           func(string)
	SelfUpdateExecutable    string
	SelfUpdateContainerized *bool
	SelfUpdateRestartDelay  time.Duration
}

type Server struct {
	cfg                      Config
	errLog                   *log.Logger
	defaultOrigin            string
	store                    *sqlstore.NodeStore
	manager                  *noderuntime.Manager
	sessions                 *noderuntime.SessionManager
	vaultKey                 capsule.VaultKeyPair
	encKeyID                 string
	signer                   capsule.Signer
	display                  *displayauth.Service
	mcp                      *mcpserver.Server
	tunnelMCPToken           string
	mu                       sync.Mutex
	collabMu                 sync.Mutex
	collabStates             map[string]noderuntime.CollabState
	collabNotify             map[string]chan struct{}
	aiIdleTTL                time.Duration
	lastAIActivity           map[string]time.Time
	lastAIPersist            map[string]time.Time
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
	directOriginMu           sync.Mutex
	tunnelConns              map[*registeredTunnelConn]struct{}
	tunnelServers            map[*http.Server]struct{}
	directTicketMu           sync.Mutex
	usedDirectTickets        map[string]int64
	directCredMeta           map[string]directViewerCred
	idleCheckInterval        time.Duration
	engineInstaller          *engines.Installer
	updater                  *selfupdate.Updater
	tlsManager               *nodetls.Manager
	jump                     *proxyJumpManager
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
type unavailableTarget struct {
	reason string
}

type nodeMCPTokenValidator struct {
	tunnelToken string
}

func (v nodeMCPTokenValidator) ValidateBearer(token string) (mcpserver.TokenClaims, error) {
	if v.tunnelToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(v.tunnelToken)) == 1 {
		return mcpserver.TokenClaims{ID: "center-tunnel", Scopes: []string{"*"}}, nil
	}
	return mcpserver.TokenClaims{}, errors.New("tunnel token rejected")
}

func New(cfg Config) (*Server, error) {
	if cfg.Dir == "" {
		cfg.Dir = "./bp-node-data"
	}
	if cfg.PanelOrigin == "" {
		cfg.PanelOrigin = "http://127.0.0.1:17980"
	}
	originURL, originErr := url.Parse(cfg.PanelOrigin)
	if originErr != nil || (!strings.EqualFold(originURL.Scheme, "http") && !strings.EqualFold(originURL.Scheme, "https")) ||
		originURL.Host == "" || originURL.Hostname() == "" || originURL.User != nil || originURL.Opaque != "" ||
		originURL.Path != "" || originURL.RawPath != "" || originURL.RawQuery != "" || originURL.ForceQuery ||
		originURL.Fragment != "" || strings.Contains(cfg.PanelOrigin, "#") {
		return nil, errors.New("invalid node origin")
	}
	if cfg.ListenPort == "" {
		cfg.ListenPort = originURL.Port()
	}
	if cfg.Backend == "" {
		cfg.Backend = "native"
	}
	if cfg.AIIdleTTL == 0 {
		cfg.AIIdleTTL = defaultAIIdleTTL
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
	backend := cfg.RuntimeBackend
	if backend == nil {
		backend, err = newRuntimeBackend(cfg)
		if err != nil {
			store.Close()
			return nil, err
		}
	}
	cfg.RuntimeBackend = backend
	remote, remoteKeepCount, err := configuredSink(store)
	if err != nil {
		store.Close()
		return nil, err
	}
	display, err := displayauth.New(displayauth.Config{AllowedOrigin: cfg.PanelOrigin})
	if err != nil {
		store.Close()
		return nil, err
	}
	directOrigin, directOriginErr := store.GetSetting("direct_origin")
	if directOriginErr == nil && directOrigin != "" {
		_ = display.SetAllowedOrigin(directOrigin)
	}
	if directOriginErr != nil && !errors.Is(directOriginErr, sql.ErrNoRows) {
		store.Close()
		return nil, directOriginErr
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
		Signer: signer, VaultPub: publicVault, EncKeyID: encKeyID, Store: store, RemoteSink: remote, RemoteKeepCount: remoteKeepCount,
		Backend: backend, EngineRoot: cfg.EngineRoot, ProfileRoot: filepath.Join(cfg.Dir, "profiles"),
		RuntimeRoot: filepath.Join(cfg.Dir, "runtime"), CapsulesDir: filepath.Join(cfg.Dir, "capsules"),
		Plugins: cfg.Plugins, OnExit: display.RemoveBackend, HostOS: runtime.GOOS,
	})
	if err != nil {
		store.Close()
		return nil, err
	}
	syncCtx, syncCancel := context.WithCancel(context.Background())
	server := &Server{cfg: cfg, errLog: osutil.NewRateLimitedErrorLog(os.Stderr, time.Minute, 256), defaultOrigin: cfg.PanelOrigin, store: store, manager: manager, vaultKey: vault, encKeyID: encKeyID, signer: signer,
		display: display, stopSync: make(chan struct{}), syncCtx: syncCtx, syncCancel: syncCancel,
		lastSentSnapshots: make(map[string][32]byte), centerSyncNotify: make(chan struct{}, 1),
		heartbeatIntervalChanged: make(chan struct{}, 1), heartbeatInterval: heartbeatInterval,
		collabStates: make(map[string]noderuntime.CollabState), collabNotify: make(map[string]chan struct{}),
		aiIdleTTL: cfg.AIIdleTTL, lastAIActivity: make(map[string]time.Time), lastAIPersist: make(map[string]time.Time),
		tunnelConns: make(map[*registeredTunnelConn]struct{}), tunnelServers: make(map[*http.Server]struct{}),
		usedDirectTickets: make(map[string]int64), directCredMeta: make(map[string]directViewerCred),
		idleCheckInterval: cfg.IdleCheckInterval,
		jump:              newProxyJumpManager(),
		updater: selfupdate.NewUpdater(selfupdate.UpdaterConfig{
			Component: "node", Backend: cfg.Backend, Executable: cfg.SelfUpdateExecutable,
			Containerized: cfg.SelfUpdateContainerized, RestartDelay: cfg.SelfUpdateRestartDelay, OnRestart: cfg.OnSelfRestart,
		}),
	}
	for _, browserID := range manager.RunningIDs() {
		server.registerDisplayBackend(browserID, manager.DisplaySocketPath(browserID))
	}
	sessions, err := noderuntime.NewSessionManager(noderuntime.SessionManagerConfig{
		RootDir: filepath.Join(cfg.Dir, "ephemeral"), EngineRoot: cfg.EngineRoot, Backend: backend,
		Plugins: cfg.Plugins, Display: display, OnSessionEnded: func(string) { server.notifyCenterSync() },
	})
	if err != nil {
		syncCancel()
		manager.Close()
		store.Close()
		return nil, err
	}
	server.sessions = sessions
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
		Store: store, Tokens: nodeMCPTokenValidator{tunnelToken: tunnelMCPToken}, Targets: mcpTargets{server: server},
		Instances: mcpController{server: server}})
	if err != nil {
		syncCancel()
		manager.Close()
		store.Close()
		return nil, err
	}
	server.mcp = mcp
	if cfg.TLSListen != "" {
		server.tlsManager, err = nodetls.NewManager(nodetls.Config{
			CacheDir: filepath.Join(cfg.Dir, "acme"), DNS01: centerDNS01Client{server: server},
			HTTPClient: cfg.ACMEHTTPClient, PropagationDelay: cfg.ACMEPropagationDelay,
			OnStatusChange: func(nodetls.Status) { server.notifyCenterSync() },
		})
		if err != nil {
			_ = server.Close()
			return nil, err
		}
		managedTLSJSON, settingErr := store.GetSetting("managed_tls_json")
		if settingErr == nil {
			var managedTLS ManagedTLSConfig
			if json.Unmarshal([]byte(managedTLSJSON), &managedTLS) == nil && strings.TrimSpace(managedTLS.Host) != "" {
				managedTLS = normalizeManagedTLSConfig(managedTLS)
				server.tlsManager.SetTarget(nodetls.Target{Host: managedTLS.Host, DirectoryURL: managedTLS.DirectoryURL, Email: managedTLS.Email})
			}
		}
		if settingErr != nil && !errors.Is(settingErr, sql.ErrNoRows) {
			_ = server.Close()
			return nil, settingErr
		}
		server.tlsManager.Start(server.syncCtx)
	}
	if allowJump, err := store.GetSetting("allow_proxy_jump"); err == nil && allowJump == "1" {
		server.jump.SetEnabled(true)
	}
	server.startCenterSync()
	if dockerBackend, ok := backend.(*noderuntime.DockerBackend); ok {
		dockerBackend.SetImageSyncNotifier(server.notifyCenterSync)
		server.syncWG.Add(1)
		go func() {
			defer server.syncWG.Done()
			dockerBackend.PrepullImages(server.syncCtx, buildinfo.Short())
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
	directEnabled := runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "linux" && os.Getenv("BP_DIRECT_DISPLAY") == "1"
	if xvnc.Executable == "" && selkies.Executable == "" && !directEnabled {
		fallback := noderuntime.CommandConfig{Executable: "/bin/sh",
			Args: []string{"-c", "trap 'exit 0' INT TERM; while :; do sleep 1; done", "bp-display"}}
		xvnc, selkies = fallback, fallback
	}
	return noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{
		EngineRoot: cfg.EngineRoot, XvncCommand: xvnc, SelkiesCommand: selkies,
		DirectEnabled: directEnabled,
	})
}

func (s *Server) availableDisplayDrivers() []string {
	if backend, ok := s.cfg.RuntimeBackend.(interface{ AvailableDisplayDrivers() []string }); ok {
		return backend.AvailableDisplayDrivers()
	}
	return []string{}
}

func (s *Server) registerDisplayBackend(browserID, socketPath string) {
	if socketPath == "" {
		return
	}
	var masterToken string
	if token, err := os.ReadFile(filepath.Join(s.cfg.Dir, "runtime", browserID, "display", "master-token")); err == nil {
		masterToken = string(token)
	}
	var fingerprint noderuntime.FingerprintConfig
	if browser, err := s.store.LoadBrowser(browserID); err == nil {
		_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
	}
	s.display.SetBackend(browserID, displayauth.Backend{SocketPath: socketPath, MasterToken: masterToken, DPR: fingerprint.Display.DPR})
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
	if s.sessions != nil {
		_ = s.sessions.Close()
	}
	if s.tlsManager != nil {
		s.tlsManager.Wait()
	}
	s.engineInstaller.Close()
	s.jump.Close()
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
		collab := s.GetCollabState(browser.ID)
		if browser.RunState != "running" || collab.Active || s.display.ActiveViewers(browser.ID) != 0 ||
			s.store.HasActiveAutomationLease(browser.ID, now) {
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
		if browser.Config.DisplayDriver == "direct" && idleMode == "disconnected" {
			continue
		}
		if idleMode != "disconnected" || idleMinutes < 1 {
			continue
		}
		idleSince := s.manager.StartedAt(browser.ID)
		if disconnected := s.display.LastDisconnectedAt(browser.ID); disconnected.After(idleSince) {
			idleSince = disconnected
		}
		if lastAIActivity := s.LastAIActivity(browser.ID); lastAIActivity.After(idleSince) {
			idleSince = lastAIActivity
		}
		if idleSince.IsZero() || now.Sub(idleSince) < time.Duration(idleMinutes)*time.Minute {
			continue
		}
		ctx, cancel := context.WithTimeout(s.syncCtx, 30*time.Second)
		if err := s.manager.Stop(ctx, browser.ID); err == nil {
			s.clearCollabOnStop(browser.ID)
			s.notifyCenterSync()
		}
		cancel()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleProxyJumpConnect(w, r)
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
	http.NotFound(w, r)
}

func (s *Server) handleViewer(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/view/"), "/", 2)
	if len(parts) == 0 || parts[0] == "" || parts[0] == "handoff" || parts[0] == "." || parts[0] == ".." {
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
		if r.Method == http.MethodGet && acceptsHTML(r.Header.Get("Accept")) {
			if centerOrigin := s.centerPanelOrigin(); centerOrigin != "" {
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, centerOrigin+"/view/"+url.PathEscape(browserID)+"/?direct=1", http.StatusSeeOther)
				return
			}
		}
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

func (s *Server) centerPanelOrigin() string {
	if origin, err := s.store.GetSetting("center_origin"); err == nil {
		if clean := normalizeHTTPOrigin(origin); clean != "" {
			return clean
		}
	}
	encoded, err := s.store.GetSetting("enrollment_json")
	if err != nil {
		return ""
	}
	var enrollment centerEnrollment
	if json.Unmarshal([]byte(encoded), &enrollment) != nil {
		return ""
	}
	return normalizeHTTPOrigin(enrollment.CenterURL)
}

func normalizeHTTPOrigin(raw string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || (!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) ||
		parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || strings.Contains(raw, "#") {
		return ""
	}
	return raw
}

func acceptsHTML(accept string) bool {
	return strings.Contains(strings.ToLower(accept), "text/html")
}

func (s *Server) handleDirectViewerWidgetAPI(w http.ResponseWriter, r *http.Request, browserID, endpoint string) {
	if r.Method == http.MethodPost {
		origins := r.Header.Values("Origin")
		if len(origins) > 0 && (len(origins) != 1 || origins[0] != s.display.AllowedOrigin()) {
			if _, ok := s.display.ValidateSession(r, browserID); !ok {
				http.Error(w, "viewer session required", http.StatusUnauthorized)
				return
			}
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
	}
	if _, ok := s.display.TouchSession(w, r, browserID); !ok {
		http.Error(w, "viewer session required", http.StatusUnauthorized)
		return
	}
	if viewwidget.ServeJS(w, endpoint) {
		return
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
		s.registerDisplayBackend(browserID, s.manager.DisplaySocketPath(browserID))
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
	return s.startRuntimeWithProxy(ctx, browserID, passphrase, nil)
}

func (s *Server) startRuntimeWithProxy(ctx context.Context, browserID, passphrase string, runtimeProxy *noderuntime.RuntimeProxyOverride) error {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		return err
	}
	unlock := noderuntime.UnlockMaterial{Passphrase: passphrase, RuntimeProxy: runtimeProxy}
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
	_, err = s.manager.Start(ctx, browserID, unlock)
	if err != nil {
		return err
	}
	s.registerDisplayBackend(browserID, s.manager.DisplaySocketPath(browserID))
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
	return nil
}

func (controller mcpController) Stop(ctx context.Context, browserID string) error {
	if err := controller.server.manager.Stop(ctx, browserID); err != nil {
		return err
	}
	controller.server.clearCollabOnStop(browserID)
	controller.server.notifyCenterSync()
	return nil
}

func (controller mcpController) MarkAIActive(_ context.Context, browserID string) error {
	_, err := controller.server.TouchAIOperation(browserID)
	return err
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
	browser, err := targets.server.store.LoadBrowser(browserID)
	if err != nil {
		return nil, err
	}
	if browser.Config.DisplayDriver == "direct" && noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON).DisableControlPort {
		return unavailableTarget{reason: "该实例已开启纯净人工模式（零调试端口），已禁用 MCP 自动化控制；如需使用请先在「运行策略」中关闭该开关并重启实例"}, nil
	}
	if display := targets.server.manager.DisplayEnv(browserID); display != "" {
		return noderuntime.NewX11Target(display), nil
	}
	socketPath := targets.server.manager.AutomationSocketPath(browserID)
	if socketPath != "" {
		if _, err := os.Stat(socketPath); err == nil {
			return noderuntime.NewSocketTarget(socketPath), nil
		}
	}
	if target, err := targets.server.manager.ProtocolTarget(context.Background(), browserID); err == nil {
		return target, nil
	}
	return unavailableTarget{}, nil
}

func (u unavailableTarget) err() error {
	if u.reason != "" {
		return errors.New(u.reason)
	}
	return errors.New("automation target unavailable")
}

func (unavailableTarget) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{Lifecycle: true}
}

func (u unavailableTarget) Screenshot(context.Context) ([]byte, error) {
	return nil, u.err()
}
func (u unavailableTarget) Click(context.Context, int, int, string) error {
	return u.err()
}
func (u unavailableTarget) Move(context.Context, int, int) error {
	return u.err()
}
func (u unavailableTarget) Drag(context.Context, int, int, int, int, string) error {
	return u.err()
}
func (u unavailableTarget) TypeText(context.Context, string) error {
	return u.err()
}
func (u unavailableTarget) PressKey(context.Context, string) error {
	return u.err()
}
func (u unavailableTarget) Scroll(context.Context, int, int, int, int) error {
	return u.err()
}
func (u unavailableTarget) Navigate(context.Context, string) error {
	return u.err()
}
func (u unavailableTarget) WaitStable(context.Context) error {
	return u.err()
}
func (u unavailableTarget) GetClipboard(context.Context) (string, error) {
	return "", u.err()
}
func (u unavailableTarget) SetClipboard(context.Context, string) error {
	return u.err()
}

func (s *Server) sealProxy(proxy proxyConfig) ([]byte, error) {
	encoded, err := json.Marshal(proxy)
	if err != nil {
		return nil, err
	}
	return s.store.SealSecret(string(encoded))
}

func proxyMode(raw string) localrelay.Mode {
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		return localrelay.ModeHTTPS
	}
	if strings.HasPrefix(strings.ToLower(raw), "http://") {
		return localrelay.ModeHTTP
	}
	return localrelay.ModeSOCKS5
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

func configuredSink(store *sqlstore.NodeStore) (backupsink.Sink, int, error) {
	configJSON, err := store.GetSetting("backup_config_json")
	if errors.Is(err, sql.ErrNoRows) || configJSON == "" {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var config backupConfig
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return nil, 0, err
	}
	var secret string
	if config.Kind == "s3" {
		secret, err = store.LoadS3SecretKey()
		if err != nil {
			return nil, 0, err
		}
	}
	sink, err := config.sink(secret)
	return sink, config.KeepCount, err
}

func (s *Server) updateBackupSettings(config backupConfig, secret string) error {
	if config.KeepCount < 0 || config.KeepCount > 30 {
		return errors.New("keep count must be between 0 and 30")
	}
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
	s.manager.SetRemoteBackup(sink, config.KeepCount)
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
	KeepCount int    `json:"keep_count,omitempty"`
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
