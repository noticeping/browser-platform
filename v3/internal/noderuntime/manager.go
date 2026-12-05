package noderuntime

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
)

type ManagerConfig struct {
	Signer          capsule.Signer
	VaultPub        capsule.VaultKeyPair
	EncKeyID        string
	Store           *sqlstore.NodeStore
	RemoteSink      backupsink.Sink
	RemoteKeepCount int
	Backend         RuntimeBackend
	EngineRoot      string
	ProfileRoot     string
	RuntimeRoot     string
	CapsulesDir     string
	HostStats       func(dir string) osutil.HostTelemetry
	LeaseTTL        time.Duration
	Plugins         map[string]engines.Plugin
	Displays        map[string]DisplayDriver
	OnExit          func(string)
	HostOS          string
}

type Manager struct {
	config  ManagerConfig
	mu      sync.Mutex
	keyMu   sync.RWMutex
	running map[string]*runningInstance
	wake    chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	errLog  *log.Logger
}

type runningInstance struct {
	profileDir          string
	roundProfileDir     string
	baselineSeq         uint64
	startedAt           time.Time
	userDataDir         string
	controlProtocol     string
	controlEndpointFile string
	controlEndpoint     *ControlEndpoint
	runtimeDir          string
	controlDir          string
	lock                *osutil.FileLock
	relay               *localrelay.Relay
	capturedSession     map[string][]byte
	handle              InstanceHandle
	timer               *time.Timer
	exited              chan struct{}
}

type FingerprintConfig struct {
	Seed      uint64                      `json:"seed"`
	Persona   fptemplates.Persona         `json:"persona"`
	Region    fptemplates.RegionTemplate  `json:"region"`
	Display   fptemplates.DisplayTemplate `json:"display"`
	OSPersona string                      `json:"os_persona"`
}

type resinState struct {
	Sequence   uint64 `json:"sequence"`
	Active     bool   `json:"active"`
	RoundID    string `json:"round_id"`
	AccountKey string `json:"account_key"`
}

type proxyConfig struct {
	Mode               localrelay.Mode `json:"mode"`
	UpstreamAddr       string          `json:"upstream_addr"`
	Username           string          `json:"username"`
	Password           string          `json:"password"`
	UsernameSuffixMode string          `json:"username_suffix_mode"`
	CAPEM              string          `json:"ca_pem"`
}

func NewManager(config ManagerConfig) (*Manager, error) {
	if config.Store == nil || config.Backend == nil || config.EncKeyID == "" || config.CapsulesDir == "" || config.ProfileRoot == "" || config.RuntimeRoot == "" {
		return nil, errors.New("manager requires store, backend, key ID, and storage directories")
	}
	if len(config.Signer.PrivateKey) == 0 || len(config.VaultPub.PublicKey) != 32 || len(config.VaultPub.PrivateKey) != 0 {
		return nil, errors.New("manager requires a signer and public-only vault key")
	}
	if config.LeaseTTL <= 0 {
		config.LeaseTTL = 180 * time.Second
	}
	if config.Plugins == nil {
		config.Plugins = map[string]engines.Plugin{"chromix": engines.ChromixPlugin{}, "camoufox": engines.CamoufoxPlugin{}}
	}
	if config.Displays == nil {
		config.Displays = map[string]DisplayDriver{"selkies": SelkiesDriver{}, "xvnc": XvncDriver{}, "direct": DirectDriver{}}
	}
	if config.Displays["direct"] == nil {
		config.Displays["direct"] = DirectDriver{}
	}
	if config.HostStats == nil {
		config.HostStats = osutil.HostStats
	}
	for _, path := range []string{config.CapsulesDir, config.ProfileRoot, config.RuntimeRoot} {
		if err := osutil.EnsurePrivateDir(path); err != nil {
			return nil, err
		}
	}
	config.VaultPub = capsule.VaultKeyPair{PublicKey: append([]byte(nil), config.VaultPub.PublicKey...), CenterPublicKey: append([]byte(nil), config.VaultPub.CenterPublicKey...), PassSlot: config.VaultPub.PassSlot}
	ctx, cancel := context.WithCancel(context.Background())
	manager := &Manager{config: config, running: make(map[string]*runningInstance), wake: make(chan struct{}, 1), ctx: ctx, cancel: cancel,
		errLog: osutil.NewRateLimitedErrorLog(os.Stderr, time.Minute, 256)}
	manager.reconcileStartup()
	go manager.uploadLoop()
	return manager, nil
}

func (m *Manager) hostOS() string {
	if m.config.HostOS != "" {
		return m.config.HostOS
	}
	return runtime.GOOS
}

func (m *Manager) reconcileStartup() {
	reattachCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	handles, _ := m.config.Backend.Reattach(reattachCtx)
	cancel()
	reattached := make(map[string]bool, len(handles))
	for _, handle := range handles {
		id := handle.ID()
		if id == "" {
			continue
		}
		browser, err := m.config.Store.LoadBrowser(id)
		if err != nil {
			continue
		}
		reattached[id] = true
		runtimeDir := filepath.Join(m.config.RuntimeRoot, id)
		entry := &runningInstance{
			profileDir: filepath.Join(m.config.ProfileRoot, id), baselineSeq: browser.StateSeq,
			startedAt: time.Now(), runtimeDir: runtimeDir, controlDir: filepath.Join(runtimeDir, "control"),
			handle: handle, exited: make(chan struct{}),
		}
		if browser.Config.DisplayDriver == "direct" {
			entry.userDataDir = filepath.Join(entry.profileDir, "engine-data")
			if !ParseBrowserPolicy(browser.Config.PolicyJSON).DisableControlPort {
				_, entry.controlProtocol, _ = engines.ResolveAutomationTarget(browser.Config.Engine, "")
				if entry.controlProtocol == "cdp" {
					entry.controlEndpointFile = "DevToolsActivePort"
				}
				if entry.controlProtocol == "bidi" {
					entry.controlEndpointFile = "WebDriverBiDiServer.json"
				}
			}
		}
		m.mu.Lock()
		m.running[id] = entry
		m.mu.Unlock()
		go m.watchExit(id, entry)
	}
	browsers, err := m.config.Store.ListBrowsers()
	if err != nil {
		return
	}
	for _, browser := range browsers {
		if reattached[browser.ID] {
			continue
		}
		if browser.RunState == "running" {
			_ = m.config.Store.AbortStart(browser.ID)
		}
		if browser.RunState == "sealing_local" {
			_ = m.config.Store.AbortLocalSeal(browser.ID)
		}
	}
}

func (m *Manager) SetRemoteSink(sink backupsink.Sink) {
	m.keyMu.Lock()
	m.config.RemoteSink = sink
	m.keyMu.Unlock()
	if sink != nil {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) SetRemoteBackup(sink backupsink.Sink, keepCount int) {
	m.keyMu.Lock()
	m.config.RemoteSink = sink
	m.config.RemoteKeepCount = keepCount
	m.keyMu.Unlock()
	if sink != nil {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) SetCenterPublicKey(publicKey []byte) {
	m.keyMu.Lock()
	m.config.VaultPub.CenterPublicKey = append([]byte(nil), publicKey...)
	m.keyMu.Unlock()
}

func (m *Manager) remoteBackup() (backupsink.Sink, int) {
	m.keyMu.RLock()
	sink, keepCount := m.config.RemoteSink, m.config.RemoteKeepCount
	m.keyMu.RUnlock()
	return sink, keepCount
}

func (m *Manager) Start(ctx context.Context, browserID string, unlock UnlockMaterial) (InstanceHandle, error) {
	if browserID == "" || browserID == "." || browserID == ".." || strings.ContainsAny(browserID, `/\\`) {
		return nil, errors.New("invalid browser ID")
	}
	if err := m.config.Store.MarkStart(browserID); err != nil {
		return nil, err
	}
	rollback := func(err error) (InstanceHandle, error) {
		_ = m.config.Store.AbortStart(browserID)
		return nil, err
	}
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return rollback(err)
	}
	if browser.Config.PolicyJSON != "" && !json.Valid([]byte(browser.Config.PolicyJSON)) {
		return rollback(errors.New("invalid browser policy JSON"))
	}
	profileDir := filepath.Join(m.config.ProfileRoot, browserID)
	runtimeDir := filepath.Join(m.config.RuntimeRoot, browserID)
	policy := ParseBrowserPolicy(browser.Config.PolicyJSON)
	if err := ValidateBrowserPolicy(policy); err != nil {
		return rollback(err)
	}
	if policy.SessionMode == "account_round" {
		if err := m.config.Store.DeleteSetting(pendingSessionPrefix + browserID); err != nil {
			return rollback(err)
		}
	}
	defaultsRaw, defaultsErr := m.config.Store.GetSetting("browser_defaults_json")
	if defaultsErr != nil && !errors.Is(defaultsErr, sql.ErrNoRows) {
		return rollback(defaultsErr)
	}
	if defaultsRaw != "" && !json.Valid([]byte(defaultsRaw)) {
		return rollback(errors.New("invalid browser defaults JSON"))
	}
	defaults := ParseBrowserDefaults(defaultsRaw)
	if err := ValidateBrowserDefaults(defaults); err != nil {
		return rollback(err)
	}
	if err := osutil.EnsurePrivateDir(m.config.ProfileRoot); err != nil {
		return rollback(err)
	}
	if err := m.checkStartResources(defaults); err != nil {
		return rollback(err)
	}
	controlDir := filepath.Join(runtimeDir, "control")
	relayConfigPath := filepath.Join(controlDir, "relay-config.json")
	if err := osutil.EnsurePrivateDir(runtimeDir); err != nil {
		return rollback(err)
	}
	if err := osutil.EnsurePrivateDir(controlDir); err != nil {
		return rollback(err)
	}
	lock, err := osutil.LockFile(filepath.Join(runtimeDir, "instance.lock"))
	if err != nil {
		return rollback(err)
	}
	locked := true
	var relay *localrelay.Relay
	var roundProfileDir string
	rollbackResources := func(err error) (InstanceHandle, error) {
		if relay != nil {
			_ = relay.Close()
		}
		_ = os.Remove(relayConfigPath)
		if locked {
			_ = lock.Unlock()
		}
		if roundProfileDir != "" {
			_ = os.RemoveAll(roundProfileDir)
		}
		return rollback(err)
	}
	if err := m.restoreProfile(browser, profileDir, unlock); err != nil {
		return rollbackResources(err)
	}
	launchProfileDir := profileDir
	if policy.SessionMode == "account_round" {
		roundProfileDir = filepath.Join(runtimeDir, "round-profile")
		if err := os.RemoveAll(roundProfileDir); err != nil {
			return rollbackResources(err)
		}
		if err := osutil.EnsurePrivateDir(roundProfileDir); err != nil {
			return rollbackResources(err)
		}
		launchProfileDir = roundProfileDir
	}
	var pendingFiles map[string][]byte
	if roundProfileDir == "" {
		pendingFiles, err = m.pendingSessionFiles(browserID)
		if err != nil {
			return rollbackResources(err)
		}
	}
	if err := cleanStaleProfileLocks(launchProfileDir); err != nil {
		return rollbackResources(err)
	}
	resin, err := parseResin(browser.Config.ResinJSON)
	if err != nil {
		return rollbackResources(err)
	}
	activeResin := resin
	activeResin.Active = true
	encodedActiveResin, err := json.Marshal(activeResin)
	if err != nil {
		return rollbackResources(err)
	}
	activeResinJSON := string(encodedActiveResin)
	if err := writeControlState(controlDir, activeResinJSON, time.Time{}); err != nil {
		return rollbackResources(err)
	}
	launchConfig, err := parseFingerprint(browser.Config.FingerprintJSON)
	if err != nil {
		return rollbackResources(err)
	}
	plugin := m.config.Plugins[browser.Config.Engine]
	if plugin == nil {
		return rollbackResources(fmt.Errorf("unsupported engine %q", browser.Config.Engine))
	}
	driver := m.config.Displays[browser.Config.DisplayDriver]
	if driver == nil {
		return rollbackResources(fmt.Errorf("unsupported display driver %q", browser.Config.DisplayDriver))
	}
	displayPlan, err := prepareDisplayPlanWithDrivers(browser.Config.DisplayDriver, filepath.Join(runtimeDir, "display"), launchConfig.Display, false, m.config.Displays)
	if err != nil {
		return rollbackResources(err)
	}
	isolationTier := m.config.Backend.IsolationTier()
	proxy := proxyConfig{Mode: localrelay.ModeDirect}
	if isolationTier == 1 || isolationTier == 2 {
		proxy, err = m.readProxy(browser.Config.ProxyCipher)
		if err != nil {
			return rollbackResources(err)
		}
		if unlock.RuntimeProxy != nil {
			proxy, err = parseRuntimeProxyOverride(*unlock.RuntimeProxy)
			if err != nil {
				return rollbackResources(err)
			}
		}
	}
	strictLease := browser.Config.LeasePolicy == "strict_lease"
	proxyAddr, preparedRelay, err := prepareSessionRelay(proxy, isolationTier, relayConfigPath, resin, strictLease, m.config.LeaseTTL)
	if err != nil {
		return rollbackResources(err)
	}
	relay = preparedRelay
	persona := launchConfig.Persona
	if policy.SessionMode == "account_round" {
		persona = fptemplates.DeriveRoundPersona(browserID, browser.Config.Engine, resin.RoundID, resin.AccountKey)
		if browser.Config.Engine == "chromix" {
			persona.FingerprintSeed = launchConfig.Seed
		}
	}
	if persona.Engine == "" {
		persona = fptemplates.DeriveRoundPersona(browserID, browser.Config.Engine, resin.RoundID, resin.AccountKey)
	}
	seed := launchConfig.Seed
	if seed == 0 {
		seed = persona.FingerprintSeed
	}
	if seed == 0 {
		seed = uint64(browser.StateSeq + 1)
	}
	userDataDir := filepath.Join(launchProfileDir, "engine-data")
	if err := osutil.EnsurePrivateDir(userDataDir); err != nil {
		return rollbackResources(err)
	}
	if m.config.Backend.IsolationTier() == 1 {
		userDataDir = "/profile/engine-data"
	}
	startURL := policy.StartURL
	if startURL == "" {
		startURL = defaults.DefaultStartURL
	}
	cacheLimitMiB := EffectiveCacheLimitMiB(policy, defaults)
	controlProtocol := ""
	if browser.Config.DisplayDriver == "direct" && policy.DisableControlPort && len(pendingFiles) > 0 {
		return rollbackResources(errors.New("该实例包含待导入的跨系统会话，请先关闭纯净人工模式完成首次启动导入后再重新开启"))
	}
	if browser.Config.DisplayDriver == "direct" && !policy.DisableControlPort {
		_, controlProtocol, err = engines.ResolveAutomationTarget(browser.Config.Engine, "")
		if err != nil {
			return rollbackResources(err)
		}
	}
	deferredStartURL := startURL
	if len(pendingFiles) > 0 && controlProtocol != "" {
		startURL = ""
	}
	launch, err := plugin.BuildLaunchSpec(engines.LaunchInput{
		Seed: seed, Persona: persona, Region: launchConfig.Region, Display: launchConfig.Display,
		OSPersona: launchConfig.OSPersona, TargetOS: m.hostOS(), ProxyAddr: proxyAddr, UserDataDir: userDataDir,
		FrozenConfig: []byte(browser.Config.FingerprintJSON), StartURL: startURL, CacheLimitMiB: cacheLimitMiB,
		ControlProtocol: controlProtocol,
	})
	if err != nil {
		return rollbackResources(err)
	}
	launch.Env = mergeEnv(displayPlan.Env, launch.Env)
	leaseDeadline := time.Time{}
	if strictLease {
		leaseDeadline = time.Now().Add(m.config.LeaseTTL)
	}
	if err := writeControlState(controlDir, activeResinJSON, leaseDeadline); err != nil {
		return rollbackResources(err)
	}
	if len(pendingFiles) > 0 && controlProtocol == "" && isolationTier == 2 && m.hostOS() == "linux" {
		if err := writeLogicalCookiesSQLite(browser.Config.Engine, userDataDir, pendingFiles); err != nil {
			return rollbackResources(err)
		}
		if err := m.config.Store.DeleteSetting(pendingSessionPrefix + browserID); err != nil {
			return rollbackResources(err)
		}
	}
	handle, err := m.config.Backend.Start(ctx, BackendStartSpec{
		BrowserID: browserID, RuntimeDir: runtimeDir, ProfileDir: launchProfileDir, ControlDir: controlDir,
		EngineRoot: m.config.EngineRoot, Engine: browser.Config.Engine, OSPersona: launchConfig.OSPersona, DisplayDriver: browser.Config.DisplayDriver,
		OwnerEpoch: browser.OwnerEpoch, LeaseDeadline: leaseDeadline, Display: displayPlan, Launch: launch, EngineDisplay: launchConfig.Display,
	})
	if err != nil {
		return rollbackResources(err)
	}
	entry := &runningInstance{profileDir: profileDir, roundProfileDir: roundProfileDir, baselineSeq: browser.StateSeq,
		startedAt: time.Now(), runtimeDir: runtimeDir, controlDir: controlDir, userDataDir: userDataDir,
		controlProtocol: launch.ControlProtocol, controlEndpointFile: launch.ControlEndpointFile,
		lock: lock, relay: relay, handle: handle, exited: make(chan struct{})}
	locked = false
	m.mu.Lock()
	m.running[browserID] = entry
	if strictLease {
		entry.timer = time.AfterFunc(m.config.LeaseTTL, func() { m.expireInstance(browserID) })
	}
	m.mu.Unlock()
	if relay != nil && strictLease {
		go func() {
			select {
			case <-relay.LeaseExpired():
				m.expireInstance(browserID)
			case <-entry.exited:
			}
		}()
	}
	go m.watchExit(browserID, entry)
	if len(pendingFiles) > 0 && controlProtocol != "" {
		importCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		target, targetErr := m.ProtocolTarget(importCtx, browserID)
		if targetErr == nil {
			targetErr = target.ImportLogicalSession(importCtx, pendingFiles, deferredStartURL)
		}
		if targetErr == nil {
			targetErr = m.config.Store.DeleteSetting(pendingSessionPrefix + browserID)
		}
		if targetErr == nil && deferredStartURL != "" && target.protocol != "cdp" {
			targetErr = target.navigate(importCtx, deferredStartURL)
		}
		cancel()
		if targetErr != nil {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = m.gracefulStopEntry(stopCtx, browserID, entry)
			select {
			case <-entry.exited:
			case <-stopCtx.Done():
			}
			stopCancel()
			return nil, targetErr
		}
	}
	return handle, nil
}

func (m *Manager) ControlEndpoint(ctx context.Context, browserID string) (ControlEndpoint, error) {
	m.mu.Lock()
	entry := m.running[browserID]
	if entry == nil {
		m.mu.Unlock()
		return ControlEndpoint{}, sql.ErrNoRows
	}
	if entry.controlEndpoint != nil {
		endpoint := *entry.controlEndpoint
		m.mu.Unlock()
		return endpoint, nil
	}
	m.mu.Unlock()
	if entry.controlProtocol == "" || entry.controlEndpointFile == "" {
		return ControlEndpoint{}, errors.New("browser has no control endpoint")
	}
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-entry.exited:
			return ControlEndpoint{}, errors.New("browser exited before its control endpoint became ready")
		case <-waitCtx.Done():
			return ControlEndpoint{}, waitCtx.Err()
		case <-ticker.C:
			encoded, err := os.ReadFile(filepath.Join(entry.userDataDir, entry.controlEndpointFile))
			if err != nil {
				continue
			}
			endpoint, err := ParseControlEndpoint(entry.controlProtocol, encoded)
			if err != nil {
				continue
			}
			m.mu.Lock()
			if m.running[browserID] != entry {
				m.mu.Unlock()
				return ControlEndpoint{}, errors.New("browser exited before its control endpoint became ready")
			}
			entry.controlEndpoint = &endpoint
			m.mu.Unlock()
			return endpoint, nil
		}
	}
}

func (m *Manager) ProtocolTarget(ctx context.Context, browserID string) (*ProtocolTarget, error) {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return nil, sql.ErrNoRows
	}
	if entry.controlProtocol == "" {
		return nil, errors.New("browser has no control protocol")
	}
	endpoint, err := m.ControlEndpoint(ctx, browserID)
	if err != nil {
		return nil, err
	}
	target := NewProtocolTarget(entry.controlProtocol, endpoint)
	target.onAction = func() {
		go m.RefreshLogicalSession(context.Background(), browserID)
	}
	return target, nil
}

func (m *Manager) peekProtocolTarget(browserID string, entry *runningInstance) (*ProtocolTarget, bool) {
	if entry.controlProtocol == "" {
		return nil, false
	}
	m.mu.Lock()
	if entry.controlEndpoint != nil {
		endpoint := *entry.controlEndpoint
		m.mu.Unlock()
		return NewProtocolTarget(entry.controlProtocol, endpoint), true
	}
	m.mu.Unlock()
	if entry.controlEndpointFile == "" {
		return nil, false
	}
	encoded, err := os.ReadFile(filepath.Join(entry.userDataDir, entry.controlEndpointFile))
	if err != nil {
		return nil, false
	}
	endpoint, err := ParseControlEndpoint(entry.controlProtocol, encoded)
	if err != nil {
		return nil, false
	}
	m.mu.Lock()
	if m.running[browserID] == entry {
		entry.controlEndpoint = &endpoint
	}
	m.mu.Unlock()
	return NewProtocolTarget(entry.controlProtocol, endpoint), true
}

func (m *Manager) gracefulStopEntry(ctx context.Context, browserID string, entry *runningInstance) error {
	if target, ok := m.peekProtocolTarget(browserID, entry); ok {
		isolated := entry.roundProfileDir != ""
		if m.config.Store != nil {
			browser, err := m.config.Store.LoadBrowser(browserID)
			isolated = isolated || err == nil && ParseBrowserPolicy(browser.Config.PolicyJSON).SessionMode == "account_round"
		}
		if !isolated {
			exportCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			files, err := target.ExportLogicalSession(exportCtx)
			cancel()
			if err == nil {
				m.mu.Lock()
				if m.running[browserID] == entry && entry.roundProfileDir == "" {
					entry.capturedSession = files
				}
				m.mu.Unlock()
			}
		}
		closeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := target.CloseBrowser(closeCtx)
		if err == nil {
			select {
			case <-entry.exited:
				cancel()
				return nil
			case <-closeCtx.Done():
			}
		}
		cancel()
	}
	return entry.handle.RequestGracefulStop(ctx)
}

func (m *Manager) Stop(ctx context.Context, browserID string) error {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return sql.ErrNoRows
	}
	return m.gracefulStopEntry(ctx, browserID, entry)
}

func (m *Manager) RunningPID(browserID string) int {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return 0
	}
	process, ok := entry.handle.(interface{ ProcessPID() int })
	if !ok {
		return 0
	}
	return process.ProcessPID()
}

func (m *Manager) ProcessMemMiB(browserID string) uint64 {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return 0
	}
	if process, ok := entry.handle.(interface{ ProcessMemMiB() uint64 }); ok {
		return process.ProcessMemMiB()
	}
	if process, ok := entry.handle.(interface{ ProcessPID() int }); ok {
		return osutil.ProcessRSSMiB(process.ProcessPID())
	}
	return 0
}

func (m *Manager) IsRunning(browserID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running[browserID] != nil
}

func (m *Manager) RunningIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.running))
	for browserID := range m.running {
		ids = append(ids, browserID)
	}
	return ids
}

func (m *Manager) StartedAt(browserID string) time.Time {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return time.Time{}
	}
	return entry.startedAt
}

func (m *Manager) SwitchRound(browserID, roundID, accountKey string) error {
	err := m.config.Store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		var state resinState
		if err := json.Unmarshal([]byte(config.ResinJSON), &state); err != nil {
			return err
		}
		state.Sequence++
		state.Active = true
		state.RoundID = roundID
		state.AccountKey = accountKey
		encoded, err := json.Marshal(state)
		if err != nil {
			return err
		}
		config.ResinJSON = string(encoded)
		return nil
	})
	if err != nil {
		return err
	}
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return nil
	}
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return err
	}
	if err := writeControlState(entry.controlDir, browser.Config.ResinJSON, time.Time{}); err != nil {
		return err
	}
	if entry.relay != nil {
		state, err := parseResin(browser.Config.ResinJSON)
		if err != nil {
			return err
		}
		entry.relay.SetRound(state.Sequence, state.Active, state.RoundID, state.AccountKey)
	}
	return nil
}

type RoundStatus struct {
	Sequence   uint64 `json:"sequence"`
	Active     bool   `json:"active"`
	RoundID    string `json:"round_id"`
	AccountKey string `json:"account_key"`
	Running    bool   `json:"running"`
}

func (m *Manager) OpenAccountRound(ctx context.Context, browserID, roundID, accountKey string, unlock UnlockMaterial) (RoundStatus, error) {
	if roundID == "" || accountKey == "" {
		return RoundStatus{}, errors.New("round ID and account key are required")
	}
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return RoundStatus{}, err
	}
	policy := ParseBrowserPolicy(browser.Config.PolicyJSON)
	if err := ValidateBrowserPolicy(policy); err != nil {
		return RoundStatus{}, err
	}
	if policy.SessionMode != "account_round" {
		return RoundStatus{}, errors.New("browser is not configured for account rounds")
	}
	if browser.Config.PolicyJSON != "" && !json.Valid([]byte(browser.Config.PolicyJSON)) {
		return RoundStatus{}, errors.New("invalid browser policy JSON")
	}
	if err := m.stopAndWait(ctx, browserID); err != nil {
		return RoundStatus{}, err
	}
	if err := os.RemoveAll(filepath.Join(m.config.RuntimeRoot, browserID, "round-profile")); err != nil {
		return RoundStatus{}, err
	}
	if err := m.config.Store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		state, err := parseResin(config.ResinJSON)
		if err != nil {
			return err
		}
		state.Sequence++
		state.Active = true
		state.RoundID = roundID
		state.AccountKey = accountKey
		encoded, err := json.Marshal(state)
		if err != nil {
			return err
		}
		config.ResinJSON = string(encoded)
		return nil
	}); err != nil {
		return RoundStatus{}, err
	}
	if _, err := m.Start(ctx, browserID, unlock); err != nil {
		_ = m.setRoundInactive(browserID)
		return RoundStatus{}, err
	}
	return m.AccountRoundStatus(browserID)
}

func (m *Manager) CloseAccountRound(ctx context.Context, browserID string) (RoundStatus, error) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return RoundStatus{}, err
	}
	policy := ParseBrowserPolicy(browser.Config.PolicyJSON)
	if ValidateBrowserPolicy(policy) != nil || policy.SessionMode != "account_round" {
		return RoundStatus{}, errors.New("browser is not configured for account rounds")
	}
	if err := m.setRoundInactive(browserID); err != nil {
		return RoundStatus{}, err
	}
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry != nil {
		if entry.relay != nil {
			entry.relay.SetRound(roundSequence(m, browserID), false, "", "")
		}
		browser, err := m.config.Store.LoadBrowser(browserID)
		if err != nil {
			return RoundStatus{}, err
		}
		if err := writeControlState(entry.controlDir, browser.Config.ResinJSON, time.Time{}); err != nil {
			return RoundStatus{}, err
		}
		if err := m.gracefulStopEntry(ctx, browserID, entry); err != nil {
			return RoundStatus{}, err
		}
		select {
		case <-entry.exited:
		case <-ctx.Done():
			return RoundStatus{}, ctx.Err()
		}
	}
	if err := os.RemoveAll(filepath.Join(m.config.RuntimeRoot, browserID, "round-profile")); err != nil {
		return RoundStatus{}, err
	}
	return m.AccountRoundStatus(browserID)
}

func (m *Manager) AccountRoundStatus(browserID string) (RoundStatus, error) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return RoundStatus{}, err
	}
	state, err := parseResin(browser.Config.ResinJSON)
	if err != nil {
		return RoundStatus{}, err
	}
	m.mu.Lock()
	running := m.running[browserID] != nil
	m.mu.Unlock()
	return RoundStatus{Sequence: state.Sequence, Active: state.Active, RoundID: state.RoundID, AccountKey: state.AccountKey, Running: running}, nil
}

func (m *Manager) setRoundInactive(browserID string) error {
	return m.config.Store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		state, err := parseResin(config.ResinJSON)
		if err != nil {
			return err
		}
		state.Active = false
		state.RoundID = ""
		state.AccountKey = ""
		encoded, err := json.Marshal(state)
		if err != nil {
			return err
		}
		config.ResinJSON = string(encoded)
		return nil
	})
}

func roundSequence(m *Manager, browserID string) uint64 {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return 0
	}
	state, err := parseResin(browser.Config.ResinJSON)
	if err != nil {
		return 0
	}
	return state.Sequence
}

func (m *Manager) stopAndWait(ctx context.Context, browserID string) error {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return nil
	}
	if err := m.gracefulStopEntry(ctx, browserID, entry); err != nil {
		return err
	}
	select {
	case <-entry.exited:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) CleanBrowserCache(browserID string) (int64, error) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return 0, err
	}
	if browser.RunState != "stopped" {
		return 0, sqlstore.ErrStateConflict
	}
	engineData := filepath.Join(m.config.ProfileRoot, browserID, "engine-data")
	paths := []string(nil)
	if browser.Config.Engine == "chromix" {
		paths = []string{
			"Default/Cache", "Default/Code Cache", "Default/GPUCache", "Default/Service Worker/CacheStorage",
			"Default/Service Worker/ScriptCache", "ShaderCache", "GrShaderCache", "GraphiteDawnCache",
		}
	}
	if browser.Config.Engine == "camoufox" {
		paths = []string{"cache2", "startupCache", "shader-cache", "thumbnails"}
	}
	var freed int64
	for _, relative := range paths {
		path := filepath.Join(engineData, relative)
		size, err := directoryBytes(path)
		if err != nil && !os.IsNotExist(err) {
			return freed, err
		}
		freed += size
		if err := os.RemoveAll(path); err != nil {
			return freed, err
		}
	}
	return freed, nil
}

func (m *Manager) CleanBrowserDownloads(browserID string) (int64, error) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return 0, err
	}
	if browser.RunState != "stopped" {
		return 0, sqlstore.ErrStateConflict
	}
	profileDir := filepath.Join(m.config.ProfileRoot, browserID)
	paths := []string{
		filepath.Join(profileDir, "Downloads"),
		filepath.Join(profileDir, "engine-data", "Downloads"),
	}
	var freed int64
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return freed, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		size, err := directoryBytes(path)
		if err != nil {
			return freed, err
		}
		freed += size
		if err := os.RemoveAll(path); err != nil {
			return freed, err
		}
	}
	return freed, nil
}

func (m *Manager) checkStartResources(defaults BrowserDefaults) error {
	if defaults.MinFreeDiskMiB == 0 && defaults.MinFreeMemMiB == 0 {
		return nil
	}
	stats := m.config.HostStats(m.config.ProfileRoot)
	if defaults.MinFreeDiskMiB > 0 && stats.DiskTotalMiB > 0 {
		freeDisk := stats.DiskTotalMiB - min(stats.DiskTotalMiB, stats.DiskUsedMiB)
		if freeDisk < uint64(defaults.MinFreeDiskMiB) {
			return fmt.Errorf("节点可用磁盘不足（剩余 %d MiB，低于启动保护底线 %d MiB），已阻止启动新实例", freeDisk, defaults.MinFreeDiskMiB)
		}
	}
	if defaults.MinFreeMemMiB > 0 && stats.MemTotalMiB > 0 {
		freeMem := stats.MemTotalMiB - min(stats.MemTotalMiB, stats.MemUsedMiB)
		if freeMem < uint64(defaults.MinFreeMemMiB) {
			return fmt.Errorf("节点可用内存不足（剩余 %d MiB，低于启动保护底线 %d MiB），已阻止启动新实例", freeMem, defaults.MinFreeMemMiB)
		}
	}
	return nil
}

func (m *Manager) autoCleanBrowserCacheOnStop(browserID, profileDir string) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return
	}
	defaultsRaw, err := m.config.Store.GetSetting("browser_defaults_json")
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return
	}
	policy := ParseBrowserPolicy(browser.Config.PolicyJSON)
	defaults := ParseBrowserDefaults(defaultsRaw)
	if ValidateBrowserPolicy(policy) != nil || ValidateBrowserDefaults(defaults) != nil {
		return
	}
	limitMiB := EffectiveCacheLimitMiB(policy, defaults)
	if limitMiB <= 0 {
		return
	}
	limitBytes := int64(limitMiB) * 1024 * 1024
	burstBytes := int64(math.Ceil(float64(limitBytes) * defaults.CacheStopMultiplier))
	cleanEngineCacheTiered(browser.Config.Engine, filepath.Join(profileDir, "engine-data"), limitBytes, burstBytes)
}

func cleanEngineCacheTiered(engine, engineData string, limitBytes, burstBytes int64) {
	if engine == "chromix" {
		for _, path := range []string{
			"ShaderCache", "GrShaderCache", "GraphiteDawnCache", "Crashpad", "BrowserMetrics",
			"Default/GPUCache", "Default/DawnCache", "Default/DawnGraphiteCache", "Default/DawnWebGPUCache",
		} {
			removeEngineCacheDirectory(filepath.Join(engineData, path))
		}
		cachePath := filepath.Join(engineData, "Default/Cache")
		codeCachePath := filepath.Join(engineData, "Default/Code Cache")
		cacheBytes := engineCacheDirectoryBytes(cachePath)
		codeCacheBytes := engineCacheDirectoryBytes(codeCachePath)
		if cacheBytes+codeCacheBytes > limitBytes {
			removeEngineCacheDirectory(codeCachePath)
		}
		if cacheBytes > burstBytes {
			removeEngineCacheDirectory(cachePath)
		}
		return
	}
	if engine != "camoufox" {
		return
	}
	for _, path := range []string{"shader-cache", "thumbnails", "minidumps", "crashes"} {
		removeEngineCacheDirectory(filepath.Join(engineData, path))
	}
	cachePath := filepath.Join(engineData, "cache2")
	startupCachePath := filepath.Join(engineData, "startupCache")
	cacheBytes := engineCacheDirectoryBytes(cachePath)
	startupCacheBytes := engineCacheDirectoryBytes(startupCachePath)
	if cacheBytes+startupCacheBytes > limitBytes {
		removeEngineCacheDirectory(startupCachePath)
	}
	if cacheBytes > burstBytes {
		removeEngineCacheDirectory(cachePath)
	}
}

func engineCacheDirectoryBytes(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0
	}
	size, err := directoryBytes(path)
	if err != nil {
		return 0
	}
	return size
}

func removeEngineCacheDirectory(path string) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	_ = os.RemoveAll(path)
}

func directoryBytes(path string) (int64, error) {
	var size int64
	err := filepath.WalkDir(path, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		size += info.Size()
		return nil
	})
	return size, err
}

func (m *Manager) CreateNamedSnapshot(browserID, note string) (sqlstore.PinnedSnapshotRecord, error) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return sqlstore.PinnedSnapshotRecord{}, err
	}
	if browser.RunState != "stopped" {
		return sqlstore.PinnedSnapshotRecord{}, sqlstore.ErrStateConflict
	}
	profileDir := filepath.Join(m.config.ProfileRoot, browserID)
	info, err := os.Stat(profileDir)
	if os.IsNotExist(err) && browser.StateSeq == 0 {
		if mkErr := osutil.EnsurePrivateDir(profileDir); mkErr != nil {
			return sqlstore.PinnedSnapshotRecord{}, mkErr
		}
		info, err = os.Stat(profileDir)
	}
	if err != nil {
		return sqlstore.PinnedSnapshotRecord{}, err
	}
	if !info.IsDir() {
		return sqlstore.PinnedSnapshotRecord{}, errors.New("browser profile is unavailable")
	}
	pinned, err := m.config.Store.ListPinnedSnapshots(browserID)
	if err != nil {
		return sqlstore.PinnedSnapshotRecord{}, err
	}
	if len(pinned) >= 5 {
		return sqlstore.PinnedSnapshotRecord{}, sqlstore.ErrStateConflict
	}
	seq, err := m.config.Store.BeginStoppedSeal(browserID)
	if err != nil {
		return sqlstore.PinnedSnapshotRecord{}, err
	}
	if err := m.sealProfileSequence(browserID, profileDir, seq, false, nil, false); err != nil {
		_ = m.config.Store.AbortLocalSeal(browserID)
		return sqlstore.PinnedSnapshotRecord{}, err
	}
	record := sqlstore.PinnedSnapshotRecord{BrowserID: browserID, StateSeq: seq, Note: note, CreatedAt: time.Now().Unix()}
	if err := m.config.Store.SavePinnedSnapshot(record); err != nil {
		return sqlstore.PinnedSnapshotRecord{}, err
	}
	return record, nil
}

func (m *Manager) RestoreNamedSnapshot(browserID string, targetSeq uint64, unlock UnlockMaterial) (uint64, error) {
	defer clear(unlock.DEK)
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return 0, err
	}
	if browser.RunState != "stopped" {
		return 0, sqlstore.ErrStateConflict
	}
	capsulePath := filepath.Join(m.config.CapsulesDir, browserID, capsuleFileName(targetSeq))
	headerFile, err := os.Open(capsulePath)
	if err != nil {
		return 0, err
	}
	header, headerErr := capsule.InspectHeader(headerFile)
	closeErr := headerFile.Close()
	if headerErr != nil {
		return 0, headerErr
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if header.BrowserID != browserID || header.StateSeq != targetSeq {
		return 0, errors.New("snapshot capsule does not match requested browser and sequence")
	}
	seq, err := m.config.Store.BeginStoppedSeal(browserID)
	if err != nil {
		return 0, err
	}
	sealComplete := false
	defer func() {
		if !sealComplete {
			_ = m.config.Store.AbortLocalSeal(browserID)
		}
	}()
	temporary, err := os.MkdirTemp(m.config.ProfileRoot, ".restore-*")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(temporary)
	file, err := os.Open(capsulePath)
	if err != nil {
		return 0, err
	}
	hasDEK := len(unlock.DEK) != 0
	var opened capsule.OpenResult
	if hasDEK {
		opened, err = capsule.OpenWithDEK(file, unlock.DEK, temporary, capsule.Limits{})
	}
	if !hasDEK && err == nil {
		if unlock.Passphrase == "" {
			file.Close()
			return 0, errors.New("capsule unlock material is required")
		}
		opened, err = capsule.OpenWithPassphrase(file, unlock.Passphrase, temporary, capsule.Limits{})
	}
	if err == nil {
		err = m.PrepareOpenedCapsule(browserID, temporary, browser.Config.PolicyJSON, opened)
	}
	closeErr = file.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	profileDir := filepath.Join(m.config.ProfileRoot, browserID)
	backupDir := filepath.Join(m.config.ProfileRoot, ".restore-old-"+browserID)
	_ = os.RemoveAll(backupDir)
	profileExists := false
	if _, err := os.Stat(profileDir); err == nil {
		profileExists = true
		if err := os.Rename(profileDir, backupDir); err != nil {
			return 0, err
		}
	}
	if err := os.Rename(temporary, profileDir); err != nil {
		if profileExists {
			_ = os.Rename(backupDir, profileDir)
		}
		return 0, err
	}
	if err := m.sealProfileSequence(browserID, profileDir, seq, false, nil, false); err != nil {
		_ = os.RemoveAll(profileDir)
		if profileExists {
			_ = os.Rename(backupDir, profileDir)
		}
		return 0, err
	}
	sealComplete = true
	if profileExists {
		_ = os.RemoveAll(backupDir)
	}
	return seq, nil
}

func (m *Manager) DeleteNamedSnapshot(browserID string, targetSeq uint64) error {
	return m.config.Store.DeletePinnedSnapshot(browserID, targetSeq)
}

func (m *Manager) DisplaySocketPath(browserID string) string {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil || entry.handle == nil {
		return ""
	}
	if socketPath := entry.handle.DisplaySocketPath(); socketPath != "" {
		return socketPath
	}
	if entry.runtimeDir == "" {
		return ""
	}
	return filepath.Join(entry.runtimeDir, "display", "view.sock")
}

func (m *Manager) AutomationSocketPath(browserID string) string {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil || entry.handle == nil {
		return ""
	}
	if socketPath := entry.handle.AutomationSocketPath(); socketPath != "" {
		return socketPath
	}
	if m.config.Backend.IsolationTier() != 1 || entry.runtimeDir == "" {
		return ""
	}
	return filepath.Join(entry.runtimeDir, "display", "automation.sock")
}

func (m *Manager) ControlDir(browserID string) string {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return ""
	}
	return entry.controlDir
}

func (m *Manager) DisplayDir(browserID string) string {
	socketPath := m.DisplaySocketPath(browserID)
	if socketPath == "" {
		return ""
	}
	return filepath.Dir(socketPath)
}

func (m *Manager) DisplayEnv(browserID string) string {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil || entry.handle == nil {
		return ""
	}
	return entry.handle.DisplayEnv()
}

func (m *Manager) SetVaultPassphraseSlot(slot *capsule.PassphraseSlot) {
	m.keyMu.Lock()
	if slot == nil {
		m.config.VaultPub.PassSlot = nil
		m.keyMu.Unlock()
		return
	}
	copySlot := *slot
	copySlot.Salt = append([]byte(nil), slot.Salt...)
	copySlot.Nonce = append([]byte(nil), slot.Nonce...)
	copySlot.WrappedPrivKey = append([]byte(nil), slot.WrappedPrivKey...)
	m.config.VaultPub.PassSlot = &copySlot
	m.keyMu.Unlock()
}

func (m *Manager) RenewLease(browserID string) error {
	m.mu.Lock()
	entry := m.running[browserID]
	if entry == nil {
		m.mu.Unlock()
		return sql.ErrNoRows
	}
	if entry.relay != nil {
		if err := entry.relay.RenewLease(m.config.LeaseTTL); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	deadline := time.Now().Add(m.config.LeaseTTL)
	if err := writeLeaseDeadline(entry.controlDir, deadline); err != nil {
		m.mu.Unlock()
		return err
	}
	if entry.timer != nil {
		entry.timer.Reset(m.config.LeaseTTL)
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) ObserveEpoch(browserID string, epoch uint64, isOwner bool) error {
	fenced, err := m.config.Store.ApplyObservedEpoch(browserID, epoch, isOwner)
	if err != nil || !fenced {
		return err
	}
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return nil
	}
	if entry.relay != nil {
		_ = entry.relay.Close()
	}
	if handle, ok := entry.handle.(interface{ CutDataPlane(context.Context) error }); ok {
		_ = handle.CutDataPlane(context.Background())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return m.gracefulStopEntry(ctx, browserID, entry)
}

func (m *Manager) InspectLatestCapsuleHeader(browserID string) (capsule.PublicHeader, error) {
	if browserID == "" || browserID == "." || browserID == ".." || strings.ContainsAny(browserID, `/\\`) {
		return capsule.PublicHeader{}, errors.New("invalid browser ID")
	}
	dir := filepath.Join(m.config.CapsulesDir, browserID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return capsule.PublicHeader{}, err
	}
	var latest capsule.PublicHeader
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "seq-") || !strings.HasSuffix(entry.Name(), ".bpbundle") {
			continue
		}
		file, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			return capsule.PublicHeader{}, err
		}
		header, inspectErr := capsule.InspectHeader(file)
		closeErr := file.Close()
		if inspectErr != nil {
			return capsule.PublicHeader{}, inspectErr
		}
		if closeErr != nil {
			return capsule.PublicHeader{}, closeErr
		}
		if header.BrowserID == browserID && header.StateSeq > latest.StateSeq {
			latest = header
		}
	}
	if latest.BrowserID == "" {
		return capsule.PublicHeader{}, os.ErrNotExist
	}
	return latest, nil
}

func (m *Manager) restoreProfile(browser sqlstore.NodeBrowser, profileDir string, unlock UnlockMaterial) error {
	defer clear(unlock.DEK)
	info, err := os.Stat(profileDir)
	if err == nil && info.IsDir() {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if browser.StateSeq == 0 {
		return osutil.EnsurePrivateDir(profileDir)
	}
	capsulePath := filepath.Join(m.config.CapsulesDir, browser.ID, capsuleFileName(browser.StateSeq))
	file, err := os.Open(capsulePath)
	if err != nil {
		return fmt.Errorf("latest local capsule is unavailable: %w", err)
	}
	defer file.Close()
	if len(unlock.DEK) != 0 {
		opened, err := capsule.OpenWithDEK(file, unlock.DEK, profileDir, capsule.Limits{})
		if err != nil {
			return err
		}
		return m.PrepareOpenedCapsule(browser.ID, profileDir, browser.Config.PolicyJSON, opened)
	}
	if unlock.Passphrase == "" {
		return errors.New("capsule unlock material is required")
	}
	opened, err := capsule.OpenWithPassphrase(file, unlock.Passphrase, profileDir, capsule.Limits{})
	if err != nil {
		return err
	}
	return m.PrepareOpenedCapsule(browser.ID, profileDir, browser.Config.PolicyJSON, opened)
}

func cleanStaleProfileLocks(profileDir string) error {
	lockNames := []string{
		"SingletonLock", "SingletonCookie", "SingletonSocket",
		".parentlock", "parent.lock", "lock",
		"DevToolsActivePort", "WebDriverBiDiServer.json",
	}
	for _, dir := range []string{profileDir, filepath.Join(profileDir, "engine-data")} {
		for _, lockName := range lockNames {
			if err := os.Remove(filepath.Join(dir, lockName)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) readProxy(ciphertext []byte) (proxyConfig, error) {
	if len(ciphertext) == 0 {
		return proxyConfig{Mode: localrelay.ModeDirect}, nil
	}
	plain, err := m.config.Store.OpenSecret(ciphertext)
	if err != nil {
		return proxyConfig{}, err
	}
	var proxy proxyConfig
	if err := json.Unmarshal([]byte(plain), &proxy); err != nil {
		return proxyConfig{}, err
	}
	if proxy.Mode == "" {
		proxy.Mode = localrelay.ModeSOCKS5
	}
	return proxy, nil
}

func (m *Manager) watchExit(browserID string, entry *runningInstance) {
	event, ok := <-entry.handle.WaitExit()
	defer close(entry.exited)
	_ = os.Remove(filepath.Join(entry.controlDir, "relay-config.json"))
	_ = os.Remove(filepath.Join(entry.controlDir, "fp5-probe.addr"))
	_ = os.Remove(filepath.Join(entry.controlDir, "fp5-probe.sock"))
	if !ok {
		return
	}
	if entry.timer != nil {
		entry.timer.Stop()
	}
	if m.config.OnExit != nil {
		m.config.OnExit(browserID)
	}
	if entry.relay != nil {
		_ = entry.relay.Close()
	}
	if entry.lock != nil {
		_ = entry.lock.Unlock()
	}
	m.mu.Lock()
	if m.running[browserID] == entry {
		delete(m.running, browserID)
	}
	capturedSession := entry.capturedSession
	m.mu.Unlock()
	_ = event
	sealErr := error(nil)
	if entry.roundProfileDir != "" {
		_ = os.RemoveAll(entry.roundProfileDir)
		if entry.baselineSeq == 0 {
			sealErr = m.sealProfile(browserID, entry.profileDir, nil, true)
			if sealErr != nil {
				_ = m.config.Store.AbortStart(browserID)
			}
		}
	}
	if entry.roundProfileDir == "" {
		m.autoCleanBrowserCacheOnStop(browserID, entry.profileDir)
		sealErr = m.sealProfile(browserID, entry.profileDir, capturedSession, false)
	}
	if entry.roundProfileDir != "" && entry.baselineSeq != 0 {
		sealErr = m.config.Store.AbortStart(browserID)
	}
	m.mu.Lock()
	entry.capturedSession = nil
	m.mu.Unlock()
	clearSessionFiles(capturedSession)
	sink, _ := m.remoteBackup()
	if sealErr == nil && sink != nil {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) sealProfile(browserID, profileDir string, capturedSession map[string][]byte, accountRound bool) error {
	seq, err := m.config.Store.BeginLocalSeal(browserID)
	if err != nil {
		return err
	}
	sealed := false
	defer func() {
		if !sealed {
			_ = m.config.Store.AbortLocalSeal(browserID)
		}
	}()
	if err := m.sealProfileSequence(browserID, profileDir, seq, true, capturedSession, accountRound); err != nil {
		return err
	}
	sealed = true
	return nil
}

func (m *Manager) sealProfileSequence(browserID, profileDir string, seq uint64, applyCacheMode bool, capturedSession map[string][]byte, accountRound bool) error {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return err
	}
	finalPath, digest, err := m.writeCapsuleFile(browser, profileDir, seq, capturedSession, accountRound)
	if err != nil {
		return err
	}
	if applyCacheMode && browser.Config.CacheMode == "ephemeral_cache" {
		if err := os.RemoveAll(profileDir); err != nil {
			return err
		}
	}
	return m.config.Store.CompleteLocalSeal(browserID, seq, finalPath, digest)
}

func (m *Manager) SealImportedLocalCapsule(browserID, profileDir string, seq uint64) (string, string, error) {
	browser, err := m.config.Store.LoadBrowser(browserID)
	if err != nil {
		return "", "", err
	}
	return m.writeCapsuleFile(browser, profileDir, seq, nil, false)
}

func (m *Manager) writeCapsuleFile(browser sqlstore.NodeBrowser, profileDir string, seq uint64, capturedSession map[string][]byte, accountRound bool) (string, string, error) {
	dir := filepath.Join(m.config.CapsulesDir, browser.ID)
	if err := osutil.EnsurePrivateDir(dir); err != nil {
		return "", "", err
	}
	finalPath := filepath.Join(dir, capsuleFileName(seq))
	temporary, err := os.CreateTemp(dir, ".capsule-*.tmp")
	if err != nil {
		return "", "", err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	hasher := sha256.New()
	writer := io.MultiWriter(temporary, hasher)
	var tags []string
	_ = json.Unmarshal([]byte(browser.Config.TagsJSON), &tags)
	if tags == nil {
		tags = []string{}
	}
	var fingerprint struct {
		OSPersona string `json:"os_persona"`
	}
	_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
	manifest := capsule.Manifest{
		BrowserID: browser.ID, Name: browser.Config.Name, Engine: browser.Config.Engine, EngineVersion: browser.Config.EngineVersion,
		OriginPlatform: m.hostOS(), Tags: tags, OSPersona: fingerprint.OSPersona, CacheMode: browser.Config.CacheMode,
		LeasePolicy: browser.Config.LeasePolicy, Notes: browser.Config.Notes,
		Fingerprint: json.RawMessage(rawJSON(browser.Config.FingerprintJSON)), ResinState: json.RawMessage(rawJSON(browser.Config.ResinJSON)),
		Policy: json.RawMessage(rawJSON(browser.Config.PolicyJSON)), UpdatedAt: time.Now().UTC(),
	}
	proxy, err := m.readProxy(browser.Config.ProxyCipher)
	if err != nil {
		return "", "", err
	}
	if proxy.Mode != localrelay.ModeDirect {
		proxyJSON, err := json.Marshal(proxy)
		if err != nil {
			return "", "", err
		}
		manifest.Proxy = string(proxyJSON)
	}
	m.keyMu.RLock()
	vaultPub := capsule.VaultKeyPair{PublicKey: append([]byte(nil), m.config.VaultPub.PublicKey...), CenterPublicKey: append([]byte(nil), m.config.VaultPub.CenterPublicKey...)}
	if m.config.VaultPub.PassSlot != nil {
		slot := *m.config.VaultPub.PassSlot
		slot.Salt = append([]byte(nil), slot.Salt...)
		slot.Nonce = append([]byte(nil), slot.Nonce...)
		slot.WrappedPrivKey = append([]byte(nil), slot.WrappedPrivKey...)
		vaultPub.PassSlot = &slot
	}
	m.keyMu.RUnlock()
	policyRound := ParseBrowserPolicy(browser.Config.PolicyJSON).SessionMode == "account_round"
	if accountRound || policyRound {
		if err := m.config.Store.DeleteSetting(pendingSessionPrefix + browser.ID); err != nil {
			return "", "", err
		}
	}
	var sessionFiles map[string][]byte
	if !accountRound && !policyRound {
		sessionFiles = capturedSession
		if len(sessionFiles) == 0 {
			sessionFiles, err = m.pendingSessionFiles(browser.ID)
			if err != nil {
				return "", "", err
			}
		}
		if len(sessionFiles) == 0 {
			var skipped int
			sessionFiles, skipped, err = extractOfflineSessionFiles(browser.Config.Engine, m.hostOS(), profileDir)
			if err != nil && m.errLog != nil {
				m.errLog.Printf("node: offline session extraction failed browser=%s err=%s", browser.ID, osutil.SanitizeErrorDetail(err.Error(), 180))
				sessionFiles = nil
			}
			if skipped > 0 && m.errLog != nil {
				m.errLog.Printf("node: skipped unavailable browser cookies browser=%s count=%d", browser.ID, skipped)
			}
		}
	}
	_, err = capsule.Seal(writer, profileDir, sessionFiles, capsule.SealMeta{BrowserID: browser.ID, OwnerEpoch: browser.OwnerEpoch, StateSeq: seq, EncKeyID: m.config.EncKeyID}, manifest, vaultPub, m.config.Signer)
	if err != nil {
		temporary.Close()
		return "", "", err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return "", "", err
	}
	if err := temporary.Close(); err != nil {
		return "", "", err
	}
	if err := os.Rename(temporaryPath, finalPath); err != nil {
		return "", "", err
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	return finalPath, digest, nil
}

func (m *Manager) uploadLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.wake:
		case <-ticker.C:
		}
		sink, keepCount := m.remoteBackup()
		if sink == nil {
			continue
		}
		records, err := m.config.Store.PendingOutbox()
		if err != nil {
			continue
		}
		for _, record := range records {
			if _, err := os.Stat(record.Path); errors.Is(err, os.ErrNotExist) {
				_ = m.config.Store.MarkOutboxUploaded(record.BrowserID, record.StateSeq)
				continue
			}
			if err := sink.Put(m.ctx, record.BrowserID, record.StateSeq, record.Path, record.SHA256); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					_ = m.config.Store.MarkOutboxUploaded(record.BrowserID, record.StateSeq)
					continue
				}
				if !errors.Is(err, context.Canceled) {
					m.errLog.Printf("node: remote capsule sync failed browser=%s seq=%d err=%s", record.BrowserID, record.StateSeq, osutil.SanitizeErrorDetail(err.Error(), 180))
				}
				continue
			}
			_ = m.config.Store.MarkOutboxUploaded(record.BrowserID, record.StateSeq)
			if keepCount > 0 {
				if err := sink.Prune(m.ctx, record.BrowserID, keepCount); err != nil && !errors.Is(err, context.Canceled) {
					m.errLog.Printf("node: remote capsule sync failed browser=%s seq=%d err=%s", record.BrowserID, record.StateSeq, osutil.SanitizeErrorDetail(err.Error(), 180))
				}
			}
		}
	}
}

func (m *Manager) expireInstance(browserID string) {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry == nil {
		return
	}
	if entry.relay != nil {
		_ = entry.relay.Close()
	}
	if handle, ok := entry.handle.(interface{ CutDataPlane(context.Context) error }); ok {
		_ = handle.CutDataPlane(context.Background())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = m.gracefulStopEntry(ctx, browserID, entry)
}

func parseFingerprint(encoded string) (FingerprintConfig, error) {
	config := FingerprintConfig{Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], OSPersona: "linux"}
	if encoded != "" {
		if err := json.Unmarshal([]byte(encoded), &config); err != nil {
			return FingerprintConfig{}, err
		}
		if config.Region.ID == "" {
			config.Region = fptemplates.BuiltinRegions()[0]
		}
		if config.Display.ID == "" {
			config.Display = fptemplates.BuiltinDisplays()[0]
		}
		if config.OSPersona == "" {
			config.OSPersona = "linux"
		}
	}
	return config, nil
}

func parseResin(encoded string) (resinState, error) {
	state := resinState{Sequence: 1, Active: true}
	if encoded == "" {
		return state, nil
	}
	if err := json.Unmarshal([]byte(encoded), &state); err != nil {
		return resinState{}, err
	}
	if state.Sequence == 0 {
		state.Sequence = 1
	}
	return state, nil
}

func rawJSON(encoded string) []byte {
	if json.Valid([]byte(encoded)) {
		return []byte(encoded)
	}
	return []byte("{}")
}

func capsuleFileName(seq uint64) string { return fmt.Sprintf("seq-%020d.bpbundle", seq) }

func writeControlState(dir, resin string, deadline time.Time) error {
	encodedResin := rawJSON(resin)
	state, err := parseResin(resin)
	if err == nil {
		encodedResin, err = json.Marshal(state)
		if err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "resin-state.json"), encodedResin, 0o600); err != nil {
		return err
	}
	return writeLeaseDeadline(dir, deadline)
}

func writeLeaseDeadline(dir string, deadline time.Time) error {
	value := ""
	if !deadline.IsZero() {
		value = deadline.Format(time.RFC3339Nano)
	}
	path := filepath.Join(dir, "lease-deadline")
	temporary, err := os.CreateTemp(dir, ".lease-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if _, err := temporary.WriteString(value); err != nil {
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
	return os.Rename(name, path)
}

func mergeEnv(values ...map[string]string) map[string]string {
	merged := make(map[string]string)
	for _, group := range values {
		for key, value := range group {
			merged[key] = value
		}
	}
	return merged
}

func processEnv() map[string]string {
	values := make(map[string]string)
	for _, value := range os.Environ() {
		key, item, found := strings.Cut(value, "=")
		if found {
			values[key] = item
		}
	}
	return values
}

func envSlice(values map[string]string) []string {
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

func (m *Manager) SetLoopbackBypass(browserID, target string) {
	m.mu.Lock()
	entry := m.running[browserID]
	m.mu.Unlock()
	if entry != nil && entry.relay != nil {
		entry.relay.SetLoopbackBypass(target)
	}
}

func (m *Manager) Close() {
	if m.config.Backend.IsolationTier() == 2 {
		m.mu.Lock()
		entries := make([]*runningInstance, 0, len(m.running))
		for _, entry := range m.running {
			entries = append(entries, entry)
		}
		m.mu.Unlock()
		if len(entries) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			for _, entry := range entries {
				_ = m.gracefulStopEntry(ctx, entry.handle.ID(), entry)
			}
			cancel()
			deadline := time.NewTimer(6 * time.Second)
			for _, entry := range entries {
				select {
				case <-entry.exited:
				case <-deadline.C:
				}
			}
			deadline.Stop()
		}
	}
	m.cancel()
}
