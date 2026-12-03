package noderuntime

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/displayauth"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/osutil"
)

var (
	ErrSessionNotFound              = errors.New("ephemeral session not found")
	ErrSessionQuotaExceeded         = errors.New("ephemeral session quota exceeded")
	ErrSessionInsufficientResources = errors.New("insufficient node resources for ephemeral session")
	ErrSessionInvalid               = errors.New("invalid ephemeral session")
	ErrSessionStartFailed           = errors.New("ephemeral session failed to start")
)

type EphemeralSessionSummary struct {
	SessionID     string `json:"session_id"`
	Label         string `json:"label,omitempty"`
	Engine        string `json:"engine"`
	Protocol      string `json:"protocol"`
	DisplayMode   string `json:"display_mode"`
	CreatedAt     int64  `json:"created_at"`
	ExpiresAt     int64  `json:"expires_at"`
	ActiveClients int    `json:"active_clients"`
	HasView       bool   `json:"has_view"`
}

type AutomationCapabilities struct {
	EngineProtocols map[string][]string       `json:"engine_protocols"`
	DisplayModes    []string                  `json:"display_modes"`
	ActiveSessions  int                       `json:"active_sessions"`
	Sessions        []EphemeralSessionSummary `json:"sessions,omitempty"`
}

type SessionManagerConfig struct {
	RootDir                string
	EngineRoot             string
	Backend                RuntimeBackend
	Plugins                map[string]engines.Plugin
	Display                *displayauth.Service
	DefaultTTL             time.Duration
	MaxTTL                 time.Duration
	MaxSlideWindow         time.Duration
	DefaultDisconnectGrace time.Duration
	EndpointReadyTimeout   time.Duration
	Now                    func() time.Time
	HostStats              func(string) osutil.HostTelemetry
	OnSessionEnded         func(sessionID string)
}

type CreateSessionSpec struct {
	SessionID              string
	Label                  string
	Engine                 string
	EngineDir              string
	Protocol               string
	DisplayMode            string
	OSPersona              string
	Region                 fptemplates.RegionTemplate
	Display                fptemplates.DisplayTemplate
	ProxyURL               string
	ProxySuffixMode        string
	ProxyAccount           string
	ProxyCAPEM             string
	TTLSeconds             int
	DisconnectGraceSeconds int
	MaxSessions            int
	MinFreeMemMiB          int
	MinFreeDiskMiB         int
}

type sessionPhase uint8

const (
	sessionStarting sessionPhase = iota
	sessionRunning
	sessionStopping
	sessionEnded
)

type ephemeralSession struct {
	summary         EphemeralSessionSummary
	phase           sessionPhase
	createdAt       time.Time
	expiresAt       time.Time
	maxExpiresAt    time.Time
	disconnectGrace time.Duration
	sessionDir      string
	runtimeDir      string
	profileDir      string
	controlDir      string
	endpoint        ControlEndpoint
	handle          InstanceHandle
	relay           *localrelay.Relay
	activeClients   int
	ttlTimer        *time.Timer
	disconnectTimer *time.Timer
	conns           map[net.Conn]struct{}
	exited          chan struct{}
	exitedOnce      sync.Once
	ended           chan struct{}
	startDone       chan struct{}
	startDoneOnce   sync.Once
	cancel          context.CancelFunc
	teardownOnce    sync.Once
}

type SessionManager struct {
	cfg      SessionManagerConfig
	mu       sync.Mutex
	sessions map[string]*ephemeralSession
	closed   bool
}

func NewSessionManager(cfg SessionManagerConfig) (*SessionManager, error) {
	if cfg.RootDir == "" || cfg.Backend == nil {
		return nil, errors.New("session manager requires a root directory and backend")
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 30 * time.Minute
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = 24 * time.Hour
	}
	if cfg.MaxSlideWindow <= 0 {
		cfg.MaxSlideWindow = 2 * time.Hour
	}
	if cfg.DefaultDisconnectGrace <= 0 {
		cfg.DefaultDisconnectGrace = time.Minute
	}
	if cfg.EndpointReadyTimeout <= 0 {
		cfg.EndpointReadyTimeout = 15 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HostStats == nil {
		cfg.HostStats = osutil.HostStats
	}
	if cfg.Plugins == nil {
		defaults := engines.DefaultAutomationPlugins()
		cfg.Plugins = make(map[string]engines.Plugin, len(defaults))
		for _, plugin := range defaults {
			cfg.Plugins[plugin.Name()] = plugin
		}
	}
	var cleanupErr error
	if cleanup, ok := cfg.Backend.(interface{ CleanupEphemeral(context.Context) error }); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cleanupErr = cleanup.CleanupEphemeral(ctx)
		cancel()
	}
	entries, err := os.ReadDir(cfg.RootDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		entryPath := filepath.Join(cfg.RootDir, entry.Name())
		cleanupErr = errors.Join(cleanupErr, CleanupEphemeralProcDir(entryPath))
		cleanupErr = errors.Join(cleanupErr, os.RemoveAll(entryPath))
	}
	if err := os.MkdirAll(cfg.RootDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.RootDir, 0o700); err != nil {
		return nil, err
	}
	if cleanupErr != nil {
		return nil, fmt.Errorf("clean up stale ephemeral sessions: %w", cleanupErr)
	}
	return &SessionManager{cfg: cfg, sessions: make(map[string]*ephemeralSession)}, nil
}

func (m *SessionManager) checkSessionResources(minFreeMemMiB, minFreeDiskMiB int) error {
	if minFreeMemMiB <= 0 && minFreeDiskMiB <= 0 {
		return nil
	}
	stats := m.cfg.HostStats(m.cfg.RootDir)
	if minFreeDiskMiB > 0 && stats.DiskTotalMiB > 0 {
		freeDisk := stats.DiskTotalMiB - min(stats.DiskTotalMiB, stats.DiskUsedMiB)
		if freeDisk < uint64(minFreeDiskMiB) {
			return fmt.Errorf("%w: free disk %d MiB is below minimum %d MiB", ErrSessionInsufficientResources, freeDisk, minFreeDiskMiB)
		}
	}
	if minFreeMemMiB > 0 && stats.MemTotalMiB > 0 {
		freeMem := stats.MemTotalMiB - min(stats.MemTotalMiB, stats.MemUsedMiB)
		if freeMem < uint64(minFreeMemMiB) {
			return fmt.Errorf("%w: free memory %d MiB is below minimum %d MiB", ErrSessionInsufficientResources, freeMem, minFreeMemMiB)
		}
	}
	return nil
}

func (m *SessionManager) Create(ctx context.Context, spec CreateSessionSpec) (EphemeralSessionSummary, error) {
	engine, protocol, err := engines.ResolveAutomationTarget(spec.Engine, spec.Protocol)
	if err != nil {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionInvalid, err)
	}
	displayMode := spec.DisplayMode
	if displayMode != "xvnc" && displayMode != "headless" && displayMode != "direct" {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: unsupported display mode", ErrSessionInvalid)
	}
	if spec.MaxSessions <= 0 {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: max sessions must be positive", ErrSessionInvalid)
	}
	if spec.TTLSeconds < 0 || spec.TTLSeconds != 0 && (spec.TTLSeconds < 60 || spec.TTLSeconds > 7200) {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: TTL must be between 60 and 7200 seconds", ErrSessionInvalid)
	}
	if spec.DisconnectGraceSeconds < 0 {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: disconnect grace cannot be negative", ErrSessionInvalid)
	}
	if err := ctx.Err(); err != nil {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionStartFailed, err)
	}
	sid := spec.SessionID
	if sid == "" {
		random := make([]byte, 12)
		if _, err := rand.Read(random); err != nil {
			return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionStartFailed, err)
		}
		sid = "sess-" + hex.EncodeToString(random)
	}
	if sid == "." || sid == ".." || filepath.Base(sid) != sid || filepath.VolumeName(sid) != "" || strings.ContainsAny(sid, `/\\<>:"|?*`) || strings.TrimSpace(sid) != sid || sid == "" || strings.ContainsRune(sid, 0) {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: invalid session ID", ErrSessionInvalid)
	}
	if spec.OSPersona == "" {
		spec.OSPersona = "linux"
	}
	if spec.TTLSeconds == 0 {
		spec.TTLSeconds = int(m.cfg.DefaultTTL / time.Second)
	}
	ttl := time.Duration(spec.TTLSeconds) * time.Second
	ttlLimit := min(m.cfg.MaxTTL, m.cfg.MaxSlideWindow)
	if ttl > ttlLimit {
		ttl = ttlLimit
	}
	grace := m.cfg.DefaultDisconnectGrace
	if spec.DisconnectGraceSeconds > 0 {
		graceSeconds := int64(spec.DisconnectGraceSeconds)
		maxDurationSeconds := int64((1<<63 - 1) / int64(time.Second))
		if graceSeconds > maxDurationSeconds {
			graceSeconds = maxDurationSeconds
		}
		grace = time.Duration(graceSeconds) * time.Second
	}
	proxy, err := parseProxyURL(spec.ProxyURL)
	if err != nil {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionInvalid, err)
	}
	proxy.UsernameSuffixMode = spec.ProxySuffixMode
	proxy.CAPEM = spec.ProxyCAPEM
	plugin := m.cfg.Plugins[engine]
	automationPlugin, ok := plugin.(engines.AutomationPlugin)
	if !ok || !slices.Contains(automationPlugin.ControlProtocols(), protocol) {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: automation plugin %q does not support protocol %q", ErrSessionInvalid, engine, protocol)
	}
	if err := m.checkSessionResources(spec.MinFreeMemMiB, spec.MinFreeDiskMiB); err != nil {
		return EphemeralSessionSummary{}, err
	}
	spec.Engine = engine
	spec.Protocol = protocol
	spec.DisplayMode = displayMode
	sessionDir := filepath.Join(m.cfg.RootDir, sid)
	sess := &ephemeralSession{
		phase: sessionStarting, sessionDir: sessionDir, runtimeDir: filepath.Join(sessionDir, "runtime"),
		profileDir: filepath.Join(sessionDir, "profile"), controlDir: filepath.Join(sessionDir, "control"),
		disconnectGrace: grace, conns: make(map[net.Conn]struct{}), exited: make(chan struct{}), ended: make(chan struct{}),
		startDone: make(chan struct{}),
	}
	capacityTimer := time.NewTimer(3 * time.Second)
	defer capacityTimer.Stop()
	capacityWaitExpired := false
	m.mu.Lock()
	for {
		if m.closed {
			m.mu.Unlock()
			return EphemeralSessionSummary{}, fmt.Errorf("%w: manager is closed", ErrSessionStartFailed)
		}
		if m.sessions[sid] != nil {
			m.mu.Unlock()
			return EphemeralSessionSummary{}, fmt.Errorf("%w: session ID already exists", ErrSessionInvalid)
		}
		if len(m.sessions) < spec.MaxSessions {
			break
		}
		var stopping <-chan struct{}
		for _, current := range m.sessions {
			if current.phase == sessionStopping {
				stopping = current.ended
				break
			}
		}
		if stopping == nil || capacityWaitExpired {
			m.mu.Unlock()
			return EphemeralSessionSummary{}, ErrSessionQuotaExceeded
		}
		m.mu.Unlock()
		select {
		case <-stopping:
		case <-ctx.Done():
			return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionStartFailed, ctx.Err())
		case <-capacityTimer.C:
			capacityWaitExpired = true
		}
		m.mu.Lock()
	}
	startCtx, cancel := context.WithCancel(ctx)
	sess.cancel = cancel
	m.sessions[sid] = sess
	m.mu.Unlock()
	defer sess.startDoneOnce.Do(func() { close(sess.startDone) })

	fail := func(err error, invalid bool) (EphemeralSessionSummary, error) {
		cancel()
		if sess.handle != nil {
			go m.watchExit(sid, sess)
			m.teardown(sid, sess)
			if invalid {
				return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionInvalid, err)
			}
			return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionStartFailed, err)
		}
		if sess.relay != nil {
			_ = sess.relay.Close()
		}
		_ = os.RemoveAll(sessionDir)
		m.mu.Lock()
		delete(m.sessions, sid)
		sess.phase = sessionEnded
		m.mu.Unlock()
		if invalid {
			return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionInvalid, err)
		}
		return EphemeralSessionSummary{}, fmt.Errorf("%w: %v", ErrSessionStartFailed, err)
	}
	for _, dir := range []string{sess.runtimeDir, sess.profileDir, sess.controlDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fail(err, false)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fail(err, false)
		}
	}
	resin := resinState{Sequence: 1, Active: true, RoundID: sid, AccountKey: spec.ProxyAccount}
	if m.cfg.Backend.IsolationTier() == 1 {
		encodedResin, err := json.Marshal(resin)
		if err != nil {
			return fail(err, false)
		}
		if err := writeControlState(sess.controlDir, string(encodedResin), time.Time{}); err != nil {
			return fail(err, false)
		}
	}
	relayConfigPath := filepath.Join(sess.controlDir, "relay-config.json")
	proxyAddr, relay, err := prepareSessionRelay(proxy, m.cfg.Backend.IsolationTier(), relayConfigPath, resin, false, 0)
	if err != nil {
		return fail(err, true)
	}
	sess.relay = relay
	displayDir := sess.runtimeDir
	if displayMode == "xvnc" {
		displayDir = filepath.Join(sess.runtimeDir, "display")
	}
	displayPlan, err := prepareDisplayPlan(displayMode, displayDir, spec.Display, true)
	if err != nil {
		return fail(err, true)
	}
	seedBytes := make([]byte, 8)
	if _, err := rand.Read(seedBytes); err != nil {
		return fail(err, false)
	}
	seed := binary.BigEndian.Uint64(seedBytes)
	if seed == 0 {
		seed = 1
	}
	userDataDir := sess.profileDir
	if m.cfg.Backend.IsolationTier() == 1 {
		userDataDir = "/profile"
	}
	persona := fptemplates.DeriveRoundPersona(sid, engine, sid, spec.ProxyAccount)
	persona.FingerprintSeed = seed
	launch, err := plugin.BuildLaunchSpec(engines.LaunchInput{
		Seed: seed, Persona: persona, Region: spec.Region, Display: spec.Display, OSPersona: spec.OSPersona,
		TargetOS: runtime.GOOS, ProxyAddr: proxyAddr, UserDataDir: userDataDir, Headless: displayMode == "headless", ControlProtocol: protocol,
	})
	if err != nil {
		return fail(err, true)
	}
	launch.Env = mergeEnv(displayPlan.Env, launch.Env)
	engineRoot := spec.EngineDir
	if engineRoot == "" {
		engineRoot = m.cfg.EngineRoot
	}
	handle, err := m.cfg.Backend.Start(startCtx, BackendStartSpec{
		BrowserID: sid, RuntimeDir: sess.runtimeDir, ProfileDir: sess.profileDir, ControlDir: sess.controlDir,
		EngineRoot: engineRoot, Engine: engine, OSPersona: spec.OSPersona, DisplayDriver: displayMode,
		Display: displayPlan, Launch: launch, EngineDisplay: spec.Display, Ephemeral: true,
	})
	if err != nil {
		return fail(err, false)
	}
	sess.handle = handle
	endpointPath := filepath.Join(sess.profileDir, launch.ControlEndpointFile)
	readyTimer := time.NewTimer(m.cfg.EndpointReadyTimeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	ready := false
	var readyErr error
	for !ready {
		select {
		case <-startCtx.Done():
			readyErr = startCtx.Err()
		case event, ok := <-handle.WaitExit():
			sess.exitedOnce.Do(func() { close(sess.exited) })
			readyErr = errors.New("browser exited before the control endpoint became ready")
			if ok && event.Err != nil {
				readyErr = fmt.Errorf("%w: %v", readyErr, event.Err)
			}
		case <-readyTimer.C:
			readyErr = errors.New("control endpoint did not become ready before the deadline")
		case <-ticker.C:
			encoded, readErr := os.ReadFile(endpointPath)
			if readErr != nil {
				continue
			}
			endpoint, parseErr := ParseControlEndpoint(protocol, encoded)
			if parseErr != nil {
				continue
			}
			if m.cfg.Backend.IsolationTier() == 1 {
				if _, statErr := os.Stat(filepath.Join(sess.runtimeDir, ControlSocketName)); statErr != nil {
					continue
				}
			}
			sess.endpoint = endpoint
			ready = true
		}
		if readyErr != nil {
			break
		}
	}
	readyTimer.Stop()
	ticker.Stop()
	if readyErr != nil {
		return fail(readyErr, false)
	}
	if displayMode == "xvnc" && m.cfg.Display != nil {
		m.cfg.Display.SetBackend(sid, displayauth.Backend{SocketPath: handle.DisplaySocketPath()})
	}
	createdAt := m.cfg.Now()
	sess.createdAt = createdAt
	sess.expiresAt = createdAt.Add(ttl)
	sess.maxExpiresAt = createdAt.Add(m.cfg.MaxTTL)
	if sess.expiresAt.After(sess.maxExpiresAt) {
		sess.expiresAt = sess.maxExpiresAt
	}
	sess.summary = EphemeralSessionSummary{
		SessionID: sid, Label: spec.Label, Engine: engine, Protocol: protocol, DisplayMode: displayMode,
		CreatedAt: createdAt.Unix(), ExpiresAt: sess.expiresAt.Unix(), HasView: displayMode == "xvnc",
	}
	m.mu.Lock()
	if sess.phase != sessionStarting || m.sessions[sid] != sess {
		m.mu.Unlock()
		return fail(errors.New("session was stopped during startup"), false)
	}
	select {
	case <-sess.exited:
		m.mu.Unlock()
		return fail(errors.New("browser exited during startup"), false)
	default:
	}
	sess.phase = sessionRunning
	sess.ttlTimer = time.AfterFunc(max(sess.expiresAt.Sub(m.cfg.Now()), 0), func() { m.teardown(sid, sess) })
	m.mu.Unlock()
	go m.watchExit(sid, sess)
	m.mu.Lock()
	summary := sess.summary
	summary.ActiveClients = sess.activeClients
	m.mu.Unlock()
	return summary, nil
}

func (m *SessionManager) watchExit(sid string, sess *ephemeralSession) {
	<-sess.handle.WaitExit()
	sess.exitedOnce.Do(func() { close(sess.exited) })
	m.mu.Lock()
	running := m.sessions[sid] == sess && sess.phase == sessionRunning
	m.mu.Unlock()
	if running {
		m.teardown(sid, sess)
	}
}

func (m *SessionManager) List() []EphemeralSessionSummary {
	m.mu.Lock()
	sessions := make([]EphemeralSessionSummary, 0, len(m.sessions))
	for _, sess := range m.sessions {
		if sess.phase != sessionRunning {
			continue
		}
		summary := sess.summary
		summary.ActiveClients = sess.activeClients
		sessions = append(sessions, summary)
	}
	m.mu.Unlock()
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].CreatedAt == sessions[j].CreatedAt {
			return sessions[i].SessionID < sessions[j].SessionID
		}
		return sessions[i].CreatedAt < sessions[j].CreatedAt
	})
	return sessions
}

func (m *SessionManager) Get(sid string) (EphemeralSessionSummary, bool) {
	m.mu.Lock()
	sess := m.sessions[sid]
	if sess == nil || sess.phase != sessionRunning {
		m.mu.Unlock()
		return EphemeralSessionSummary{}, false
	}
	summary := sess.summary
	summary.ActiveClients = sess.activeClients
	m.mu.Unlock()
	return summary, true
}

func (m *SessionManager) Extend(sid string, extendSeconds int) (EphemeralSessionSummary, error) {
	if extendSeconds <= 0 {
		return EphemeralSessionSummary{}, fmt.Errorf("%w: extension must be positive", ErrSessionInvalid)
	}
	m.mu.Lock()
	sess := m.sessions[sid]
	if sess == nil || sess.phase != sessionRunning {
		m.mu.Unlock()
		return EphemeralSessionSummary{}, ErrSessionNotFound
	}
	now := m.cfg.Now()
	base := sess.expiresAt
	if base.Before(now) {
		base = now
	}
	seconds := int64(extendSeconds)
	maxSlideSeconds := int64(m.cfg.MaxSlideWindow / time.Second)
	if seconds > maxSlideSeconds {
		seconds = maxSlideSeconds
	}
	next := base.Add(time.Duration(seconds) * time.Second)
	slideCap := now.Add(m.cfg.MaxSlideWindow)
	if next.After(slideCap) {
		next = slideCap
	}
	if next.After(sess.maxExpiresAt) {
		next = sess.maxExpiresAt
	}
	sess.expiresAt = next
	sess.summary.ExpiresAt = next.Unix()
	if sess.ttlTimer != nil {
		sess.ttlTimer.Stop()
	}
	sess.ttlTimer = time.AfterFunc(max(next.Sub(m.cfg.Now()), 0), func() { m.teardown(sid, sess) })
	summary := sess.summary
	summary.ActiveClients = sess.activeClients
	m.mu.Unlock()
	return summary, nil
}

func (m *SessionManager) endIfDisconnected(sid string, sess *ephemeralSession) {
	m.mu.Lock()
	if m.sessions[sid] != sess || sess.phase != sessionRunning || sess.activeClients != 0 {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	m.teardown(sid, sess)
}

func (m *SessionManager) Delete(ctx context.Context, sid string) error {
	m.mu.Lock()
	sess := m.sessions[sid]
	if sess == nil {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	starting := sess.phase == sessionStarting
	if starting && sess.cancel != nil {
		sess.cancel()
	}
	m.mu.Unlock()
	if starting {
		select {
		case <-sess.startDone:
		case <-ctx.Done():
			return ctx.Err()
		}
		m.mu.Lock()
		stillExists := m.sessions[sid] == sess
		m.mu.Unlock()
		if !stillExists {
			return nil
		}
	}
	m.teardown(sid, sess)
	return nil
}

func (m *SessionManager) teardown(sid string, sess *ephemeralSession) {
	sess.teardownOnce.Do(func() {
		m.mu.Lock()
		if sess.phase == sessionEnded {
			m.mu.Unlock()
			return
		}
		sess.phase = sessionStopping
		if sess.ttlTimer != nil {
			sess.ttlTimer.Stop()
		}
		if sess.disconnectTimer != nil {
			sess.disconnectTimer.Stop()
		}
		if sess.cancel != nil {
			sess.cancel()
		}
		conns := make([]net.Conn, 0, len(sess.conns))
		for conn := range sess.conns {
			conns = append(conns, conn)
		}
		m.mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		if sess.handle != nil {
			select {
			case <-sess.exited:
			default:
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				stopErr := sess.handle.RequestGracefulStop(ctx)
				cancel()
				if stopErr != nil {
					if killer, ok := sess.handle.(interface{ Kill() error }); ok {
						_ = killer.Kill()
					}
				}
			}
			<-sess.exited
		}
		if sess.relay != nil {
			_ = sess.relay.Close()
		}
		if sess.summary.HasView && m.cfg.Display != nil {
			m.cfg.Display.RemoveBackend(sid)
		}
		_ = os.RemoveAll(sess.sessionDir)
		m.mu.Lock()
		delete(m.sessions, sid)
		sess.phase = sessionEnded
		close(sess.ended)
		m.mu.Unlock()
		if m.cfg.OnSessionEnded != nil {
			m.cfg.OnSessionEnded(sid)
		}
	})
}

func (m *SessionManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	sessions := make([]string, 0, len(m.sessions))
	for sid := range m.sessions {
		sessions = append(sessions, sid)
	}
	m.mu.Unlock()
	for _, sid := range sessions {
		_ = m.Delete(context.Background(), sid)
	}
	return nil
}

func (m *SessionManager) Capabilities(displayDrivers []string) AutomationCapabilities {
	displayModes := []string{"headless"}
	if slices.Contains(displayDrivers, "xvnc") {
		displayModes = append(displayModes, "xvnc")
	}
	if slices.Contains(displayDrivers, "direct") {
		displayModes = append(displayModes, "direct")
	}
	engineProtocols := make(map[string][]string, len(m.cfg.Plugins))
	for name, plugin := range m.cfg.Plugins {
		automationPlugin, ok := plugin.(engines.AutomationPlugin)
		if !ok {
			continue
		}
		protocols := automationPlugin.ControlProtocols()
		if len(protocols) == 0 {
			continue
		}
		engineProtocols[name] = append([]string(nil), protocols...)
	}
	sessions := m.List()
	return AutomationCapabilities{
		EngineProtocols: engineProtocols,
		DisplayModes:    displayModes,
		ActiveSessions:  len(sessions),
		Sessions:        sessions,
	}
}

func (m *SessionManager) ProxyControlWS(w http.ResponseWriter, r *http.Request, sid string) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	sess := m.sessions[sid]
	if sess == nil || sess.phase != sessionRunning {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if sess.disconnectTimer != nil {
		sess.disconnectTimer.Stop()
		sess.disconnectTimer = nil
	}
	sess.activeClients++
	sess.summary.ActiveClients = sess.activeClients
	m.mu.Unlock()
	var clientConn net.Conn
	var backendConn net.Conn
	tracked := false
	defer func() {
		if tracked {
			m.mu.Lock()
			delete(sess.conns, clientConn)
			delete(sess.conns, backendConn)
			sess.activeClients--
			sess.summary.ActiveClients = sess.activeClients
			running := m.sessions[sid] == sess && sess.phase == sessionRunning
			if running && sess.activeClients == 0 && sess.disconnectGrace > 0 {
				sess.disconnectTimer = time.AfterFunc(sess.disconnectGrace, func() { m.endIfDisconnected(sid, sess) })
			}
			m.mu.Unlock()
			return
		}
		m.mu.Lock()
		sess.activeClients--
		sess.summary.ActiveClients = sess.activeClients
		running := m.sessions[sid] == sess && sess.phase == sessionRunning
		if running && sess.activeClients == 0 && sess.disconnectGrace > 0 {
			sess.disconnectTimer = time.AfterFunc(sess.disconnectGrace, func() { m.endIfDisconnected(sid, sess) })
		}
		m.mu.Unlock()
	}()
	controlPath := filepath.Join(sess.runtimeDir, ControlSocketName)
	var err error
	if _, statErr := os.Stat(controlPath); statErr == nil {
		backendConn, err = (&net.Dialer{}).DialContext(r.Context(), "unix", controlPath)
		if err != nil {
			http.Error(w, "control endpoint unavailable", http.StatusBadGateway)
			return
		}
	}
	if backendConn == nil {
		backendConn, err = sess.endpoint.DialLoopback(r.Context())
		if err != nil {
			http.Error(w, "control endpoint unavailable", http.StatusBadGateway)
			return
		}
	}
	defer backendConn.Close()
	outbound := r.Clone(r.Context())
	urlCopy := *r.URL
	outbound.URL = &urlCopy
	sess.endpoint.RewriteUpgrade(outbound)
	if err := outbound.Write(backendConn); err != nil {
		http.Error(w, "control endpoint unavailable", http.StatusBadGateway)
		return
	}
	backendReader := bufio.NewReader(backendConn)
	response, err := http.ReadResponse(backendReader, outbound)
	if err != nil {
		http.Error(w, "control endpoint unavailable", http.StatusBadGateway)
		return
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		for key, values := range response.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
		_ = response.Body.Close()
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijacking unavailable", http.StatusInternalServerError)
		return
	}
	clientConn, clientReader, err := hijacker.Hijack()
	if err != nil {
		return
	}
	m.mu.Lock()
	if m.sessions[sid] != sess || sess.phase != sessionRunning {
		m.mu.Unlock()
		_ = clientConn.Close()
		return
	}
	sess.conns[clientConn] = struct{}{}
	sess.conns[backendConn] = struct{}{}
	sess.summary.ActiveClients = sess.activeClients
	tracked = true
	m.mu.Unlock()
	if err := response.Write(clientConn); err != nil {
		_ = clientConn.Close()
		return
	}
	copyDone := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(backendConn, clientReader)
		copyDone <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, backendReader)
		copyDone <- struct{}{}
	}()
	<-copyDone
	_ = clientConn.Close()
	_ = backendConn.Close()
	<-copyDone
}
