package nodeweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func startTestNode(t *testing.T) *Server {
	t.Helper()
	node, err := New(Config{Dir: t.TempDir(), PanelOrigin: "http://127.0.0.1",
		RecoveryPassphrase: "test-node-recovery-passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	return node
}

type reattachTestBackend struct {
	handle noderuntime.InstanceHandle
}

func (*reattachTestBackend) Name() string       { return "docker" }
func (*reattachTestBackend) IsolationTier() int { return 2 }
func (*reattachTestBackend) Start(context.Context, noderuntime.BackendStartSpec) (noderuntime.InstanceHandle, error) {
	return nil, nil
}
func (backend *reattachTestBackend) Reattach(context.Context) ([]noderuntime.InstanceHandle, error) {
	return []noderuntime.InstanceHandle{backend.handle}, nil
}

type reattachTestHandle struct {
	id         string
	socketPath string
	exitEvents chan noderuntime.ExitEvent
	stopOnce   sync.Once
}

func (handle *reattachTestHandle) ID() string                             { return handle.id }
func (handle *reattachTestHandle) DisplaySocketPath() string              { return handle.socketPath }
func (*reattachTestHandle) DisplayEnv() string                            { return "" }
func (*reattachTestHandle) AutomationSocketPath() string                  { return "" }
func (handle *reattachTestHandle) WaitExit() <-chan noderuntime.ExitEvent { return handle.exitEvents }
func (handle *reattachTestHandle) RequestGracefulStop(context.Context) error {
	handle.stopOnce.Do(func() {
		handle.exitEvents <- noderuntime.ExitEvent{BrowserID: handle.id}
	})
	return nil
}

func TestNewRegistersDisplayBackendForReattachedBrowser(t *testing.T) {
	dir, err := os.MkdirTemp("", "bpn-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	store, err := sqlstore.OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	browserID := "br1"
	if err := store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	display := fptemplates.BuiltinDisplays()[0]
	fingerprintJSON, err := json.Marshal(noderuntime.FingerprintConfig{Display: display})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.FingerprintJSON = string(fingerprintJSON)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(dir, "runtime", browserID, "display")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "master-token"), []byte("reattached-master-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(runtimeDir, "view.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	var gotToken string
	unixServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("master-token")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("reattached-ok"))
	})}
	go func() { _ = unixServer.Serve(listener) }()
	t.Cleanup(func() { _ = unixServer.Close() })
	backend := &reattachTestBackend{handle: &reattachTestHandle{
		id: browserID, socketPath: socketPath, exitEvents: make(chan noderuntime.ExitEvent, 1),
	}}
	server, err := New(Config{
		Dir: dir, PanelOrigin: "http://127.0.0.1", RecoveryPassphrase: "test-node-recovery-passphrase",
		Backend: "docker", RuntimeBackend: backend, Store: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	code := server.display.IssueHandoff(browserID, "test-viewer", time.Minute)
	session, err := server.display.ExchangeHandoff(code)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/view/"+browserID+"/ping", nil)
	req.AddCookie(&http.Cookie{Name: "bp_viewer", Value: session.SessionID})
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "reattached-ok" {
		t.Fatalf("reattached view proxy = %d %q", rec.Code, rec.Body.String())
	}
	if gotToken != "reattached-master-token" {
		t.Fatalf("injected master token = %q", gotToken)
	}
}

func TestRemoteBackupKeepCountValidationAndRestore(t *testing.T) {
	node := startTestNode(t)
	if err := node.updateBackupSettings(backupConfig{Kind: "local", LocalDir: t.TempDir(), KeepCount: 31}, ""); err == nil {
		t.Fatal("backup keep count above 30 was accepted")
	}
	if err := node.updateBackupSettings(backupConfig{Kind: "local", LocalDir: t.TempDir(), KeepCount: 2}, ""); err != nil {
		t.Fatal(err)
	}
	sink, keepCount, err := configuredSink(node.store)
	if err != nil || sink == nil || keepCount != 2 {
		t.Fatalf("configured remote backup = %v, %d, %v", sink, keepCount, err)
	}
}

func TestNodeHeadlessRoutesReturnNotFound(t *testing.T) {
	node := startTestNode(t)
	for _, path := range []string{
		"/", "/login", "/logout", "/mcp", "/engines", "/presets", "/presets/templates",
		"/settings", "/settings/password", "/tokens", "/tokens/mint", "/favicon.ico", "/assets/uikit.css",
		"/view/handoff", "/browsers", "/browsers/browser-a", "/capsules/import", "/_center/mcp",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			recorder := httptest.NewRecorder()
			node.ServeHTTP(recorder, httptest.NewRequest(method, path, nil))
			if recorder.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404", method, path, recorder.Code)
			}
		}
	}
}

func TestNodeMCPTokenValidatorAcceptsOnlyTunnelToken(t *testing.T) {
	validator := nodeMCPTokenValidator{tunnelToken: "center-tunnel-secret"}
	claims, err := validator.ValidateBearer("center-tunnel-secret")
	if err != nil || claims.ID != "center-tunnel" || len(claims.Scopes) != 1 || claims.Scopes[0] != "*" {
		t.Fatalf("tunnel token claims = %#v, %v", claims, err)
	}
	for _, token := range []string{"", "bpnode1.local-token", "other-token"} {
		if _, err := validator.ValidateBearer(token); err == nil {
			t.Errorf("non-tunnel token %q was accepted", token)
		}
	}
}

func TestBrowserSnapshotContainsDisplayFieldsWithoutProxyCredentials(t *testing.T) {
	node := startTestNode(t)
	browserID := "browser-snapshot"
	if err := node.store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	proxyCipher, err := node.sealProxy(proxyConfig{Mode: localrelay.ModeSOCKS5, UpstreamAddr: "proxy.example:1080",
		Username: "snapshot-user", Password: "redact-this-password"})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(noderuntime.FingerprintConfig{Seed: 42, Region: fptemplates.BuiltinRegions()[0],
		Display: fptemplates.BuiltinDisplays()[0], OSPersona: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		*config = sqlstore.BrowserConfig{Name: "Snapshot browser", Engine: "chromix", EngineVersion: "157.0",
			DisplayDriver: "selkies", CacheMode: "local_cached", LeasePolicy: "strict_lease", ProxyCipher: proxyCipher,
			FingerprintJSON: string(fingerprint), ResinJSON: `{}`, PolicyJSON: `{}`, TagsJSON: `["safe"]`, Notes: "visible note"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	browser, err := node.store.LoadBrowser(browserID)
	if err != nil {
		t.Fatal(err)
	}
	snapshotJSON := node.browserSnapshotJSON(browser)
	if strings.Contains(snapshotJSON, "snapshot-user") || strings.Contains(snapshotJSON, "redact-this-password") {
		t.Fatalf("browser snapshot leaked proxy credentials: %s", snapshotJSON)
	}
	var snapshot struct {
		Name            string   `json:"name"`
		Engine          string   `json:"engine"`
		EngineVersion   string   `json:"engine_version"`
		DisplayDriver   string   `json:"display_driver"`
		RegionID        string   `json:"region_id"`
		RegionName      string   `json:"region_name"`
		Timezone        string   `json:"timezone"`
		OSPersona       string   `json:"os_persona"`
		DisplayID       string   `json:"display_id"`
		DisplayModeName string   `json:"display_mode_name"`
		Resolution      string   `json:"resolution"`
		ProxySummary    string   `json:"proxy_summary"`
		CacheMode       string   `json:"cache_mode"`
		RunState        string   `json:"run_state"`
		Tags            []string `json:"tags"`
		Notes           string   `json:"notes"`
	}
	if err := json.Unmarshal([]byte(snapshotJSON), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Name != "Snapshot browser" || snapshot.Engine != "chromix" || snapshot.EngineVersion != "157.0" ||
		snapshot.DisplayDriver != "selkies" || snapshot.RegionID != "region-us" || snapshot.RegionName == "" ||
		snapshot.Timezone != "America/New_York" || snapshot.OSPersona != "windows" || snapshot.DisplayID != "auto" ||
		snapshot.DisplayModeName == "" || snapshot.Resolution != "1280x720" || snapshot.ProxySummary != "socks5 proxy.example:1080" ||
		snapshot.CacheMode != "local_cached" || snapshot.RunState != "stopped" || len(snapshot.Tags) != 1 || snapshot.Notes != "visible note" {
		t.Fatalf("incomplete browser snapshot: %#v", snapshot)
	}
}

func TestNativeDisplayDriverEnvironmentIsIndependent(t *testing.T) {
	t.Setenv("BP_DIRECT_DISPLAY", "")
	t.Setenv("BP_XVNC_LAUNCHER", "xvnc-only")
	t.Setenv("BP_DISPLAY_LAUNCHER", "")
	t.Setenv("BP_SELKIES_LAUNCHER", "")
	backend, err := newRuntimeBackend(Config{EngineRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	native := backend.(*noderuntime.NativeBackend)
	if got := native.AvailableDisplayDrivers(); len(got) != 1 || got[0] != "xvnc" {
		t.Fatalf("Xvnc-only drivers = %v", got)
	}
	server := &Server{cfg: Config{RuntimeBackend: native}}
	if got := server.availableDisplayDrivers(); len(got) != 1 || got[0] != "xvnc" {
		t.Fatalf("reported Xvnc-only drivers = %v", got)
	}
	t.Setenv("BP_XVNC_LAUNCHER", "")
	t.Setenv("BP_DISPLAY_LAUNCHER", "")
	t.Setenv("BP_SELKIES_LAUNCHER", "selkies-only")
	backend, err = newRuntimeBackend(Config{EngineRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if got := backend.(*noderuntime.NativeBackend).AvailableDisplayDrivers(); len(got) != 1 || got[0] != "selkies" {
		t.Fatalf("Selkies-only drivers = %v", got)
	}
	t.Setenv("BP_SELKIES_LAUNCHER", "")
	backend, err = newRuntimeBackend(Config{EngineRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if got := backend.(*noderuntime.NativeBackend).AvailableDisplayDrivers(); len(got) != 2 {
		t.Fatalf("default drivers = %v", got)
	}
	t.Setenv("BP_DIRECT_DISPLAY", "1")
	backend, err = newRuntimeBackend(Config{EngineRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(backend.(*noderuntime.NativeBackend).AvailableDisplayDrivers(), ","); got != "direct" {
		t.Fatalf("opt-in direct display drivers = %s", got)
	}
	t.Setenv("BP_XVNC_LAUNCHER", "xvnc-only")
	backend, err = newRuntimeBackend(Config{EngineRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(backend.(*noderuntime.NativeBackend).AvailableDisplayDrivers(), ","); got != "direct,xvnc" {
		t.Fatalf("explicit launcher plus direct drivers = %s", got)
	}
}

func TestDirectBrowserIsExemptFromDisconnectedIdleStop(t *testing.T) {
	node := startTestNode(t)
	engineDir := filepath.Join(node.cfg.EngineRoot, "chromix")
	if err := os.MkdirAll(engineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engineDir, "chrome"), []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 60 &\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := node.store.CreateBrowser("direct-idle", 1); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(noderuntime.FingerprintConfig{
		Seed: 4, Persona: fptemplates.DeriveRoundPersona("direct-idle", "chromix", "round", ""),
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], OSPersona: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := json.Marshal(noderuntime.BrowserPolicy{IdleMode: "disconnected", IdleMinutes: 1})
	if err := node.store.UpdateBrowserConfig("direct-idle", func(config *sqlstore.BrowserConfig) error {
		config.Engine = "chromix"
		config.DisplayDriver = "direct"
		config.FingerprintJSON = string(fingerprint)
		config.PolicyJSON = string(policy)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := node.manager.Start(context.Background(), "direct-idle", noderuntime.UnlockMaterial{}); err != nil {
		t.Fatal(err)
	}
	node.stopIdleBrowsers(node.manager.StartedAt("direct-idle").Add(2 * time.Minute))
	if !node.manager.IsRunning("direct-idle") {
		t.Fatal("direct browser was stopped by disconnected idle policy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := node.manager.Stop(ctx, "direct-idle"); err != nil {
		t.Fatal(err)
	}
}

func TestMCPDispatchesDirectBrowserToProtocolTarget(t *testing.T) {
	root := t.TempDir()
	node, err := New(Config{Dir: root, PanelOrigin: "http://127.0.0.1", RecoveryPassphrase: "test-node-recovery-passphrase",
		Backend: "native", EngineRoot: filepath.Join(root, "engines"), RuntimeBackend: &protocolTargetTestBackend{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	if err := node.store.CreateBrowser("direct-protocol", 1); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(noderuntime.FingerprintConfig{
		Seed: 9, Persona: fptemplates.DeriveRoundPersona("direct-protocol", "chromix", "round", ""),
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], OSPersona: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.UpdateBrowserConfig("direct-protocol", func(config *sqlstore.BrowserConfig) error {
		config.Engine = "chromix"
		config.DisplayDriver = "direct"
		config.FingerprintJSON = string(fingerprint)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := node.manager.Start(context.Background(), "direct-protocol", noderuntime.UnlockMaterial{}); err != nil {
		t.Fatal(err)
	}
	target, err := (mcpTargets{server: node}).Target("direct-protocol")
	if err != nil {
		t.Fatal(err)
	}
	protocolTarget, ok := target.(*noderuntime.ProtocolTarget)
	if !ok {
		t.Fatalf("direct MCP target type = %T", target)
	}
	if capabilities := protocolTarget.Capabilities(); !capabilities.VisualInput || !capabilities.Lifecycle {
		t.Fatalf("direct MCP target capabilities = %+v", capabilities)
	}
}

func TestDirectBrowserPureManualModeDisablesControlPortAndGuardsFP5AndMCP(t *testing.T) {
	root := t.TempDir()
	backend := &capturingDirectBackend{}
	node, err := New(Config{Dir: root, PanelOrigin: "http://127.0.0.1", RecoveryPassphrase: "test-node-recovery-passphrase",
		Backend: "native", EngineRoot: filepath.Join(root, "engines"), RuntimeBackend: backend})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})

	createPure := func(id, engine string) {
		t.Helper()
		if err := node.store.CreateBrowser(id, 1); err != nil {
			t.Fatal(err)
		}
		fp, err := json.Marshal(noderuntime.FingerprintConfig{
			Seed: 17, Persona: fptemplates.DeriveRoundPersona(id, engine, "round", ""),
			Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], OSPersona: "macos",
		})
		if err != nil {
			t.Fatal(err)
		}
		pol, err := json.Marshal(noderuntime.BrowserPolicy{SessionMode: "persistent", DisableControlPort: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := node.store.UpdateBrowserConfig(id, func(config *sqlstore.BrowserConfig) error {
			config.Engine = engine
			config.DisplayDriver = "direct"
			config.FingerprintJSON = string(fp)
			config.PolicyJSON = string(pol)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := node.manager.Start(context.Background(), id, noderuntime.UnlockMaterial{}); err != nil {
			t.Fatalf("start %s (%s): %v", id, engine, err)
		}
		spec := backend.lastSpec(id)
		if spec.Launch.ControlProtocol != "" || spec.Launch.ControlEndpointFile != "" {
			t.Fatalf("pure manual %s unexpectedly enabled control protocol: %+v", engine, spec.Launch)
		}
		for _, arg := range spec.Launch.Args {
			if strings.Contains(arg, "remote-debugging-port") {
				t.Fatalf("pure manual %s passed remote debugging arg: %v", engine, spec.Launch.Args)
			}
		}
	}

	createPure("pure-chromix", "chromix")
	createPure("pure-camoufox", "camoufox")

	if _, err := node.manager.ProtocolTarget(context.Background(), "pure-chromix"); err == nil {
		t.Fatal("expected ProtocolTarget error in pure manual mode")
	}
	target, err := (mcpTargets{server: node}).Target("pure-chromix")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.Screenshot(context.Background()); err == nil || !strings.Contains(err.Error(), "纯净人工模式") {
		t.Fatalf("expected pure manual MCP error, got %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/_center/browsers/pure-chromix/fingerprint-check", bytes.NewReader([]byte(`{}`)))
	node.centerFingerprintCheck(rec, req, "pure-chromix")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "纯净人工模式") {
		t.Fatalf("expected 409 pure manual FP5 guard, got %d %s", rec.Code, rec.Body.String())
	}

	// Toggle pure manual mode OFF via policy and restart -> control port re-enables cleanly.
	if err := node.manager.Stop(context.Background(), "pure-chromix"); err != nil {
		t.Fatal(err)
	}
	stopDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(stopDeadline) {
		b, err := node.store.LoadBrowser("pure-chromix")
		if err == nil && b.RunState == "stopped" && !node.manager.IsRunning("pure-chromix") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	polOff, _ := json.Marshal(noderuntime.BrowserPolicy{
		SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", DiskWarnMode: "inherit", DisableControlPort: false,
	})
	polRec := httptest.NewRecorder()
	polReq := httptest.NewRequest(http.MethodPost, "/_center/browsers/pure-chromix/policy", bytes.NewReader(polOff))
	node.centerBrowserPolicy(polRec, polReq, "pure-chromix")
	if polRec.Code != http.StatusOK {
		t.Fatalf("disable pure manual mode status = %d %s", polRec.Code, polRec.Body.String())
	}
	if _, err := node.manager.Start(context.Background(), "pure-chromix", noderuntime.UnlockMaterial{}); err != nil {
		t.Fatal(err)
	}
	reEnabled := backend.lastSpec("pure-chromix")
	if reEnabled.Launch.ControlProtocol != "cdp" || reEnabled.Launch.ControlEndpointFile != "DevToolsActivePort" {
		t.Fatalf("expected CDP restored after disabling pure manual mode, got %+v", reEnabled.Launch)
	}
}

type capturingDirectBackend struct {
	mu    sync.Mutex
	specs map[string]noderuntime.BackendStartSpec
}

func (*capturingDirectBackend) Name() string       { return "native" }
func (*capturingDirectBackend) IsolationTier() int { return 2 }
func (*capturingDirectBackend) Reattach(context.Context) ([]noderuntime.InstanceHandle, error) {
	return nil, nil
}
func (b *capturingDirectBackend) Start(_ context.Context, spec noderuntime.BackendStartSpec) (noderuntime.InstanceHandle, error) {
	b.mu.Lock()
	if b.specs == nil {
		b.specs = make(map[string]noderuntime.BackendStartSpec)
	}
	b.specs[spec.BrowserID] = spec
	b.mu.Unlock()
	if spec.Launch.ControlEndpointFile != "" {
		endpointPath := filepath.Join(spec.ProfileDir, "engine-data", spec.Launch.ControlEndpointFile)
		if err := os.MkdirAll(filepath.Dir(endpointPath), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(endpointPath, []byte("1\n/devtools/browser/mock\n"), 0o600); err != nil {
			return nil, err
		}
	}
	return &protocolTargetTestHandle{id: spec.BrowserID, exited: make(chan noderuntime.ExitEvent, 1)}, nil
}
func (b *capturingDirectBackend) lastSpec(id string) noderuntime.BackendStartSpec {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.specs[id]
}

type protocolTargetTestBackend struct{}

func (*protocolTargetTestBackend) Name() string       { return "native" }
func (*protocolTargetTestBackend) IsolationTier() int { return 2 }
func (*protocolTargetTestBackend) Reattach(context.Context) ([]noderuntime.InstanceHandle, error) {
	return nil, nil
}
func (*protocolTargetTestBackend) Start(_ context.Context, spec noderuntime.BackendStartSpec) (noderuntime.InstanceHandle, error) {
	endpointPath := filepath.Join(spec.ProfileDir, "engine-data", spec.Launch.ControlEndpointFile)
	if err := os.MkdirAll(filepath.Dir(endpointPath), 0o700); err != nil {
		return nil, err
	}
	if spec.Launch.ControlProtocol != "cdp" {
		return nil, errors.New("test browser did not launch with CDP")
	}
	if err := os.WriteFile(endpointPath, []byte("1\n/devtools/browser/mock\n"), 0o600); err != nil {
		return nil, err
	}
	return &protocolTargetTestHandle{id: spec.BrowserID, exited: make(chan noderuntime.ExitEvent, 1)}, nil
}

type protocolTargetTestHandle struct {
	id       string
	exited   chan noderuntime.ExitEvent
	stopOnce sync.Once
}

func (handle *protocolTargetTestHandle) ID() string                             { return handle.id }
func (*protocolTargetTestHandle) DisplaySocketPath() string                     { return "" }
func (*protocolTargetTestHandle) DisplayEnv() string                            { return "" }
func (*protocolTargetTestHandle) AutomationSocketPath() string                  { return "" }
func (handle *protocolTargetTestHandle) WaitExit() <-chan noderuntime.ExitEvent { return handle.exited }
func (handle *protocolTargetTestHandle) RequestGracefulStop(context.Context) error {
	handle.stopOnce.Do(func() {
		handle.exited <- noderuntime.ExitEvent{BrowserID: handle.id, ExitedAt: time.Now()}
	})
	return nil
}

func TestDockerDisplayDriverImagesReportAvailableDrivers(t *testing.T) {
	t.Setenv("BP_DOCKER_WORKER_IMAGE_XVNC", "")
	t.Setenv("BP_DOCKER_WORKER_IMAGE_SELKIES", "")
	t.Setenv("BP_DOCKER_WORKER_IMAGE", "")
	t.Setenv("BP_DOCKER_DISPLAY_DRIVER", "")
	t.Setenv("BP_DOCKER_SOCKET", filepath.Join(t.TempDir(), "docker.sock"))
	t.Setenv("BP_HOST_DATA_DIR", " /host/node-data ")
	backend, err := newRuntimeBackend(Config{Backend: "docker", Dir: "/container/node-data"})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: Config{RuntimeBackend: backend}}
	if got := strings.Join(server.availableDisplayDrivers(), ","); got != "xvnc" {
		t.Fatalf("default Docker drivers = %s", got)
	}
	t.Setenv("BP_DOCKER_DISPLAY_DRIVER", "selkies")
	t.Setenv("BP_DOCKER_WORKER_IMAGE", "legacy-worker:test")
	backend, err = newRuntimeBackend(Config{Backend: "docker", Dir: "/container/node-data"})
	if err != nil {
		t.Fatal(err)
	}
	server.cfg.RuntimeBackend = backend
	if got := strings.Join(server.availableDisplayDrivers(), ","); got != "selkies" {
		t.Fatalf("legacy Selkies Docker driver = %s", got)
	}
	t.Setenv("BP_DOCKER_DISPLAY_DRIVER", "invalid")
	if _, err := newRuntimeBackend(Config{Backend: "docker", Dir: "/container/node-data"}); err == nil {
		t.Fatal("invalid Docker display driver was accepted")
	}
	t.Setenv("BP_DOCKER_DISPLAY_DRIVER", "")
	t.Setenv("BP_DOCKER_WORKER_IMAGE", "")
	t.Setenv("BP_DOCKER_WORKER_IMAGE_XVNC", "worker-xvnc:test")
	backend, err = newRuntimeBackend(Config{Backend: "docker", Dir: "/container/node-data"})
	if err != nil {
		t.Fatal(err)
	}
	server.cfg.RuntimeBackend = backend
	if got := strings.Join(server.availableDisplayDrivers(), ","); got != "xvnc" {
		t.Fatalf("Xvnc-only Docker drivers = %s", got)
	}
	t.Setenv("BP_DOCKER_WORKER_IMAGE_XVNC", "")
	t.Setenv("BP_DOCKER_WORKER_IMAGE_SELKIES", "worker-selkies:test")
	backend, err = newRuntimeBackend(Config{Backend: "docker", Dir: "/container/node-data"})
	if err != nil {
		t.Fatal(err)
	}
	server.cfg.RuntimeBackend = backend
	if got := strings.Join(server.availableDisplayDrivers(), ","); got != "selkies" {
		t.Fatalf("Selkies-only Docker drivers = %s", got)
	}
	t.Setenv("BP_DOCKER_WORKER_IMAGE_XVNC", "worker-xvnc:test")
	backend, err = newRuntimeBackend(Config{Backend: "docker", Dir: "/container/node-data"})
	if err != nil {
		t.Fatal(err)
	}
	server.cfg.RuntimeBackend = backend
	if got := strings.Join(server.availableDisplayDrivers(), ","); got != "xvnc,selkies" {
		t.Fatalf("dual-driver Docker drivers = %s", got)
	}
}

func TestNodeCenterControlEndpoints(t *testing.T) {
	node := startTestNode(t)
	handler := node.internalTunnelHandler()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(method, path, strings.NewReader(body)))
		return recorder
	}
	list := call(http.MethodGet, "/_center/engines", "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"engines":[]`) {
		t.Fatalf("engine list = %d %s", list.Code, list.Body.String())
	}
	saved := call(http.MethodPost, "/_center/engines", `{"engine":"chromix","version":"1.2"}`)
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), `"version":"1.2"`) {
		t.Fatalf("engine save = %d %s", saved.Code, saved.Body.String())
	}
	deleted := call(http.MethodPost, "/_center/engines/delete", `{"engine":"chromix","version":"1.2"}`)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("engine delete = %d", deleted.Code)
	}
	backupDir := filepath.Join(t.TempDir(), "backup")
	backup := call(http.MethodPost, "/_center/backup", `{"kind":"local","local_dir":"`+backupDir+`"}`)
	if backup.Code != http.StatusNoContent {
		t.Fatalf("backup config = %d %s", backup.Code, backup.Body.String())
	}
	passphrase := call(http.MethodPost, "/_center/passphrase", `{"passphrase":"node replacement passphrase"}`)
	if passphrase.Code != http.StatusNoContent {
		t.Fatalf("passphrase update = %d %s", passphrase.Code, passphrase.Body.String())
	}
	short := call(http.MethodPost, "/_center/passphrase", `{"passphrase":"short"}`)
	if short.Code != http.StatusBadRequest {
		t.Fatalf("short passphrase = %d", short.Code)
	}
	report := call(http.MethodPost, "/_center/report-now", "{}")
	if report.Code != http.StatusBadGateway {
		t.Fatalf("report without enrollment = %d", report.Code)
	}
	mcp := call(http.MethodPost, "/_center/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if mcp.Code != http.StatusOK || mcp.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("tunneled MCP initialize = %d %s", mcp.Code, mcp.Body.String())
	}
}

func TestDirectViewerExpiredRedirectAndGuards(t *testing.T) {
	node := startTestNode(t)
	enrollment, err := json.Marshal(centerEnrollment{
		CenterURL: "https://internal-center.example",
		NodeID:    "node-redirect",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.SetSetting("enrollment_json", string(enrollment)); err != nil {
		t.Fatal(err)
	}
	if got := node.centerPanelOrigin(); got != "https://internal-center.example" {
		t.Fatalf("fallback centerPanelOrigin = %q", got)
	}
	if err := node.store.SetSetting("center_origin", "https://panel.example/"); err != nil {
		t.Fatal(err)
	}
	if got := node.centerPanelOrigin(); got != "https://panel.example" {
		t.Fatalf("preferred centerPanelOrigin = %q", got)
	}

	// Browser HTML navigation without cookie redirects to center re-handoff.
	htmlReq := httptest.NewRequest(http.MethodGet, "/view/br-main-2/", nil)
	htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	htmlRec := httptest.NewRecorder()
	node.ServeHTTP(htmlRec, htmlReq)
	if htmlRec.Code != http.StatusSeeOther ||
		htmlRec.Header().Get("Location") != "https://panel.example/view/br-main-2/?direct=1" ||
		htmlRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("html redirect = %d loc=%q cache=%q", htmlRec.Code, htmlRec.Header().Get("Location"), htmlRec.Header().Get("Cache-Control"))
	}

	// Stale/expired cookie on HTML navigation also redirects seamlessly.
	staleReq := httptest.NewRequest(http.MethodGet, "/view/br-main-2/index.html", nil)
	staleReq.Header.Set("Accept", "text/html")
	staleReq.AddCookie(&http.Cookie{Name: "bp_viewer", Value: "expired-session"})
	staleRec := httptest.NewRecorder()
	node.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusSeeOther || staleRec.Header().Get("Location") != "https://panel.example/view/br-main-2/?direct=1" {
		t.Fatalf("stale cookie html redirect = %d loc=%q", staleRec.Code, staleRec.Header().Get("Location"))
	}

	// Non-HTML, subresource, widget API, WebSocket, and POST requests keep returning 401.
	nonRedirectCases := []struct {
		name   string
		method string
		path   string
		accept string
		ws     bool
	}{
		{name: "api_root", method: http.MethodGet, path: "/view/br-main-2/", accept: "application/json"},
		{name: "no_accept", method: http.MethodGet, path: "/view/br-main-2/", accept: ""},
		{name: "subresource", method: http.MethodGet, path: "/view/br-main-2/app.js", accept: "text/html"},
		{name: "widget_api", method: http.MethodGet, path: "/view/br-main-2/_bp/collab", accept: "text/html"},
		{name: "websocket", method: http.MethodGet, path: "/view/br-main-2/", accept: "text/html", ws: true},
		{name: "post_root", method: http.MethodPost, path: "/view/br-main-2/", accept: "text/html"},
	}
	for _, tc := range nonRedirectCases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.accept != "" {
			req.Header.Set("Accept", tc.accept)
		}
		if tc.ws {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		rec := httptest.NewRecorder()
		node.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s returned %d, want 401", tc.name, rec.Code)
		}
	}
}
