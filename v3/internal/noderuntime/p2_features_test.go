package noderuntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/sqlstore"
)

func TestEnginesStartURLAndCacheLimit(t *testing.T) {
	region := fptemplates.BuiltinRegions()[0]
	display := fptemplates.BuiltinDisplays()[0]
	chromixSpec, err := (engines.ChromixPlugin{}).BuildLaunchSpec(engines.LaunchInput{
		Seed: 12345, Region: region, Display: display, OSPersona: "windows",
		ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/p",
		StartURL: "https://example.com/shop", CacheLimitMiB: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(chromixSpec.Args, " ")
	if !strings.Contains(joined, "--disk-cache-size=268435456") || !strings.Contains(joined, "--media-cache-size=268435456") || chromixSpec.Args[len(chromixSpec.Args)-1] != "https://example.com/shop" {
		t.Fatalf("chromix args = %v", chromixSpec.Args)
	}
	camoSpec, err := (engines.CamoufoxPlugin{}).BuildLaunchSpec(engines.LaunchInput{
		Seed: 12345, Region: region, Display: display, OSPersona: "linux",
		ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/p",
		StartURL: "https://example.org", CacheLimitMiB: 128,
	})
	if err != nil {
		t.Fatal(err)
	}
	if camoSpec.Args[len(camoSpec.Args)-1] != "https://example.org" || !strings.Contains(camoSpec.Env["CAMOU_PREFS_1"], `"browser.cache.disk.capacity":131072`) {
		t.Fatalf("camoufox spec args=%v env=%v", camoSpec.Args, camoSpec.Env)
	}
}

func TestCleanCacheSnapshotsRollbackAndAccountRound(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlstore.OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, sigPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := capsule.Signer{SigKeyID: "test-signer", PrivateKey: sigPriv}
	vault, err := capsule.GenerateVaultKey("k1", "p2-test-recovery-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	privKey := append([]byte(nil), vault.PrivateKey...)
	backend := &stubBackend{}
	manager, err := NewManager(ManagerConfig{
		Signer: signer, VaultPub: vault.PublicOnly(), EncKeyID: "k1", Store: store,
		Backend: backend, EngineRoot: filepath.Join(dir, "engines"),
		ProfileRoot: filepath.Join(dir, "profiles"), RuntimeRoot: filepath.Join(dir, "runtime"),
		CapsulesDir: filepath.Join(dir, "capsules"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	// 1. Persistent browser: CleanBrowserCache preserves cookies while deleting cache dirs,
	//    and Named Snapshot + Rollback keeps state_seq strictly monotonic.
	browserID := "br-p2-snap"
	if err := store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig(browserID, func(cfg *sqlstore.BrowserConfig) error {
		cfg.Name = "P2 Snap"
		cfg.Engine = "chromix"
		cfg.DisplayDriver = "xvnc"
		cfg.CacheMode = "local_cached"
		cfg.LeasePolicy = "offline_autonomous"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	engineData := filepath.Join(dir, "profiles", browserID, "engine-data")
	cookieFile := filepath.Join(engineData, "Default", "Cookies")
	cacheFile := filepath.Join(engineData, "Default", "Cache", "blob.bin")
	gpuFile := filepath.Join(engineData, "Default", "GPUCache", "gpu.bin")
	for _, p := range []string{cookieFile, cacheFile, gpuFile} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cookieFile, []byte("v1-cookies"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cacheFile, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gpuFile, make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}

	freed, err := manager.CleanBrowserCache(browserID)
	if err != nil || freed < 6144 {
		t.Fatalf("CleanBrowserCache freed=%d err=%v", freed, err)
	}
	if got, err := os.ReadFile(cookieFile); err != nil || string(got) != "v1-cookies" {
		t.Fatalf("cookies damaged after cache clean: %q %v", got, err)
	}
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatalf("cache file still exists: %v", err)
	}

	snap1, err := manager.CreateNamedSnapshot(browserID, "clean baseline")
	if err != nil || snap1.StateSeq != 1 {
		t.Fatalf("CreateNamedSnapshot = %#v %v", snap1, err)
	}
	if err := os.WriteFile(cookieFile, []byte("v2-mutated"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap2, err := manager.CreateNamedSnapshot(browserID, "after mutation")
	if err != nil || snap2.StateSeq != 2 {
		t.Fatalf("second snapshot = %#v %v", snap2, err)
	}

	// Unwrap DEK from snap1 capsule and restore it; state_seq must advance to 3!
	snapFile, err := os.Open(filepath.Join(dir, "capsules", browserID, capsuleFileName(snap1.StateSeq)))
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := capsule.InspectHeader(snapFile)
	snapFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := capsule.UnwrapDEK(hdr, privKey)
	if err != nil {
		t.Fatal(err)
	}
	newSeq, err := manager.RestoreNamedSnapshot(browserID, snap1.StateSeq, UnlockMaterial{DEK: dek})
	if err != nil || newSeq != 3 {
		t.Fatalf("RestoreNamedSnapshot newSeq=%d err=%v", newSeq, err)
	}
	if got, err := os.ReadFile(cookieFile); err != nil || string(got) != "v1-cookies" {
		t.Fatalf("restored cookie = %q %v", got, err)
	}
	if err := manager.DeleteNamedSnapshot(browserID, snap2.StateSeq); err != nil {
		t.Fatal(err)
	}
	pinned, err := store.ListPinnedSnapshots(browserID)
	if err != nil || len(pinned) != 1 || pinned[0].StateSeq != 1 {
		t.Fatalf("remaining pinned = %#v %v", pinned, err)
	}

	// 2. Account Round mode uses ephemeral round-profile and never pollutes baseline capsule.
	roundID := "br-p2-round"
	if err := store.CreateBrowser(roundID, 1); err != nil {
		t.Fatal(err)
	}
	policyBytes, _ := json.Marshal(BrowserPolicy{SessionMode: "account_round", IdleMode: "inherit", CacheLimitMode: "inherit"})
	if err := store.UpdateBrowserConfig(roundID, func(cfg *sqlstore.BrowserConfig) error {
		cfg.Name = "Round Browser"
		cfg.Engine = "chromix"
		cfg.DisplayDriver = "xvnc"
		cfg.CacheMode = "local_cached"
		cfg.LeasePolicy = "offline_autonomous"
		cfg.PolicyJSON = string(policyBytes)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	status, err := manager.OpenAccountRound(context.Background(), roundID, "r-101", "acct-alpha", UnlockMaterial{})
	if err != nil || !status.Active || !status.Running || status.AccountKey != "acct-alpha" {
		t.Fatalf("OpenAccountRound = %#v %v", status, err)
	}
	roundDir := filepath.Join(dir, "runtime", roundID, "round-profile")
	if _, err := os.Stat(roundDir); err != nil {
		t.Fatalf("ephemeral round-profile missing: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closed, err := manager.CloseAccountRound(ctx, roundID)
	if err != nil || closed.Active || closed.Running {
		t.Fatalf("CloseAccountRound = %#v %v", closed, err)
	}
	if _, err := os.Stat(roundDir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral round-profile was not cleaned on close: %v", err)
	}
}

type stubBackend struct{}

func (*stubBackend) Name() string                                       { return "stub" }
func (*stubBackend) IsolationTier() int                                 { return 2 }
func (*stubBackend) Reattach(context.Context) ([]InstanceHandle, error) { return nil, nil }

func (*stubBackend) Start(_ context.Context, spec BackendStartSpec) (InstanceHandle, error) {
	return &stubHandle{id: spec.BrowserID, sock: spec.Display.SocketPath, events: make(chan ExitEvent, 1)}, nil
}

type stubHandle struct {
	id     string
	sock   string
	events chan ExitEvent
}

func (h *stubHandle) ID() string                   { return h.id }
func (h *stubHandle) DisplaySocketPath() string    { return h.sock }
func (*stubHandle) DisplayEnv() string             { return "" }
func (h *stubHandle) AutomationSocketPath() string { return "" }
func (h *stubHandle) WaitExit() <-chan ExitEvent   { return h.events }
func (h *stubHandle) RequestGracefulStop(context.Context) error {
	select {
	case h.events <- ExitEvent{BrowserID: h.id, ExitedAt: time.Now()}:
		close(h.events)
	default:
	}
	return nil
}
