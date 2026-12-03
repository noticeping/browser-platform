package noderuntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/sqlstore"
)

func TestSealImportedLocalCapsuleUsesNodeVaultWithoutOutbox(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.CreateBrowser("imported", 4); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig("imported", func(config *sqlstore.BrowserConfig) error {
		config.Name = "Imported browser"
		config.Engine = "chromix"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("target-enc-key", "target node recovery passphrase")
	if err != nil {
		t.Fatal(err)
	}
	privateKey := append([]byte(nil), vault.PrivateKey...)
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	engineRoot := filepath.Join(root, "engines")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{
		Signer: capsule.Signer{SigKeyID: "target-sig", PrivateKey: signerKey}, VaultPub: vault.PublicOnly(), EncKeyID: "target-enc-key",
		Store: store, Backend: &stubBackend{}, EngineRoot: engineRoot, ProfileRoot: filepath.Join(root, "profiles"),
		RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	profileDir := filepath.Join(root, "profiles", "imported")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Cookies"), []byte("imported profile"), 0o600); err != nil {
		t.Fatal(err)
	}
	capsulePath, digest, err := manager.SealImportedLocalCapsule("imported", profileDir, 11)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(capsulePath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("capsule digest = %q, want %x", digest, sum)
	}
	header, err := capsule.InspectHeader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if header.EncKeyID != "target-enc-key" || header.StateSeq != 11 {
		t.Fatalf("local capsule header = %#v", header)
	}
	dek, err := capsule.UnwrapDEK(header, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := capsule.InspectManifestWithDEK(bytes.NewReader(data), dek)
	clear(dek)
	if err != nil || manifest.BrowserID != "imported" || manifest.Name != "Imported browser" {
		t.Fatalf("local capsule manifest = %#v, %v", manifest, err)
	}
	pending, err := store.PendingOutbox()
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending node outbox = %#v, %v", pending, err)
	}
	pendingCenter, err := store.PendingCenterOutbox()
	if err != nil || len(pendingCenter) != 0 {
		t.Fatalf("pending center outbox = %#v, %v", pendingCenter, err)
	}
	browser, err := store.LoadBrowser("imported")
	if err != nil || browser.StateSeq != 0 || browser.RunState != "stopped" {
		t.Fatalf("browser state changed during local reseal = %#v, %v", browser, err)
	}
}

func TestManagerCapsulePreservesRuntimeConfiguration(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.CreateBrowser("manifest-browser", 1); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(FingerprintConfig{Seed: 17, Persona: fptemplates.DeriveRoundPersona("manifest-browser", "chromix", "test", ""),
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], OSPersona: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig("manifest-browser", func(config *sqlstore.BrowserConfig) error {
		config.Name = "Manifest browser"
		config.Engine = "chromix"
		config.DisplayDriver = "selkies"
		config.CacheMode = "ephemeral_cache"
		config.LeasePolicy = "strict_lease"
		config.TagsJSON = `["vip","hk"]`
		config.FingerprintJSON = string(fingerprint)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("manifest-key", "manifest capsule passphrase")
	if err != nil {
		t.Fatal(err)
	}
	privateVaultKey := append([]byte(nil), vault.PrivateKey...)
	vault.PublicOnly()
	engineRoot := filepath.Join(root, "engines")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engineRoot, "browser.sh"), []byte("#!/bin/sh\nmkdir -p \"$BP_PROFILE_DIR\"\nprintf 'manifest-cookie' > \"$BP_PROFILE_DIR/Cookies\"\ntrap 'exit 0' INT TERM\nwhile :; do sleep 0.05; done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot, SelkiesCommand: displayCommand(), XvncCommand: displayCommand()})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{Signer: capsule.Signer{SigKeyID: "manifest-signer", PrivateKey: signerKey}, VaultPub: vault,
		EncKeyID: "manifest-key", Store: store, Backend: backend, EngineRoot: engineRoot,
		ProfileRoot: filepath.Join(root, "profiles"), RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
		Plugins: map[string]engines.Plugin{"chromix": testPlugin{}}, LeaseTTL: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	handle, err := manager.Start(context.Background(), "manifest-browser", UnlockMaterial{})
	if err != nil {
		t.Fatal(err)
	}
	waitContents(t, filepath.Join(root, "profiles", "manifest-browser", "Cookies"), "manifest-cookie")
	stop(t, handle)
	waitSeq(t, store, "manifest-browser", 1)
	header, err := manager.InspectLatestCapsuleHeader("manifest-browser")
	if err != nil {
		t.Fatal(err)
	}
	dek, err := capsule.UnwrapDEK(header, privateVaultKey)
	if err != nil {
		t.Fatal(err)
	}
	capsulePath := filepath.Join(root, "capsules", "manifest-browser", capsuleFileName(1))
	file, err := os.Open(capsulePath)
	if err != nil {
		clear(dek)
		t.Fatal(err)
	}
	opened, openErr := capsule.OpenWithDEK(file, dek, t.TempDir(), capsule.Limits{})
	file.Close()
	clear(dek)
	if openErr != nil {
		t.Fatal(openErr)
	}
	if opened.Manifest.CacheMode != "ephemeral_cache" || opened.Manifest.LeasePolicy != "strict_lease" ||
		!reflect.DeepEqual(opened.Manifest.Tags, []string{"vip", "hk"}) || opened.Manifest.OSPersona != "windows" {
		t.Fatalf("sealed capsule manifest lost browser configuration: %#v", opened.Manifest)
	}
}

func TestWriteControlStateNormalizesResinDefaultsAndPreservesInactive(t *testing.T) {
	for _, test := range []struct {
		name     string
		input    string
		sequence uint64
		active   bool
	}{
		{name: "defaults", input: `{"round_id":"","account_key":""}`, sequence: 1, active: true},
		{name: "explicitly inactive", input: `{"sequence":2,"active":false}`, sequence: 2, active: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := writeControlState(dir, test.input, time.Time{}); err != nil {
				t.Fatal(err)
			}
			encoded, err := os.ReadFile(filepath.Join(dir, "resin-state.json"))
			if err != nil {
				t.Fatal(err)
			}
			var state resinState
			if err := json.Unmarshal(encoded, &state); err != nil {
				t.Fatal(err)
			}
			if state.Sequence != test.sequence || state.Active != test.active {
				t.Fatalf("resin state = %#v", state)
			}
		})
	}
}

func TestCleanStaleProfileLocks(t *testing.T) {
	profileDir := t.TempDir()
	engineDataDir := filepath.Join(profileDir, "engine-data")
	dirs := []string{profileDir, engineDataDir}
	lockNames := []string{"SingletonLock", "SingletonCookie", "SingletonSocket", ".parentlock", "parent.lock", "lock"}
	if err := os.MkdirAll(engineDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	localStatePath := filepath.Join(engineDataDir, "Local State")
	if err := os.WriteFile(localStatePath, []byte("retained profile data"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, danglingSymlinks := range []bool{true, false} {
		for _, dir := range dirs {
			for _, lockName := range lockNames {
				lockPath := filepath.Join(dir, lockName)
				if danglingSymlinks {
					if err := os.Symlink(filepath.Join(profileDir, "missing-target"), lockPath); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if err := os.WriteFile(lockPath, []byte("stale lock"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := cleanStaleProfileLocks(profileDir); err != nil {
			t.Fatal(err)
		}
		for _, dir := range dirs {
			for _, lockName := range lockNames {
				if _, err := os.Lstat(filepath.Join(dir, lockName)); !os.IsNotExist(err) {
					t.Errorf("stale lock %s remains or could not be checked: %v", filepath.Join(dir, lockName), err)
				}
			}
		}
	}
	if data, err := os.ReadFile(localStatePath); err != nil || string(data) != "retained profile data" {
		t.Fatalf("Local State = %q, %v", data, err)
	}
}

type testPlugin struct{}

func (testPlugin) Name() string { return "test" }
func (testPlugin) BuildLaunchSpec(input engines.LaunchInput) (engines.LaunchSpec, error) {
	return engines.LaunchSpec{ExecutableRel: "browser.sh", Env: map[string]string{
		"PROXY_ADDR": input.ProxyAddr, "USER_DATA_DIR": input.UserDataDir,
	}}, nil
}

func TestBundledFontconfig(t *testing.T) {
	t.Run("chromix", func(t *testing.T) {
		root := t.TempDir()
		engineDir := filepath.Join(root, "chromix")
		runtimeDir := filepath.Join(root, "runtime")
		fontDir := filepath.Join(engineDir, "fonts")
		if err := os.MkdirAll(fontDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		template := `<fontconfig><dir>@FONTS_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>`
		if err := os.WriteFile(filepath.Join(fontDir, "fonts.conf.template"), []byte(template), 0o600); err != nil {
			t.Fatal(err)
		}
		cjkDir := t.TempDir()
		prevCJK := systemCJKFontDirs
		systemCJKFontDirs = []string{cjkDir}
		t.Cleanup(func() { systemCJKFontDirs = prevCJK })
		launchEnv := make(map[string]string)
		if err := ConfigureBundledFontconfig(filepath.Join(engineDir, "chrome"), runtimeDir, "linux", launchEnv); err != nil {
			t.Fatal(err)
		}
		config, err := os.ReadFile(launchEnv["FONTCONFIG_FILE"])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(config), fontDir) || !strings.Contains(string(config), "<dir>"+cjkDir+"</dir>") || strings.Contains(string(config), "@FONTS_DIR@") || !strings.Contains(string(config), filepath.Join(runtimeDir, "fontcache")) || strings.Contains(string(config), "@CACHE_DIR@") {
			t.Fatalf("Chromix fontconfig = %s", config)
		}
		if _, err := os.Stat(filepath.Join(runtimeDir, "fontcache")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("camoufox", func(t *testing.T) {
		root := t.TempDir()
		engineDir := filepath.Join(root, "camoufox")
		runtimeDir := filepath.Join(root, "runtime")
		fontRoot := filepath.Join(engineDir, "fonts")
		groupW := filepath.Join(fontRoot, "W")
		groupMW := filepath.Join(fontRoot, "MW")
		groupM := filepath.Join(fontRoot, "M")
		configDir := filepath.Join(engineDir, "fontconfig", "windows")
		for _, dir := range []string{runtimeDir, groupW, groupMW, groupM, configDir} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		groups := `{"readBy":{"win":["MW","W"],"mac":["M","MW"]}}`
		if err := os.WriteFile(filepath.Join(fontRoot, "groups.json"), []byte(groups), 0o600); err != nil {
			t.Fatal(err)
		}
		fontconfig := `<fontconfig><dir prefix="cwd">fonts</dir></fontconfig>`
		if err := os.WriteFile(filepath.Join(configDir, "fonts.conf"), []byte(fontconfig), 0o600); err != nil {
			t.Fatal(err)
		}
		cjkDir := t.TempDir()
		prevCJK := systemCJKFontDirs
		systemCJKFontDirs = []string{cjkDir}
		t.Cleanup(func() { systemCJKFontDirs = prevCJK })
		launchEnv := make(map[string]string)
		if err := ConfigureBundledFontconfig(filepath.Join(engineDir, "camoufox"), runtimeDir, "windows", launchEnv); err != nil {
			t.Fatal(err)
		}
		config, err := os.ReadFile(launchEnv["FONTCONFIG_FILE"])
		if err != nil {
			t.Fatal(err)
		}
		if string(config) != "<fontconfig><dir>"+groupMW+"</dir><dir>"+groupW+"</dir><dir>"+cjkDir+"</dir></fontconfig>" {
			t.Fatalf("Camoufox fontconfig = %s", config)
		}
	})
}

func TestRuntimeMatrixSealRestartAndDockerSafety(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("enc-v1", "A-long-valid-passphrase-2026")
	if err != nil {
		t.Fatal(err)
	}
	vault.PublicOnly()
	engineRoot := filepath.Join(root, "engines")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nmkdir -p \"$BP_PROFILE_DIR\"\nif [ ! -f \"$BP_PROFILE_DIR/Cookies\" ]; then printf 'retained-cookie' > \"$BP_PROFILE_DIR/Cookies\"; fi\ntrap 'exit 0' INT TERM\nwhile :; do sleep 0.05; done\n"
	if err := os.WriteFile(filepath.Join(engineRoot, "browser.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	dockerEngine := &testContainerEngine{script: script, processes: make(map[string]*testContainer)}
	docker, err := NewDockerBackend(DockerBackendConfig{GuardRelayImage: "relay:test", WorkerImages: map[string]string{"xvnc": "worker-xvnc:test", "selkies": "worker-selkies:test"}, ContainerEngine: dockerEngine})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(docker.AvailableDisplayDrivers(), ","); got != "xvnc,selkies" {
		t.Fatalf("Docker available display drivers = %s", got)
	}
	native, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot, SelkiesCommand: displayCommand(), XvncCommand: displayCommand()})
	if err != nil {
		t.Fatal(err)
	}
	for _, backend := range []RuntimeBackend{docker, native} {
		for _, display := range []string{"selkies", "xvnc"} {
			for _, engine := range []string{"chromix", "camoufox"} {
				id := strings.Join([]string{backend.Name(), display, engine}, "-")
				if err := store.CreateBrowser(id, 1); err != nil {
					t.Fatal(err)
				}
				displayConfig := fptemplates.BuiltinDisplays()[0]
				if display == "xvnc" {
					displayConfig = fptemplates.BuiltinDisplays()[1]
				}
				fingerprint, err := json.Marshal(FingerprintConfig{Seed: 7, Persona: fptemplates.DeriveRoundPersona(id, engine, "round", ""), Region: fptemplates.BuiltinRegions()[0], Display: displayConfig})
				if err != nil {
					t.Fatal(err)
				}
				if err := store.UpdateBrowserConfig(id, func(config *sqlstore.BrowserConfig) error {
					config.Engine = engine
					config.EngineVersion = "test"
					config.DisplayDriver = display
					config.CacheMode = "local_cached"
					config.LeasePolicy = "offline_autonomous"
					config.FingerprintJSON = string(fingerprint)
					config.ResinJSON = "{\"sequence\":1,\"active\":true,\"round_id\":\"round\"}"
					if backend.Name() == "docker" {
						proxyJSON, err := json.Marshal(proxyConfig{Mode: "socks5", UpstreamAddr: "127.0.0.1:1080", Username: "relay-user", Password: "relay-password"})
						if err != nil {
							return err
						}
						config.ProxyCipher, err = store.SealSecret(string(proxyJSON))
						if err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				manager, err := NewManager(ManagerConfig{
					Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault, EncKeyID: "enc-v1",
					Store: store, Backend: backend, EngineRoot: engineRoot, ProfileRoot: filepath.Join(root, "profiles"),
					RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
					Plugins: map[string]engines.Plugin{"chromix": testPlugin{}, "camoufox": testPlugin{}},
				})
				if err != nil {
					t.Fatal(err)
				}
				handle, err := manager.Start(context.Background(), id, UnlockMaterial{})
				if err != nil {
					t.Fatalf("start %s: %v", id, err)
				}
				if backend.Name() == "docker" {
					assertWorkerSpec(t, dockerEngine, id)
					controlPath := filepath.Join(root, "runtime", id, "control", "relay-config.json")
					info, err := os.Stat(controlPath)
					if err != nil || info.Mode().Perm() != 0o600 {
						t.Fatalf("relay config file mode = %v, %v", info, err)
					}
					relayConfig, err := os.ReadFile(controlPath)
					if err != nil {
						t.Fatal(err)
					}
					var storedProxy proxyConfig
					if decodeErr := json.Unmarshal(relayConfig, &storedProxy); decodeErr != nil || storedProxy.Username != "relay-user" || storedProxy.Password != "relay-password" {
						t.Fatalf("relay config proxy = %#v, %v", storedProxy, decodeErr)
					}
					handles, err := backend.Reattach(context.Background())
					if err != nil || len(handles) == 0 {
						t.Fatalf("reattach = %d, %v", len(handles), err)
					}
				}
				profile := filepath.Join(root, "profiles", id)
				waitContents(t, filepath.Join(profile, "Cookies"), "retained-cookie")
				stop(t, handle)
				waitSeq(t, store, id, 1)
				if backend.Name() == "docker" {
					if _, err := os.Stat(filepath.Join(root, "runtime", id, "control", "relay-config.json")); !os.IsNotExist(err) {
						t.Fatalf("relay config remains after exit: %v", err)
					}
				}
				second, err := manager.Start(context.Background(), id, UnlockMaterial{})
				if err != nil {
					t.Fatalf("restart %s: %v", id, err)
				}
				waitContents(t, filepath.Join(profile, "Cookies"), "retained-cookie")
				stop(t, second)
				waitSeq(t, store, id, 2)
				manager.Close()
			}
		}
	}
	docker.config.ContainerDataDir = "/container/node-data"
	docker.config.HostDataDir = "/host/node-data"
	if got := docker.hostPath("/container/node-data/profiles/browser"); got != "/host/node-data/profiles/browser" {
		t.Fatalf("Docker host path mapping = %q", got)
	}
	missing := &testContainerEngine{script: script, processes: make(map[string]*testContainer)}
	singleDriver, err := NewDockerBackend(DockerBackendConfig{GuardRelayImage: "relay:test", WorkerImages: map[string]string{"xvnc": "worker-xvnc:test"}, ContainerEngine: missing})
	if err != nil {
		t.Fatal(err)
	}
	_, err = singleDriver.Start(context.Background(), BackendStartSpec{DisplayDriver: "selkies"})
	if err == nil || err.Error() != "display driver selkies is not configured on this node" {
		t.Fatalf("missing Docker display driver error = %v", err)
	}
}

func TestDockerHeadlessEphemeralCleanupAndControlEnvironment(t *testing.T) {
	for _, test := range []struct {
		name   string
		images map[string]string
		want   string
	}{
		{name: "prefer xvnc image", images: map[string]string{"xvnc": "worker-xvnc:test", "selkies": "worker-selkies:test"}, want: "worker-xvnc:test"},
		{name: "fall back to selkies image", images: map[string]string{"selkies": "worker-selkies:test"}, want: "worker-selkies:test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			containerEngine := &testContainerEngine{script: "trap 'exit 0' TERM INT; while :; do sleep 0.05; done", processes: make(map[string]*testContainer)}
			backend, err := NewDockerBackend(DockerBackendConfig{
				GuardRelayImage: "relay:test", WorkerImages: test.images, ContainerEngine: containerEngine,
			})
			if err != nil {
				t.Fatal(err)
			}
			sessionID := "session-ephemeral"
			runtimeDir := filepath.Join(root, "runtime", sessionID)
			_, err = backend.Start(context.Background(), BackendStartSpec{
				BrowserID: sessionID, RuntimeDir: runtimeDir, ProfileDir: filepath.Join(root, "profiles", sessionID),
				ControlDir: filepath.Join(root, "control", sessionID), EngineRoot: filepath.Join(root, "engines"),
				DisplayDriver: "headless", Ephemeral: true,
				Launch: engines.LaunchSpec{ExecutableRel: "chromix/chrome", ControlProtocol: "cdp", ControlEndpointFile: "DevToolsActivePort"},
			})
			if err != nil {
				t.Fatal(err)
			}
			containerEngine.mu.Lock()
			var workerSpec ContainerSpec
			for _, spec := range containerEngine.workers {
				if spec.Name == "bp-v3-ephem-"+sessionID {
					workerSpec = spec
				}
			}
			if workerSpec.Name == "" || workerSpec.Image != test.want || workerSpec.Env["BP_DISPLAY_DRIVER"] != "headless" ||
				workerSpec.Env["BP_CONTROL_PROTOCOL"] != "cdp" || workerSpec.Env["BP_CONTROL_ENDPOINT_FILE"] != "DevToolsActivePort" ||
				workerSpec.Labels[EphemeralSessionLabel] != sessionID || workerSpec.Labels[BrowserIDLabel] != "" {
				containerEngine.mu.Unlock()
				t.Fatalf("ephemeral worker spec = %+v", workerSpec)
			}
			mountedRuntime := false
			for _, mount := range workerSpec.Mounts {
				if mount.Source == runtimeDir && mount.Target == "/run/bp-display" {
					mountedRuntime = true
				}
			}
			containerEngine.mu.Unlock()
			if !mountedRuntime {
				t.Fatalf("runtime directory was not mounted for the worker: %+v", workerSpec.Mounts)
			}
			reattached, err := backend.Reattach(context.Background())
			if err != nil || len(reattached) != 0 {
				t.Fatalf("ephemeral container was reattached: handles=%d error=%v", len(reattached), err)
			}
			if err := backend.CleanupEphemeral(context.Background()); err != nil {
				t.Fatal(err)
			}
			containerEngine.mu.Lock()
			defer containerEngine.mu.Unlock()
			if len(containerEngine.processes) != 0 || len(containerEngine.networks) != 0 {
				t.Fatalf("ephemeral resources remain: containers=%d networks=%v", len(containerEngine.processes), containerEngine.networks)
			}
		})
	}
}

func TestDockerReattachDisplaySocketAndManagerRunningIDs(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	browserID := "reattached-browser"
	if err := store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("enc-v1", "A-long-valid-passphrase-2026")
	if err != nil {
		t.Fatal(err)
	}
	vault.PublicOnly()
	script := "trap 'exit 0' INT TERM; while :; do sleep 0.05; done"
	containerEngine := &memoryReportingEngine{
		ContainerEngine: &testContainerEngine{script: script, processes: make(map[string]*testContainer)},
		memoryMiB:       37,
	}
	labels := map[string]string{BrowserIDLabel: browserID}
	if _, err := containerEngine.Run(context.Background(), ContainerSpec{Name: "bp-v3-" + browserID, Labels: labels}); err != nil {
		t.Fatal(err)
	}
	if _, err := containerEngine.Run(context.Background(), ContainerSpec{Name: "bp-v3-" + browserID + "-relay", Labels: labels, NetworkAlias: "profile-relay"}); err != nil {
		t.Fatal(err)
	}
	backend, err := NewDockerBackend(DockerBackendConfig{
		GuardRelayImage: "relay:test", WorkerImages: map[string]string{"xvnc": "worker:test"},
		ContainerEngine: containerEngine, ContainerDataDir: root,
	})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{
		Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault, EncKeyID: "enc-v1",
		Store: store, Backend: backend, EngineRoot: filepath.Join(root, "engines"),
		ProfileRoot: filepath.Join(root, "profiles"), RuntimeRoot: filepath.Join(root, "runtime"),
		CapsulesDir: filepath.Join(root, "capsules"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	wantSocketPath := filepath.Join(root, "runtime", browserID, "display", "view.sock")
	if got := manager.DisplaySocketPath(browserID); got != wantSocketPath {
		t.Fatalf("reattached display socket path = %q, want %q", got, wantSocketPath)
	}
	wantAutomationPath := filepath.Join(root, "runtime", browserID, "display", "automation.sock")
	if got := manager.AutomationSocketPath(browserID); got != wantAutomationPath {
		t.Fatalf("reattached automation socket path = %q, want %q", got, wantAutomationPath)
	}
	if got := manager.DisplayDir(browserID); got != filepath.Dir(wantSocketPath) {
		t.Fatalf("reattached display directory = %q", got)
	}
	if got := manager.ControlDir(browserID); got != filepath.Join(root, "runtime", browserID, "control") {
		t.Fatalf("reattached control directory = %q", got)
	}
	if got := manager.RunningIDs(); len(got) != 1 || got[0] != browserID {
		t.Fatalf("running IDs = %v, want [%s]", got, browserID)
	}
	if got := manager.ProcessMemMiB(browserID); got != 37 {
		t.Fatalf("running container memory = %d MiB, want 37", got)
	}
	manager.mu.Lock()
	entry := manager.running[browserID]
	manager.mu.Unlock()
	if err := os.MkdirAll(entry.controlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fp5-probe.addr", "fp5-probe.sock"} {
		if err := os.WriteFile(filepath.Join(entry.controlDir, name), []byte("probe"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := manager.Stop(ctx, browserID); err != nil {
		t.Fatal(err)
	}
	<-entry.exited
	if got := manager.ProcessMemMiB(browserID); got != 0 {
		t.Fatalf("stopped container memory = %d MiB, want 0", got)
	}
	for _, name := range []string{"fp5-probe.addr", "fp5-probe.sock"} {
		if _, err := os.Stat(filepath.Join(entry.controlDir, name)); !os.IsNotExist(err) {
			t.Fatalf("probe file remains after exit: %s, %v", name, err)
		}
	}
}

func TestDockerHandleProcessMemMiBCachesContainerMemory(t *testing.T) {
	engine := &memoryReportingEngine{memoryMiB: 23}
	handle := newDockerHandle(BackendStartSpec{BrowserID: "browser"}, engine, "worker-id", "", "")
	if got := handle.ProcessMemMiB(); got != 23 {
		t.Fatalf("container memory = %d MiB, want 23", got)
	}
	if got := handle.ProcessMemMiB(); got != 23 {
		t.Fatalf("cached container memory = %d MiB, want 23", got)
	}
	if engine.memoryCalls != 1 {
		t.Fatalf("container memory reads = %d, want 1", engine.memoryCalls)
	}
}

func TestNativeHandleProcessMemMiBCachesCombinedProcessTreeMemory(t *testing.T) {
	previousMeasure := measureProcessTreeMemoryMiB
	t.Cleanup(func() { measureProcessTreeMemoryMiB = previousMeasure })
	var measuredPIDs []int
	measureCalls := 0
	measureProcessTreeMemoryMiB = func(pids ...int) uint64 {
		measureCalls++
		measuredPIDs = append([]int(nil), pids...)
		return 61
	}

	handle := &nativeHandle{
		browserCmd: &exec.Cmd{Process: &os.Process{Pid: 101}},
		displayCmd: &exec.Cmd{Process: &os.Process{Pid: 202}},
		done:       make(chan struct{}),
	}
	if got := handle.ProcessMemMiB(); got != 61 {
		t.Fatalf("native process memory = %d MiB, want 61", got)
	}
	if len(measuredPIDs) != 2 || measuredPIDs[0] != 101 || measuredPIDs[1] != 202 {
		t.Fatalf("measured process roots = %v, want [101 202]", measuredPIDs)
	}
	if got := handle.ProcessMemMiB(); got != 61 {
		t.Fatalf("cached native process memory = %d MiB, want 61", got)
	}
	if measureCalls != 1 {
		t.Fatalf("process-tree measurements = %d, want 1 within cache window", measureCalls)
	}
	close(handle.done)
	if got := handle.ProcessMemMiB(); got != 0 {
		t.Fatalf("stopped native process memory = %d MiB, want 0", got)
	}
	if measureCalls != 1 {
		t.Fatalf("process-tree measurements after stop = %d, want 1", measureCalls)
	}
}

func TestEphemeralUnlockPassphraseAndOwnerFence(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("enc-v1", "A-long-valid-passphrase-2026")
	if err != nil {
		t.Fatal(err)
	}
	privateVault := append([]byte(nil), vault.PrivateKey...)
	vault.PublicOnly()
	if err := store.CreateBrowser("ephemeral", 1); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(FingerprintConfig{
		Seed: 71, Persona: fptemplates.DeriveRoundPersona("ephemeral", "chromix", "round", ""),
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0],
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig("ephemeral", func(config *sqlstore.BrowserConfig) error {
		config.Engine = "chromix"
		config.DisplayDriver = "selkies"
		config.CacheMode = "ephemeral_cache"
		config.LeasePolicy = "offline_autonomous"
		config.FingerprintJSON = string(fingerprint)
		config.ResinJSON = "{\"sequence\":1,\"active\":true,\"round_id\":\"round\"}"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	engineRoot := filepath.Join(root, "engines")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nmkdir -p \"$BP_PROFILE_DIR\"\nif [ ! -f \"$BP_PROFILE_DIR/Cookies\" ]; then printf 'ephemeral-cookie' > \"$BP_PROFILE_DIR/Cookies\"; fi\ntrap 'exit 0' INT TERM\nwhile :; do sleep 0.05; done\n"
	if err := os.WriteFile(filepath.Join(engineRoot, "browser.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot, SelkiesCommand: displayCommand(), XvncCommand: displayCommand()})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{
		Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault, EncKeyID: "enc-v1",
		Store: store, Backend: backend, EngineRoot: engineRoot, ProfileRoot: filepath.Join(root, "profiles"),
		RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
		Plugins: map[string]engines.Plugin{"chromix": testPlugin{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(root, "profiles", "ephemeral")
	first, err := manager.Start(context.Background(), "ephemeral", UnlockMaterial{})
	if err != nil {
		t.Fatal(err)
	}
	waitContents(t, filepath.Join(profile, "Cookies"), "ephemeral-cookie")
	stop(t, first)
	waitSeq(t, store, "ephemeral", 1)
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("ephemeral profile remains after sealing: %v", err)
	}
	header, err := manager.InspectLatestCapsuleHeader("ephemeral")
	if err != nil {
		t.Fatal(err)
	}
	dek, err := capsule.UnwrapDEK(header, privateVault)
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Start(context.Background(), "ephemeral", UnlockMaterial{DEK: dek})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range dek {
		if value != 0 {
			t.Fatal("DEK was not cleared after opening capsule")
		}
	}
	waitContents(t, filepath.Join(profile, "Cookies"), "ephemeral-cookie")
	stop(t, second)
	waitSeq(t, store, "ephemeral", 2)
	third, err := manager.Start(context.Background(), "ephemeral", UnlockMaterial{Passphrase: "A-long-valid-passphrase-2026"})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ObserveEpoch("ephemeral", 2, false); err != nil {
		t.Fatal(err)
	}
	stop(t, third)
	waitSeq(t, store, "ephemeral", 3)
	if _, err := manager.Start(context.Background(), "ephemeral", UnlockMaterial{}); !errors.Is(err, sqlstore.ErrStateConflict) {
		t.Fatalf("start after owner fence = %v", err)
	}
	manager.Close()
}

func TestWindowExitAndStrictLeaseSeal(t *testing.T) {
	for _, test := range []struct {
		name   string
		policy string
		driver string
	}{
		{name: "offline autonomous", policy: "offline_autonomous", driver: "selkies"},
		{name: "strict lease", policy: "strict_lease", driver: "selkies"},
		{name: "direct self exit", policy: "offline_autonomous", driver: "direct"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			_, signerKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			vault, err := capsule.GenerateVaultKey("enc-v1", "A-long-valid-passphrase-2026")
			if err != nil {
				t.Fatal(err)
			}
			vaultPrivateKey := append([]byte(nil), vault.PrivateKey...)
			vault.PublicOnly()
			if err := store.CreateBrowser("auto-exit", 1); err != nil {
				t.Fatal(err)
			}
			fingerprint, _ := json.Marshal(FingerprintConfig{Seed: 19, Persona: fptemplates.DeriveRoundPersona("auto-exit", "chromix", "round", ""), Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0]})
			if err := store.UpdateBrowserConfig("auto-exit", func(config *sqlstore.BrowserConfig) error {
				config.Engine = "chromix"
				config.DisplayDriver = test.driver
				config.CacheMode = "local_cached"
				config.LeasePolicy = test.policy
				config.FingerprintJSON = string(fingerprint)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			engineRoot := filepath.Join(root, "engines")
			if err := os.MkdirAll(engineRoot, 0o700); err != nil {
				t.Fatal(err)
			}
			browserTail := "sleep 0.15\n"
			if test.policy == "strict_lease" {
				browserTail = "trap 'exit 0' INT TERM\nwhile :; do sleep 0.05; done\n"
			}
			browserScript := "#!/bin/sh\nmkdir -p \"$BP_PROFILE_DIR\"\nprintf cookie > \"$BP_PROFILE_DIR/Cookies\"\n" + browserTail
			if err := os.WriteFile(filepath.Join(engineRoot, "browser.sh"), []byte(browserScript), 0o700); err != nil {
				t.Fatal(err)
			}
			backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot, SelkiesCommand: displayCommand(), XvncCommand: displayCommand()})
			if err != nil {
				t.Fatal(err)
			}
			ttl := time.Second
			if test.policy == "strict_lease" {
				ttl = 200 * time.Millisecond
			}
			manager, err := NewManager(ManagerConfig{
				Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault, EncKeyID: "enc-v1",
				Store: store, Backend: backend, EngineRoot: engineRoot, ProfileRoot: filepath.Join(root, "profiles"),
				RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"), LeaseTTL: ttl,
				Plugins: map[string]engines.Plugin{"chromix": testPlugin{}}, HostOS: "darwin",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := manager.Start(context.Background(), "auto-exit", UnlockMaterial{}); err != nil {
				t.Fatal(err)
			}
			waitSeq(t, store, "auto-exit", 1)
			if test.driver == "direct" {
				records, err := store.ListCapsules("auto-exit")
				if err != nil || len(records) != 1 {
					t.Fatalf("direct self-exit capsules = %+v, %v", records, err)
				}
				encoded, err := os.ReadFile(records[0].Path)
				if err != nil {
					t.Fatal(err)
				}
				header, err := capsule.InspectHeader(bytes.NewReader(encoded))
				if err != nil {
					t.Fatal(err)
				}
				dek, err := capsule.UnwrapDEK(header, vaultPrivateKey)
				if err != nil {
					t.Fatal(err)
				}
				clear(vaultPrivateKey)
				manifest, err := capsule.InspectManifestWithDEK(bytes.NewReader(encoded), dek)
				clear(dek)
				if err != nil || manifest.OriginPlatform != "darwin" {
					t.Fatalf("direct self-exit manifest origin = %q, %v", manifest.OriginPlatform, err)
				}
			}
			manager.Close()
		})
	}
}

func displayCommand() CommandConfig {
	return CommandConfig{Executable: "/bin/sh", Args: []string{"-c", "trap 'exit 0' INT TERM; while :; do sleep 0.05; done"}}
}

func TestNativeBackendWritesBrowserStderrLog(t *testing.T) {
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	runtimeDir := filepath.Join(root, "runtime", "browser-log")
	profileDir := filepath.Join(root, "profiles", "browser-log")
	for _, dir := range []string{engineRoot, runtimeDir, profileDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(engineRoot, "browser.sh"), []byte("#!/bin/sh\nprintf 'browser diagnostic\\n' >&2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot, XvncCommand: displayCommand()})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "browser-log", RuntimeDir: runtimeDir, ProfileDir: profileDir, EngineRoot: engineRoot, DisplayDriver: "xvnc",
		Display: DisplayPlan{SocketPath: filepath.Join(runtimeDir, "display", "view.sock"), Env: map[string]string{}},
		Launch:  engines.LaunchSpec{ExecutableRel: "browser.sh", Env: map[string]string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	<-handle.WaitExit()
	got, err := os.ReadFile(filepath.Join(runtimeDir, "browser.log"))
	if err != nil || !strings.Contains(string(got), "browser diagnostic") {
		t.Fatalf("browser.log = %q, %v", got, err)
	}
}

func TestNativeBackendDisplayFailureIncludesSanitizedLogTail(t *testing.T) {
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	runtimeDir := filepath.Join(root, "runtime", "display-failure")
	displayDir := filepath.Join(runtimeDir, "display")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot,
		XvncCommand: CommandConfig{Executable: "/bin/sh", Args: []string{"-c", "printf 'display startup failed password=display-secret\\n' >&2; exit 7"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "display-failure", RuntimeDir: runtimeDir, EngineRoot: engineRoot, DisplayDriver: "xvnc",
		Display: DisplayPlan{SocketPath: filepath.Join(displayDir, "view.sock"), Env: map[string]string{}},
	})
	if err == nil || !strings.Contains(err.Error(), "display startup failed password=***") || strings.Contains(err.Error(), "display-secret") {
		t.Fatalf("display start error = %v", err)
	}
}

func stop(t *testing.T, handle InstanceHandle) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := handle.RequestGracefulStop(ctx); err != nil {
		t.Fatal(err)
	}
}
func waitContents(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, err := os.ReadFile(path)
		if err == nil && string(got) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	got, err := os.ReadFile(path)
	t.Fatalf("wait %s: got %q, %v", path, got, err)
}
func waitSeq(t *testing.T, store *sqlstore.NodeStore, id string, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		state, err := store.LoadBrowser(id)
		if err == nil && state.StateSeq >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	state, err := store.LoadBrowser(id)
	t.Fatalf("state sequence %d, want %d: %v", state.StateSeq, want, err)
}

type testContainerEngine struct {
	mu         sync.Mutex
	next       int
	script     string
	processes  map[string]*testContainer
	workers    []ContainerSpec
	containers []ContainerSpec
	networks   map[string]bool
}

type memoryReportingEngine struct {
	ContainerEngine
	memoryMiB   uint64
	memoryCalls int
}

func (e *memoryReportingEngine) MemoryMiB(context.Context, string) (uint64, error) {
	e.memoryCalls++
	return e.memoryMiB, nil
}

type testContainer struct {
	info ContainerInfo
	cmd  *exec.Cmd
	once sync.Once
	done chan struct{}
	err  error
}

func (e *testContainerEngine) CreateNetwork(_ context.Context, name string, internal bool) error {
	if !internal {
		return errors.New("network must be internal")
	}
	e.mu.Lock()
	if e.networks == nil {
		e.networks = make(map[string]bool)
	}
	e.networks[name] = true
	e.mu.Unlock()
	return nil
}
func (e *testContainerEngine) RemoveNetwork(_ context.Context, name string) error {
	e.mu.Lock()
	delete(e.networks, name)
	e.mu.Unlock()
	return nil
}
func (e *testContainerEngine) Run(_ context.Context, spec ContainerSpec) (string, error) {
	e.mu.Lock()
	e.next++
	id := fmt.Sprint(e.next)
	e.containers = append(e.containers, spec)
	if spec.NetworkAlias == "" {
		e.workers = append(e.workers, spec)
	}
	e.mu.Unlock()
	env := make(map[string]string)
	for key, value := range spec.Env {
		env[key] = value
	}
	for _, mount := range spec.Mounts {
		if mount.Target == "/profile" {
			env["BP_PROFILE_DIR"] = mount.Source
		}
	}
	script := e.script
	if spec.NetworkAlias != "" {
		script = "trap 'exit 0' TERM INT; while :; do sleep 0.05; done"
	}
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = envSlice(env)
	if err := cmd.Start(); err != nil {
		return "", err
	}
	container := &testContainer{info: ContainerInfo{ID: id, Name: spec.Name, Labels: spec.Labels}, cmd: cmd, done: make(chan struct{})}
	e.mu.Lock()
	e.processes[id] = container
	e.mu.Unlock()
	return id, nil
}
func (e *testContainerEngine) Signal(_ context.Context, id, _ string) error {
	e.mu.Lock()
	container := e.processes[id]
	e.mu.Unlock()
	if container == nil {
		return os.ErrNotExist
	}
	return container.cmd.Process.Signal(os.Interrupt)
}
func (e *testContainerEngine) Wait(ctx context.Context, id string) error {
	e.mu.Lock()
	container := e.processes[id]
	e.mu.Unlock()
	if container == nil {
		return os.ErrNotExist
	}
	container.once.Do(func() { go func() { container.err = container.cmd.Wait(); close(container.done) }() })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-container.done:
		return container.err
	}
}
func (e *testContainerEngine) Remove(_ context.Context, id string) error {
	e.mu.Lock()
	container := e.processes[id]
	delete(e.processes, id)
	e.mu.Unlock()
	if container == nil {
		return nil
	}
	if err := container.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	container.once.Do(func() {
		go func() {
			container.err = container.cmd.Wait()
			close(container.done)
		}()
	})
	<-container.done
	return nil
}
func (e *testContainerEngine) List(_ context.Context, key, value string) ([]ContainerInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var result []ContainerInfo
	for _, container := range e.processes {
		labelKey, labelValue := key, value
		if key == "label" {
			labelKey, labelValue, _ = strings.Cut(value, "=")
			if labelValue == "" {
				labelValue = container.info.Labels[labelKey]
			}
		}
		if key != "" && container.info.Labels[labelKey] == "" {
			continue
		}
		if labelValue != "" && container.info.Labels[labelKey] != labelValue {
			continue
		}
		result = append(result, container.info)
	}
	return result, nil
}
func assertWorkerSpec(t *testing.T, e *testContainerEngine, id string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, spec := range e.workers {
		if spec.Labels[BrowserIDLabel] != id {
			continue
		}
		wantImage := "worker-xvnc:test"
		if strings.Contains(id, "-selkies-") {
			wantImage = "worker-selkies:test"
		}
		if spec.Image != wantImage || spec.Privileged || !spec.NoNewPrivileges || spec.Network != "bp-v3-"+id+"-net" ||
			len(spec.ExtraNetworks) != 0 || spec.NetworkAlias != "" || strings.Join(spec.CapDrop, ",") != "NET_ADMIN,NET_RAW" || spec.ShmSizeBytes != 512<<20 {
			t.Fatalf("unsafe worker spec: %#v", spec)
		}
		if len(spec.Mounts) != 3 || spec.Env["USER_DATA_DIR"] != "/profile/engine-data" ||
			spec.Env["BP_PROFILE_DIR"] != "/profile" || spec.Env["BP_ENGINE_ROOT"] != "/engines" ||
			spec.Env["DISPLAY_SOCKET"] != "/run/bp-display/display/view.sock" || spec.Env["BP_AUTOMATION_SOCKET"] != "/run/bp-display/display/automation.sock" ||
			spec.Env["SELKIES_VIEW_SOCKET"] != "/run/bp-display/display/view.sock" ||
			spec.Env["PULSE_SERVER"] != "unix:/run/bp-display/display/pulse.sock" {
			t.Fatalf("worker environment or mounts = %#v", spec)
		}
		for _, value := range spec.Env {
			if strings.Contains(value, "relay-user") || strings.Contains(value, "relay-password") {
				t.Fatal("proxy credentials leaked into worker environment")
			}
		}
		for _, mount := range spec.Mounts {
			if strings.Contains(mount.Source, "docker.sock") || strings.Contains(mount.Target, "docker.sock") {
				t.Fatal("docker.sock mounted")
			}
			if mount.Target == "/engines" && !mount.ReadOnly {
				t.Fatal("engine mount is not read-only")
			}
			if mount.Target == "/profile" || mount.Target == "/run/bp-display" || mount.Target == "/engines" {
				if mount.Source == "" {
					t.Fatalf("empty source for worker mount %s", mount.Target)
				}
			}
			if mount.Target == "/run/bp-display" && mount.Source == "" {
				t.Fatal("display socket directory is not mounted")
			}
			if mount.Target == "/run/bp-control" {
				t.Fatal("relay control directory is mounted into worker")
			}
		}
		e.assertRelaySpecLocked(t, id)
		return
	}
	t.Fatalf("worker spec missing for %s", id)
}

func (e *testContainerEngine) assertRelaySpecLocked(t *testing.T, browserID string) {
	t.Helper()
	for _, spec := range e.containers {
		if spec.Name != "bp-v3-"+browserID+"-relay" {
			continue
		}
		if spec.Image != "relay:test" || spec.Network != "bridge" || strings.Join(spec.ExtraNetworks, ",") != "bp-v3-"+browserID+"-net" ||
			spec.NetworkAlias != "profile-relay" || len(spec.Mounts) != 1 || spec.Mounts[0].Target != "/run/bp-control" ||
			spec.Env["BP_RELAY_LISTEN"] != "0.0.0.0:1080" {
			t.Fatalf("relay spec = %#v", spec)
		}
		return
	}
	t.Fatalf("relay spec missing for %s", browserID)
}

func TestNativeBackendAcceptsOneDriverAndRejectsMissingDriverAtStart(t *testing.T) {
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: t.TempDir(), XvncCommand: displayCommand()})
	if err != nil {
		t.Fatal(err)
	}
	if got := backend.AvailableDisplayDrivers(); len(got) != 1 || got[0] != "xvnc" {
		t.Fatalf("available drivers = %v", got)
	}
	_, err = backend.Start(context.Background(), BackendStartSpec{DisplayDriver: "selkies"})
	if err == nil || err.Error() != "display driver selkies is not configured on this node" {
		t.Fatalf("missing display driver error = %v", err)
	}
}

func TestManagerReconcilesStaleRunningStateOnStartup(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("enc-v1", "A-long-valid-passphrase-2026")
	if err != nil {
		t.Fatal(err)
	}
	vault.PublicOnly()
	if err := store.CreateBrowser("stale-running", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkStart("stale-running"); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: filepath.Join(root, "engines"), XvncCommand: displayCommand()})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{
		Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault, EncKeyID: "enc-v1",
		Store: store, Backend: backend, EngineRoot: filepath.Join(root, "engines"), ProfileRoot: filepath.Join(root, "profiles"),
		RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	record, err := store.LoadBrowser("stale-running")
	if err != nil || record.RunState != "stopped" {
		t.Fatalf("reconciled run_state = %q, err = %v", record.RunState, err)
	}
}
