package noderuntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
)

func TestCleanEngineCacheTiered(t *testing.T) {
	for _, test := range []struct {
		engine      string
		cache       string
		codeCache   string
		startup     string
		zeroLevel   []string
		cacheLevel1 string
		cacheLevel2 string
	}{
		{
			engine: "chromix", cache: "Default/Cache", codeCache: "Default/Code Cache",
			zeroLevel:   []string{"ShaderCache", "GrShaderCache", "GraphiteDawnCache", "Crashpad", "BrowserMetrics", "Default/GPUCache", "Default/DawnCache", "Default/DawnGraphiteCache", "Default/DawnWebGPUCache"},
			cacheLevel1: "Default/Code Cache", cacheLevel2: "Default/Cache",
		},
		{
			engine: "camoufox", cache: "cache2", startup: "startupCache",
			zeroLevel:   []string{"shader-cache", "thumbnails", "minidumps", "crashes"},
			cacheLevel1: "startupCache", cacheLevel2: "cache2",
		},
	} {
		t.Run(test.engine, func(t *testing.T) {
			engineData := t.TempDir()
			writeCacheFile(t, engineData, filepath.Join(test.cache, "blob.bin"), 7)
			if test.codeCache != "" {
				writeCacheFile(t, engineData, filepath.Join(test.codeCache, "blob.bin"), 5)
			}
			if test.startup != "" {
				writeCacheFile(t, engineData, filepath.Join(test.startup, "blob.bin"), 5)
			}
			for _, path := range test.zeroLevel {
				writeCacheFile(t, engineData, filepath.Join(path, "blob.bin"), 1)
			}
			writeCacheFile(t, engineData, "Default/Cookies", 3)
			writeCacheFile(t, engineData, "Default/IndexedDB/https_example/1", 3)
			writeCacheFile(t, engineData, "Default/Local Storage/leveldb/1", 3)

			cleanEngineCacheTiered(test.engine, engineData, 15, 8)
			for _, path := range test.zeroLevel {
				assertPathMissing(t, filepath.Join(engineData, path))
			}
			assertPathExists(t, filepath.Join(engineData, test.cache))
			assertPathExists(t, filepath.Join(engineData, test.cacheLevel1))
			assertCacheProfileData(t, engineData)

			writeCacheFile(t, engineData, filepath.Join(test.cacheLevel1, "blob.bin"), 10)
			cleanEngineCacheTiered(test.engine, engineData, 15, 8)
			assertPathMissing(t, filepath.Join(engineData, test.cacheLevel1))
			assertPathExists(t, filepath.Join(engineData, test.cache))
			assertCacheProfileData(t, engineData)

			writeCacheFile(t, engineData, filepath.Join(test.cacheLevel2, "blob.bin"), 12)
			cleanEngineCacheTiered(test.engine, engineData, 15, 8)
			assertPathMissing(t, filepath.Join(engineData, test.cacheLevel2))
			assertCacheProfileData(t, engineData)
		})
	}
}

func TestCleanBrowserDownloads(t *testing.T) {
	manager, store, root := newResourceGuardManager(t, osutil.HostTelemetry{})
	const browserID = "downloads-cleanup"
	addResourceGuardBrowser(t, store, browserID, BrowserPolicy{SessionMode: "persistent"})
	profileDir := filepath.Join(root, "profiles", browserID)
	profileDownloads := writeCacheFile(t, profileDir, "Downloads/profile-download", 5)
	engineDownloads := writeCacheFile(t, profileDir, "engine-data/Downloads/engine-download", 7)
	cookies := writeCacheFile(t, profileDir, "engine-data/Default/Cookies", 3)
	extension := writeCacheFile(t, profileDir, "engine-data/Extensions/extension.bin", 4)
	cache := writeCacheFile(t, profileDir, "engine-data/Default/Cache/cache.bin", 6)

	if err := store.MarkStart(browserID); err != nil {
		t.Fatal(err)
	}
	if freed, err := manager.CleanBrowserDownloads(browserID); freed != 0 || err != sqlstore.ErrStateConflict {
		t.Fatalf("running browser cleanup = (%d, %v), want (0, ErrStateConflict)", freed, err)
	}
	assertPathExists(t, profileDownloads)
	assertPathExists(t, engineDownloads)
	if err := store.AbortStart(browserID); err != nil {
		t.Fatal(err)
	}

	freed, err := manager.CleanBrowserDownloads(browserID)
	if err != nil {
		t.Fatal(err)
	}
	if freed != 12 {
		t.Fatalf("downloads cleanup freed %d bytes, want 12", freed)
	}
	assertPathMissing(t, filepath.Join(profileDir, "Downloads"))
	assertPathMissing(t, filepath.Join(profileDir, "engine-data", "Downloads"))
	for path, size := range map[string]int{cookies: 3, extension: 4, cache: 6} {
		data, err := os.ReadFile(path)
		if err != nil || len(data) != size {
			t.Fatalf("preserved profile data %s = %d bytes, %v", path, len(data), err)
		}
	}
}

func TestManagerStopTieredCacheCleanup(t *testing.T) {
	manager, store, root := newResourceGuardManager(t, osutil.HostTelemetry{})
	defaults := ParseBrowserDefaults("")
	defaults.GlobalCacheLimitMiB = 64
	setResourceGuardDefaults(t, store, defaults)

	for _, test := range []struct {
		id      string
		mode    string
		cleaned bool
	}{
		{id: "unlimited-cache", mode: "unlimited"},
		{id: "limited-cache", mode: "inherit", cleaned: true},
	} {
		policy := BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: test.mode}
		addResourceGuardBrowser(t, store, test.id, policy)
		engineData := filepath.Join(root, "profiles", test.id, "engine-data")
		gpuCache := writeCacheFile(t, engineData, "Default/GPUCache/gpu", 3)
		shaderCache := writeCacheFile(t, engineData, "ShaderCache/shader", 3)
		cookies := filepath.Join(engineData, "Default/Cookies")
		writeCacheFile(t, engineData, "Default/Cookies", 8)
		_, err := manager.Start(context.Background(), test.id, UnlockMaterial{})
		if err != nil {
			t.Fatalf("start %s: %v", test.id, err)
		}
		manager.mu.Lock()
		entry := manager.running[test.id]
		manager.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := manager.Stop(ctx, test.id); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		select {
		case <-entry.exited:
		case <-time.After(5 * time.Second):
			t.Fatalf("watchExit did not finish for %s", test.id)
		}
		for _, path := range []string{gpuCache, shaderCache} {
			if test.cleaned {
				assertPathMissing(t, path)
				continue
			}
			assertPathExists(t, path)
		}
		assertPathExists(t, cookies)
		cookieData, err := os.ReadFile(cookies)
		if err != nil || len(cookieData) != 8 {
			t.Fatalf("cookies after stop = %d bytes, %v", len(cookieData), err)
		}
	}
}

func TestManagerStartResourceGuard(t *testing.T) {
	for _, test := range []struct {
		name     string
		defaults BrowserDefaults
		stats    osutil.HostTelemetry
		want     string
	}{
		{
			name:     "low free disk",
			defaults: BrowserDefaults{MinFreeDiskMiB: MinFreeDiskFloorMiB},
			stats:    osutil.HostTelemetry{DiskTotalMiB: 1024, DiskUsedMiB: 2048},
			want:     "节点可用磁盘不足（剩余 0 MiB，低于启动保护底线 256 MiB），已阻止启动新实例",
		},
		{
			name:     "low available memory",
			defaults: BrowserDefaults{MinFreeMemMiB: MinFreeMemFloorMiB},
			stats:    osutil.HostTelemetry{MemTotalMiB: 1024, MemUsedMiB: 900},
			want:     "节点可用内存不足（剩余 124 MiB，低于启动保护底线 128 MiB），已阻止启动新实例",
		},
		{
			name:     "disabled thresholds allow start",
			defaults: BrowserDefaults{},
			stats:    osutil.HostTelemetry{DiskTotalMiB: 1024, DiskUsedMiB: 1024, MemTotalMiB: 1024, MemUsedMiB: 1024},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, store, _ := newResourceGuardManager(t, test.stats)
			defaults := ParseBrowserDefaults("")
			defaults.MinFreeDiskMiB = test.defaults.MinFreeDiskMiB
			defaults.MinFreeMemMiB = test.defaults.MinFreeMemMiB
			setResourceGuardDefaults(t, store, defaults)
			addResourceGuardBrowser(t, store, "guard-browser", BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "unlimited"})
			_, err := manager.Start(context.Background(), "guard-browser", UnlockMaterial{})
			if test.want != "" {
				if err == nil || err.Error() != test.want {
					t.Fatalf("Start error = %v, want %q", err, test.want)
				}
				browser, loadErr := store.LoadBrowser("guard-browser")
				if loadErr != nil || browser.RunState != "stopped" {
					t.Fatalf("browser state after blocked start = %#v, %v", browser, loadErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Start with disabled thresholds: %v", err)
			}
			manager.mu.Lock()
			entry := manager.running["guard-browser"]
			manager.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := manager.Stop(ctx, "guard-browser"); err != nil {
				cancel()
				t.Fatal(err)
			}
			cancel()
			select {
			case <-entry.exited:
			case <-time.After(5 * time.Second):
				t.Fatal("watchExit did not finish for guard browser")
			}
		})
	}
}

func newResourceGuardManager(t *testing.T, stats osutil.HostTelemetry) (*Manager, *sqlstore.NodeStore, string) {
	t.Helper()
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "store"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("resource-test-key", "resource guard test recovery passphrase")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{
		Signer:   capsule.Signer{SigKeyID: "resource-test-signer", PrivateKey: signerKey},
		VaultPub: vault.PublicOnly(), EncKeyID: "resource-test-key", Store: store,
		Backend: &stubBackend{}, ProfileRoot: filepath.Join(root, "profiles"),
		RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
		EngineRoot: filepath.Join(root, "engines"),
		Plugins:    map[string]engines.Plugin{"chromix": testPlugin{}},
		Displays:   map[string]DisplayDriver{"xvnc": XvncDriver{}},
		HostStats:  func(string) osutil.HostTelemetry { return stats },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { manager.Close() })
	return manager, store, root
}

func addResourceGuardBrowser(t *testing.T, store *sqlstore.NodeStore, id string, policy BrowserPolicy) {
	t.Helper()
	if err := store.CreateBrowser(id, 1); err != nil {
		t.Fatal(err)
	}
	encodedPolicy, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig(id, func(config *sqlstore.BrowserConfig) error {
		config.Engine = "chromix"
		config.EngineVersion = "test"
		config.DisplayDriver = "xvnc"
		config.CacheMode = "local_cached"
		config.LeasePolicy = "offline_autonomous"
		config.PolicyJSON = string(encodedPolicy)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func setResourceGuardDefaults(t *testing.T, store *sqlstore.NodeStore, defaults BrowserDefaults) {
	t.Helper()
	encoded, err := json.Marshal(defaults)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting("browser_defaults_json", string(encoded)); err != nil {
		t.Fatal(err)
	}
}

func writeCacheFile(t *testing.T, root, relative string, size int) string {
	t.Helper()
	path := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertPathExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("path %s should exist: %v", path, err)
	}
}

func assertPathMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("path %s should be removed, got %v", path, err)
	}
}

func assertCacheProfileData(t *testing.T, engineData string) {
	t.Helper()
	for _, path := range []string{"Default/Cookies", "Default/IndexedDB/https_example/1", "Default/Local Storage/leveldb/1"} {
		data, err := os.ReadFile(filepath.Join(engineData, path))
		if err != nil || len(data) != 3 {
			t.Fatalf("profile data %s after cache clean = %d bytes, %v", path, len(data), err)
		}
	}
}
