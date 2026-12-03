package noderuntime

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/sqlstore"
	"golang.org/x/crypto/pbkdf2"
)

func TestPrepareOpenedCapsuleClearsForeignEngineDataAndKeepsSession(t *testing.T) {
	manager, store, _, privateKey := newLogicalSessionManager(t, "linux")
	browserID := "cross-os-session"
	createLogicalSessionBrowser(t, store, browserID, 0, "persistent")
	profileDir := filepath.Join(manager.config.ProfileRoot, browserID)
	foreignFile := filepath.Join(profileDir, "engine-data", "foreign-blob")
	if err := os.MkdirAll(filepath.Dir(foreignFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreignFile, []byte("foreign"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := testLogicalSessionFiles(t)
	opened := capsule.OpenResult{Manifest: capsule.Manifest{OriginPlatform: "darwin"}, SessionFiles: files}
	if err := manager.PrepareOpenedCapsule(browserID, profileDir, `{"session_mode":"persistent"}`, opened); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(foreignFile); !os.IsNotExist(err) {
		t.Fatalf("foreign engine data remained, stat error %v", err)
	}
	pending, err := manager.pendingSessionFiles(browserID)
	if err != nil || !reflect.DeepEqual(pending, files) {
		t.Fatalf("pending logical session = %#v, %v", pending, err)
	}
	capsulePath, _, err := manager.SealImportedLocalCapsule(browserID, profileDir, 1)
	if err != nil {
		t.Fatal(err)
	}
	openedBundle := openTestCapsule(t, capsulePath, privateKey)
	if !reflect.DeepEqual(openedBundle.SessionFiles, files) {
		t.Fatalf("re-sealed session files = %#v", openedBundle.SessionFiles)
	}
	if _, err := store.GetSetting(pendingSessionPrefix + browserID); err != nil {
		t.Fatalf("pending session should remain until browser start: %v", err)
	}

	sameOSFile := filepath.Join(profileDir, "engine-data", "native-cookie-db")
	if err := os.WriteFile(sameOSFile, []byte("native"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.PrepareOpenedCapsule(browserID, profileDir, `{"session_mode":"persistent"}`, capsule.OpenResult{
		Manifest: capsule.Manifest{OriginPlatform: "linux"}, SessionFiles: files,
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(sameOSFile); err != nil || string(got) != "native" {
		t.Fatalf("same-platform engine file = %q, %v", got, err)
	}
	if _, err := store.GetSetting(pendingSessionPrefix + browserID); err == nil {
		t.Fatal("same-platform activation retained a stale pending session")
	}
}

func TestRestoreProfileAndNamedSnapshotPrepareCrossOSSession(t *testing.T) {
	manager, store, _, privateKey := newLogicalSessionManager(t, "linux")
	files := testLogicalSessionFiles(t)
	browserID := "restore-cross-os"
	createLogicalSessionBrowser(t, store, browserID, 1, "persistent")
	profileSource := t.TempDir()
	foreignFile := filepath.Join(profileSource, "engine-data", "foreign-blob")
	if err := os.MkdirAll(filepath.Dir(foreignFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreignFile, []byte("darwin profile"), 0o600); err != nil {
		t.Fatal(err)
	}
	capsulePath := filepath.Join(manager.config.CapsulesDir, browserID, capsuleFileName(1))
	writeLogicalTestCapsule(t, manager, capsulePath, browserID, 1, "darwin", profileSource, files)
	dek := testCapsuleDEK(t, capsulePath, privateKey)
	profileDir := filepath.Join(manager.config.ProfileRoot, browserID)
	browser, err := store.LoadBrowser(browserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.restoreProfile(browser, profileDir, UnlockMaterial{DEK: dek}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(profileDir, "engine-data", "foreign-blob")); !os.IsNotExist(err) {
		t.Fatalf("restoreProfile retained foreign file: %v", err)
	}
	pending, err := manager.pendingSessionFiles(browserID)
	if err != nil || !reflect.DeepEqual(pending, files) {
		t.Fatalf("restoreProfile pending session = %#v, %v", pending, err)
	}

	if err := os.RemoveAll(profileDir); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSetting(pendingSessionPrefix + browserID); err != nil {
		t.Fatal(err)
	}
	sequence, err := manager.RestoreNamedSnapshot(browserID, 1, UnlockMaterial{DEK: testCapsuleDEK(t, capsulePath, privateKey)})
	if err != nil || sequence != 2 {
		t.Fatalf("RestoreNamedSnapshot sequence=%d error=%v", sequence, err)
	}
	if _, err := os.Stat(filepath.Join(profileDir, "engine-data", "foreign-blob")); !os.IsNotExist(err) {
		t.Fatalf("named restore retained foreign file: %v", err)
	}
	newPath := filepath.Join(manager.config.CapsulesDir, browserID, capsuleFileName(sequence))
	opened := openTestCapsule(t, newPath, privateKey)
	if !reflect.DeepEqual(opened.SessionFiles, files) {
		t.Fatalf("named restore reseal lost logical session: %#v", opened.SessionFiles)
	}
}

func TestAccountRoundCapsulesNeverContainSessionFiles(t *testing.T) {
	manager, store, _, privateKey := newLogicalSessionManager(t, "linux")
	files := testLogicalSessionFiles(t)
	for _, baselineSeq := range []uint64{0, 5} {
		browserID := "account-round-" + string(rune('0'+baselineSeq/5))
		createLogicalSessionBrowser(t, store, browserID, baselineSeq, "account_round")
		profileDir := filepath.Join(manager.config.ProfileRoot, browserID)
		if err := os.MkdirAll(profileDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sealed, err := store.SealSecret(`{"stale":true}`)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetSetting(pendingSessionPrefix+browserID, string(sealed)); err != nil {
			t.Fatal(err)
		}
		browser, err := store.LoadBrowser(browserID)
		if err != nil {
			t.Fatal(err)
		}
		capsulePath, _, err := manager.writeCapsuleFile(browser, profileDir, baselineSeq+1, files, true)
		if err != nil {
			t.Fatal(err)
		}
		opened := openTestCapsule(t, capsulePath, privateKey)
		if len(opened.SessionFiles) != 0 {
			t.Fatalf("baseline %d contains session files: %#v", baselineSeq, opened.SessionFiles)
		}
		if _, err := store.GetSetting(pendingSessionPrefix + browserID); err == nil {
			t.Fatalf("baseline %d retained pending session", baselineSeq)
		}
	}
}

func TestExtractOfflineSessionFilesAndChromixV10Prefix(t *testing.T) {
	profileDir := t.TempDir()
	engineData := filepath.Join(profileDir, "engine-data")
	cookiePath := filepath.Join(engineData, "Default", "Network", "Cookies")
	if err := os.MkdirAll(filepath.Dir(cookiePath), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", cookiePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE meta(key TEXT PRIMARY KEY, value INTEGER)`,
		`INSERT INTO meta(key,value) VALUES('version',24)`,
		`CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,path TEXT,expires_utc INTEGER,is_secure INTEGER,is_httponly INTEGER,samesite INTEGER,encrypted_value BLOB,top_frame_site_key TEXT)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	value := []byte("offline-secret")
	hostHash := sha256.Sum256([]byte("example.test"))
	storedValue := append(hostHash[:], value...)
	encrypted := encryptChromixTestValue(t, "peanuts", 1, storedValue)
	expires := (time.Now().Add(time.Hour).Unix() + 11644473600) * 1_000_000
	if _, err := db.Exec(`INSERT INTO cookies VALUES(?,?,?,?,?,?,?,?,?,?)`, "example.test", "session", "", "/", expires, 0, 1, 1, encrypted, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	files, skipped, err := extractOfflineSessionFiles("chromix", "linux", profileDir)
	if err != nil || skipped != 0 {
		t.Fatalf("Chromix extraction skipped=%d error=%v", skipped, err)
	}
	var cookies []LogicalCookie
	if err := json.Unmarshal(files["cookies.json"], &cookies); err != nil {
		t.Fatal(err)
	}
	if len(cookies) != 1 || cookies[0].Value != string(value) || cookies[0].HTTPOnly != true || cookies[0].ExpiresUnix <= time.Now().Unix() {
		t.Fatalf("decrypted Chromix cookie = %#v", cookies)
	}
}

func TestExtractOfflineCamoufoxCookies(t *testing.T) {
	profileDir := t.TempDir()
	cookiePath := filepath.Join(profileDir, "engine-data", "cookies.sqlite")
	if err := os.MkdirAll(filepath.Dir(cookiePath), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", cookiePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE moz_cookies(name TEXT,value TEXT,host TEXT,path TEXT,expiry INTEGER,isSecure INTEGER,isHttpOnly INTEGER,sameSite INTEGER,originAttributes TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO moz_cookies VALUES('session','fox-secret','.example.test','/',0,1,1,2,'^partitionKey=%28https%2Cexample.test%29')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	files, skipped, err := extractOfflineSessionFiles("camoufox", "linux", profileDir)
	if err != nil || skipped != 0 {
		t.Fatalf("Camoufox extraction skipped=%d error=%v", skipped, err)
	}
	var cookies []LogicalCookie
	if err := json.Unmarshal(files["cookies.json"], &cookies); err != nil {
		t.Fatal(err)
	}
	if len(cookies) != 1 || cookies[0].Value != "fox-secret" || cookies[0].HostOnly || cookies[0].SameSite != "Strict" || cookies[0].PartitionKey != "https://example.test" {
		t.Fatalf("Camoufox cookies = %#v", cookies)
	}
}

func TestProtocolTargetCDPLogicalSessionExportAndImport(t *testing.T) {
	requests := make(chan protocolTestRequest, 64)
	server := startProtocolTestWebSocket(t, func(request protocolTestRequest) json.RawMessage {
		requests <- request
		switch request.Method {
		case "Storage.getCookies":
			return json.RawMessage(`{"cookies":[{"name":"sid","value":"cookie-token","domain":"example.test","path":"/","secure":true,"httpOnly":true,"sameSite":"Lax","expires":1800000000,"partitionKey":{"topLevelSite":"https://example.test"}}]}`)
		case "Target.getTargets":
			return json.RawMessage(`{"targetInfos":[{"targetId":"page-1","type":"page","url":"https://example.test/"}]}`)
		case "Target.attachToTarget":
			return json.RawMessage(`{"sessionId":"session-1"}`)
		case "Runtime.evaluate":
			encoded, _ := json.Marshal(`["https://example.test",{"access":"local-token"}]`)
			return json.RawMessage(`{"result":{"type":"string","value":` + string(encoded) + `}}`)
		default:
			return json.RawMessage(`{}`)
		}
	})
	defer server.Close()
	target := NewProtocolTarget("cdp", testControlEndpoint(t, server, "/devtools/browser/mock"))
	files, err := target.ExportLogicalSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var cookies []LogicalCookie
	if err := json.Unmarshal(files["cookies.json"], &cookies); err != nil {
		t.Fatal(err)
	}
	if len(cookies) != 1 || cookies[0].Value != "cookie-token" || !cookies[0].HTTPOnly || cookies[0].PartitionKey != "https://example.test" {
		t.Fatalf("CDP cookies = %#v", cookies)
	}
	var origins map[string]map[string]string
	if err := json.Unmarshal(files["local_storage.json"], &origins); err != nil || origins["https://example.test"]["access"] != "local-token" {
		t.Fatalf("CDP local storage = %#v, %v", origins, err)
	}
	if err := target.ImportLogicalSession(context.Background(), map[string][]byte{
		"cookies.json":       []byte(`[ {"name":"sid","value":"cookie-token","domain":"example.test","path":"/","secure":true,"http_only":true,"same_site":"Lax","expires_unix":1800000000,"host_only":true,"partition_key":"https://example.test"} ]`),
		"local_storage.json": []byte(`{"https://example.test":{"access":"local-token"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	var setCookie struct {
		Cookies []struct {
			HTTPOnly     bool  `json:"httpOnly"`
			Expires      int64 `json:"expires"`
			PartitionKey struct {
				TopLevelSite string `json:"topLevelSite"`
			} `json:"partitionKey"`
		} `json:"cookies"`
	}
	var localStorageWrite bool
	for len(requests) > 0 {
		request := <-requests
		if request.Method == "Storage.setCookies" {
			if err := json.Unmarshal(request.Params, &setCookie); err != nil {
				t.Fatal(err)
			}
		}
		if request.Method == "DOMStorage.setDOMStorageItem" {
			localStorageWrite = true
			var params struct {
				StorageID struct {
					SecurityOrigin string `json:"securityOrigin"`
					Local          bool   `json:"isLocalStorage"`
				} `json:"storageId"`
				Key   string `json:"key"`
				Value string `json:"value"`
			}
			if err := json.Unmarshal(request.Params, &params); err != nil {
				t.Fatal(err)
			}
			if params.StorageID.SecurityOrigin != "https://example.test" || !params.StorageID.Local || params.Key != "access" || params.Value != "local-token" {
				t.Fatalf("DOMStorage.setDOMStorageItem = %#v", params)
			}
		}
	}
	if len(setCookie.Cookies) != 1 || !setCookie.Cookies[0].HTTPOnly || setCookie.Cookies[0].Expires != 1800000000 || setCookie.Cookies[0].PartitionKey.TopLevelSite != "https://example.test" || !localStorageWrite {
		t.Fatalf("CDP import cookie=%#v localStorage=%v", setCookie, localStorageWrite)
	}
}

func TestProtocolTargetBiDiLogicalSessionExportAndImport(t *testing.T) {
	requests := make(chan protocolTestRequest, 64)
	localStorageResult := `["https://example.test",{"access":"bidi-token"}]`
	server := startProtocolTestWebSocket(t, func(request protocolTestRequest) json.RawMessage {
		requests <- request
		switch request.Method {
		case "storage.getCookies":
			return json.RawMessage(`{"cookies":[{"name":"sid","value":{"type":"string","value":"cookie-token"},"domain":"example.test","path":"/","secure":false,"httpOnly":true,"sameSite":"lax","expiry":1800000000,"partitionKey":{"topLevelSite":"https://example.test"}}]}`)
		case "browsingContext.getTree":
			return json.RawMessage(`{"contexts":[{"context":"ctx-1","parent":null,"url":"https://example.test/"}]}`)
		case "script.evaluate":
			encoded, _ := json.Marshal(localStorageResult)
			return json.RawMessage(`{"type":"success","result":{"type":"string","value":` + string(encoded) + `}}`)
		default:
			return json.RawMessage(`{}`)
		}
	})
	defer server.Close()
	target := NewProtocolTarget("bidi", testControlEndpoint(t, server, "/session"))
	files, err := target.ExportLogicalSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var cookies []LogicalCookie
	if err := json.Unmarshal(files["cookies.json"], &cookies); err != nil {
		t.Fatal(err)
	}
	if len(cookies) != 1 || cookies[0].Value != "cookie-token" || !cookies[0].HTTPOnly || cookies[0].SameSite != "Lax" || cookies[0].PartitionKey != "https://example.test" {
		t.Fatalf("BiDi cookies = %#v", cookies)
	}
	if err := target.ImportLogicalSession(context.Background(), map[string][]byte{
		"cookies.json":       []byte(`[{"name":"sid","value":"cookie-token","domain":"example.test","path":"/","http_only":true,"same_site":"Lax","host_only":true}]`),
		"local_storage.json": []byte(`{"https://example.test":{"access":"bidi-token"}}`),
	}, "https://example.test/verify"); err != nil {
		t.Fatal(err)
	}
	var setCookie, setStorage bool
	for len(requests) > 0 {
		request := <-requests
		if request.Method == "storage.setCookie" {
			var params struct {
				Cookie struct {
					Value struct {
						Type  string `json:"type"`
						Value string `json:"value"`
					} `json:"value"`
					HTTPOnly bool   `json:"httpOnly"`
					SameSite string `json:"sameSite"`
				} `json:"cookie"`
			}
			if err := json.Unmarshal(request.Params, &params); err != nil {
				t.Fatal(err)
			}
			setCookie = params.Cookie.Value.Value == "cookie-token" && params.Cookie.Value.Type == "string" && params.Cookie.HTTPOnly && params.Cookie.SameSite == "lax"
		}
		if request.Method == "script.evaluate" {
			setStorage = true
		}
	}
	if !setCookie || !setStorage {
		t.Fatalf("BiDi import cookie=%v localStorage=%v", setCookie, setStorage)
	}
}

func TestInstalledEnginesLogicalSessionFlows(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("installed engine flow runs on the Linux host")
	}
	engineRoot := "/opt/bp-v3/engines"
	if _, err := os.Stat(filepath.Join(engineRoot, "chromix", "chrome")); err != nil {
		t.Skip("installed Chromix is unavailable")
	}
	if _, err := os.Stat(filepath.Join(engineRoot, "camoufox", "camoufox")); err != nil {
		t.Skip("installed Camoufox is unavailable")
	}
	xvfbPath, err := exec.LookPath("Xvfb")
	if err != nil {
		t.Skip("Xvfb is unavailable")
	}
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")
	for _, engine := range []string{"chromix", "camoufox"} {
		t.Run(engine, func(t *testing.T) {
			directDisplay := unusedXDisplay(t)
			xvfb := startSessionTestXvfb(t, xvfbPath, directDisplay)
			defer stopSessionTestXvfb(xvfb)
			offlineDisplay := unusedXDisplay(t)
			manager, store, privateKey := newInstalledLogicalSessionManager(t, engineRoot, xvfbPath, directDisplay, offlineDisplay)
			defer clear(privateKey)
			verifyRequests := make(chan string, 32)
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/login" {
					http.SetCookie(response, &http.Cookie{Name: "sid", Value: "session-token", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600})
					response.Header().Add("Set-Cookie", "chip=partition-token; Secure; HttpOnly; SameSite=None; Partitioned; Path=/; Max-Age=3600")
					_, _ = io.WriteString(response, `<html><script>localStorage.setItem("session-key","local-token")</script>ready</html>`)
					return
				}
				if request.URL.Path == "/verify" {
					select {
					case verifyRequests <- request.Header.Get("Cookie"):
					default:
					}
				}
				_, _ = io.WriteString(response, "ok")
			}))
			defer server.Close()
			loginURL := server.URL + "/login"
			verifyURL := server.URL + "/verify"

			sourceID := "live-export-" + engine
			createInstalledSessionBrowser(t, store, sourceID, engine, "direct", loginURL)
			if _, err := manager.Start(context.Background(), sourceID, UnlockMaterial{}); err != nil {
				t.Fatalf("start source browser: %v", err)
			}
			sourceTarget := waitLiveProtocolTarget(t, manager, sourceID)
			navigateLivePage(t, sourceTarget, loginURL)
			waitLiveLocalStorage(t, sourceTarget, "local-token")
			manager.config.HostOS = "darwin"
			stopLiveBrowser(t, manager, sourceID)
			waitSeq(t, store, sourceID, 1)
			sourceCapsule := filepath.Join(manager.config.CapsulesDir, sourceID, capsuleFileName(1))
			exported := openTestCapsule(t, sourceCapsule, privateKey)
			manager.config.HostOS = "linux"
			var exportedCookies []LogicalCookie
			if err := json.Unmarshal(exported.SessionFiles["cookies.json"], &exportedCookies); err != nil {
				t.Fatal(err)
			}
			if !hasLogicalCookie(exportedCookies, "sid", "session-token", true) {
				t.Fatalf("controlled stop did not export HttpOnly cookie: %#v", exportedCookies)
			}
			for _, cookie := range exportedCookies {
				if cookie.Name == "chip" {
					t.Logf("%s partitioned cookie session fields: %#v", engine, cookie)
				}
			}
			var exportedStorage map[string]map[string]string
			if err := json.Unmarshal(exported.SessionFiles["local_storage.json"], &exportedStorage); err != nil || exportedStorage[server.URL]["session-key"] != "local-token" {
				t.Fatalf("controlled stop local storage = %#v, %v", exportedStorage, err)
			}
			if exported.Manifest.OriginPlatform != "darwin" {
				t.Fatalf("controlled stop source platform = %q", exported.Manifest.OriginPlatform)
			}

			restoredID := "live-import-" + engine
			createInstalledSessionBrowser(t, store, restoredID, engine, "direct", verifyURL)
			foreignFile := filepath.Join(manager.config.ProfileRoot, restoredID, "engine-data", "foreign-blob")
			if err := os.MkdirAll(filepath.Dir(foreignFile), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(foreignFile, []byte("foreign"), 0o600); err != nil {
				t.Fatal(err)
			}
			browser, err := store.LoadBrowser(restoredID)
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.PrepareOpenedCapsule(restoredID, filepath.Join(manager.config.ProfileRoot, restoredID), browser.Config.PolicyJSON,
				capsule.OpenResult{Manifest: exported.Manifest, SessionFiles: exported.SessionFiles}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(foreignFile); !os.IsNotExist(err) {
				t.Fatalf("cross-platform activation retained foreign profile data: %v", err)
			}
			if _, err := manager.Start(context.Background(), restoredID, UnlockMaterial{}); err != nil {
				t.Fatalf("start restored browser: %v", err)
			}
			restoredTarget := waitLiveProtocolTarget(t, manager, restoredID)
			waitLiveCookieRequest(t, verifyRequests, "sid=session-token")
			waitLiveLocalStorage(t, restoredTarget, "local-token")
			stopLiveBrowser(t, manager, restoredID)

			offlineSourceID := "live-offline-" + engine
			createInstalledSessionBrowser(t, store, offlineSourceID, engine, "direct", loginURL)
			if _, err := manager.Start(context.Background(), offlineSourceID, UnlockMaterial{}); err != nil {
				t.Fatalf("start offline source browser: %v", err)
			}
			offlineTarget := waitLiveProtocolTarget(t, manager, offlineSourceID)
			navigateLivePage(t, offlineTarget, loginURL)
			waitLiveLocalStorage(t, offlineTarget, "local-token")
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 8*time.Second)
			if err := offlineTarget.CloseBrowser(closeCtx); err != nil {
				closeCancel()
				t.Fatal(err)
			}
			closeCancel()
			waitSeq(t, store, offlineSourceID, 1)
			offlineCapsule := filepath.Join(manager.config.CapsulesDir, offlineSourceID, capsuleFileName(1))
			offlineOpened := openTestCapsule(t, offlineCapsule, privateKey)
			var offlineCookies []LogicalCookie
			if err := json.Unmarshal(offlineOpened.SessionFiles["cookies.json"], &offlineCookies); err != nil {
				var profileFiles []string
				_ = filepath.WalkDir(filepath.Join(manager.config.ProfileRoot, offlineSourceID, "engine-data"), func(path string, entry os.DirEntry, walkErr error) error {
					if walkErr == nil && !entry.IsDir() {
						profileFiles = append(profileFiles, path)
					}
					return nil
				})
				t.Fatalf("offline cookie JSON parse failed: %v sessionFiles=%#v profileFiles=%#v", err, offlineOpened.SessionFiles, profileFiles)
			}
			if !hasLogicalCookie(offlineCookies, "sid", "session-token", true) {
				t.Fatalf("offline SQLite extraction missed the real cookie: %#v", offlineCookies)
			}
			zeroPortID := "live-sqlite-import-" + engine
			createInstalledSessionBrowser(t, store, zeroPortID, engine, "xvnc", verifyURL)
			zeroBrowser, err := store.LoadBrowser(zeroPortID)
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.PrepareOpenedCapsule(zeroPortID, filepath.Join(manager.config.ProfileRoot, zeroPortID), zeroBrowser.Config.PolicyJSON,
				capsule.OpenResult{Manifest: capsule.Manifest{OriginPlatform: "darwin"}, SessionFiles: offlineOpened.SessionFiles}); err != nil {
				t.Fatal(err)
			}
			if _, err := manager.Start(context.Background(), zeroPortID, UnlockMaterial{}); err != nil {
				t.Fatalf("start zero-port restored browser: %v", err)
			}
			waitLiveCookieRequest(t, verifyRequests, "sid=session-token")
			if _, err := store.GetSetting(pendingSessionPrefix + zeroPortID); err == nil {
				t.Fatal("zero-port startup did not consume the injected cookie session")
			}
			stopLiveBrowser(t, manager, zeroPortID)
		})
	}
}

func newInstalledLogicalSessionManager(t *testing.T, engineRoot, xvfbPath, directDisplay, offlineDisplay string) (*Manager, *sqlstore.NodeStore, []byte) {
	t.Helper()
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("installed-session-key", "installed-session-recovery-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	privateKey := append([]byte(nil), vault.PrivateKey...)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot, DirectEnabled: true,
		XvncCommand: CommandConfig{Executable: xvfbPath, Args: []string{"-screen", "0", "1600x900x24", "-nolisten", "tcp"}}})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{Signer: capsule.Signer{SigKeyID: "installed-session-signer", PrivateKey: signerKey},
		VaultPub: vault.PublicOnly(), EncKeyID: "installed-session-key", Store: store, Backend: backend, EngineRoot: engineRoot,
		ProfileRoot: filepath.Join(root, "profiles"), RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules"),
		HostOS: "linux", Displays: map[string]DisplayDriver{"direct": sessionTestDisplayDriver{display: directDisplay},
			"xvnc": sessionTestDisplayDriver{display: offlineDisplay}}})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		manager.Close()
		store.Close()
	})
	return manager, store, privateKey
}

func createInstalledSessionBrowser(t *testing.T, store *sqlstore.NodeStore, browserID, engine, displayDriver, startURL string) {
	t.Helper()
	policy, err := json.Marshal(BrowserPolicy{SessionMode: "persistent", StartURL: startURL, IdleMode: "inherit", CacheLimitMode: "inherit"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: browserID, OwnerEpoch: 1, RunState: "stopped",
		Config: sqlstore.BrowserConfig{Name: browserID, Engine: engine, EngineVersion: "installed", DisplayDriver: displayDriver,
			CacheMode: "local_cached", LeasePolicy: "offline_autonomous", PolicyJSON: string(policy)}}); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(FingerprintConfig{Seed: 8321, OSPersona: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.FingerprintJSON = string(fingerprint)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

type sessionTestDisplayDriver struct {
	display string
}

func (driver sessionTestDisplayDriver) Name() string { return "xvfb-test" }

func (sessionTestDisplayDriver) Capabilities() DisplayCapabilities { return DisplayCapabilities{} }

func (driver sessionTestDisplayDriver) Prepare(spec DisplaySpec) (DisplayPlan, error) {
	number := strings.TrimPrefix(driver.display, ":")
	if _, err := strconv.Atoi(number); err != nil {
		return DisplayPlan{}, err
	}
	return DisplayPlan{Name: "xvfb-test", SocketPath: filepath.Join("/tmp/.X11-unix", "X"+number),
		Env: map[string]string{"DISPLAY": driver.display}, Args: []string{driver.display}}, nil
}

func unusedXDisplay(t *testing.T) string {
	t.Helper()
	for number := os.Getpid()%300 + 200; number < 600; number++ {
		if _, err := os.Stat(filepath.Join("/tmp/.X11-unix", "X"+strconv.Itoa(number))); errors.Is(err, os.ErrNotExist) {
			if _, err := os.Stat(fmt.Sprintf("/tmp/.X%d-lock", number)); errors.Is(err, os.ErrNotExist) {
				return fmt.Sprintf(":%d", number)
			}
		}
	}
	t.Fatal("no free X display found")
	return ""
}

func startSessionTestXvfb(t *testing.T, xvfbPath, display string) *exec.Cmd {
	t.Helper()
	command := exec.Command(xvfbPath, display, "-screen", "0", "1600x900x24", "-nolisten", "tcp")
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("/tmp/.X11-unix", "X"+strings.TrimPrefix(display, ":"))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return command
		}
		if command.ProcessState != nil && command.ProcessState.Exited() {
			t.Fatalf("Xvfb exited before socket creation")
		}
		time.Sleep(25 * time.Millisecond)
	}
	stopSessionTestXvfb(command)
	t.Fatalf("Xvfb socket was not created at %s", path)
	return nil
}

func stopSessionTestXvfb(command *exec.Cmd) {
	if command == nil || command.Process == nil {
		return
	}
	_ = command.Process.Kill()
	_ = command.Wait()
}

func waitLiveProtocolTarget(t *testing.T, manager *Manager, browserID string) *ProtocolTarget {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	target, err := manager.ProtocolTarget(ctx, browserID)
	if err != nil {
		browser, _ := manager.config.Store.LoadBrowser(browserID)
		logPath := filepath.Join(manager.config.RuntimeRoot, browserID, "browser.log")
		logBytes, _ := os.ReadFile(logPath)
		t.Fatalf("wait for %s protocol target: %v, browser=%#v log=%s", browserID, err, browser, logBytes)
	}
	return target
}

func navigateLivePage(t *testing.T, target *ProtocolTarget, rawURL string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := target.Navigate(ctx, rawURL); err != nil {
		t.Fatal(err)
	}
}

func waitLiveLocalStorage(t *testing.T, target *ProtocolTarget, expected string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var value string
		err := target.evaluate(ctx, `localStorage.getItem("session-key")`, func(raw json.RawMessage) error { return json.Unmarshal(raw, &value) })
		cancel()
		if err == nil && value == expected {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("localStorage did not become %q", expected)
}

func waitLiveCookieRequest(t *testing.T, requests <-chan string, expected string) {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	var received []string
	for {
		select {
		case value := <-requests:
			received = append(received, value)
			if strings.Contains(value, expected) {
				return
			}
		case <-timer.C:
			t.Fatalf("server did not receive Cookie header containing %q, received=%q", expected, received)
		}
	}
}

func stopLiveBrowser(t *testing.T, manager *Manager, browserID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := manager.Stop(ctx, browserID); err != nil {
		t.Fatalf("stop %s: %v", browserID, err)
	}
	manager.mu.Lock()
	entry := manager.running[browserID]
	manager.mu.Unlock()
	if entry == nil {
		return
	}
	select {
	case <-entry.exited:
	case <-ctx.Done():
		t.Fatalf("browser %s did not exit: %v", browserID, ctx.Err())
	}
}

func hasLogicalCookie(cookies []LogicalCookie, name, value string, httpOnly bool) bool {
	for _, cookie := range cookies {
		if cookie.Name == name && cookie.Value == value && cookie.HTTPOnly == httpOnly {
			return true
		}
	}
	return false
}

func newLogicalSessionManager(t *testing.T, hostOS string) (*Manager, *sqlstore.NodeStore, []byte, []byte) {
	t.Helper()
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("logical-session-key", "logical-session-recovery-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	publicKey := append([]byte(nil), vault.PublicKey...)
	privateKey := append([]byte(nil), vault.PrivateKey...)
	manager, err := NewManager(ManagerConfig{Signer: capsule.Signer{SigKeyID: "logical-session-signer", PrivateKey: signerKey},
		VaultPub: vault.PublicOnly(), EncKeyID: "logical-session-key", Store: store, Backend: &stubBackend{}, HostOS: hostOS,
		EngineRoot: filepath.Join(root, "engines"), ProfileRoot: filepath.Join(root, "profiles"),
		RuntimeRoot: filepath.Join(root, "runtime"), CapsulesDir: filepath.Join(root, "capsules")})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		manager.Close()
		store.Close()
	})
	return manager, store, publicKey, privateKey
}

func createLogicalSessionBrowser(t *testing.T, store *sqlstore.NodeStore, browserID string, stateSeq uint64, sessionMode string) {
	t.Helper()
	policy, err := json.Marshal(BrowserPolicy{SessionMode: sessionMode, IdleMode: "inherit", CacheLimitMode: "inherit"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: browserID, OwnerEpoch: 1, StateSeq: stateSeq, RunState: "stopped",
		Config: sqlstore.BrowserConfig{Name: browserID, Engine: "chromix", DisplayDriver: "direct", CacheMode: "local_cached",
			LeasePolicy: "offline_autonomous", PolicyJSON: string(policy)}}); err != nil {
		t.Fatal(err)
	}
}

func testLogicalSessionFiles(t *testing.T) map[string][]byte {
	t.Helper()
	cookies, err := json.Marshal([]LogicalCookie{{Name: "session", Value: "plain-secret", Domain: "example.test", Path: "/",
		HTTPOnly: true, SameSite: "Lax", HostOnly: true, PartitionKey: "https://example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	storage, err := json.Marshal(map[string]map[string]string{"https://example.test": {"token": "local-value"}})
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"cookies.json": cookies, "local_storage.json": storage}
}

func writeLogicalTestCapsule(t *testing.T, manager *Manager, path, browserID string, seq uint64, origin, profileDir string, files map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	manifest := capsule.Manifest{BrowserID: browserID, Name: browserID, Engine: "chromix", OriginPlatform: origin,
		Policy: json.RawMessage(`{"session_mode":"persistent"}`)}
	_, sealErr := capsule.Seal(file, profileDir, files, capsule.SealMeta{BrowserID: browserID, OwnerEpoch: 1,
		StateSeq: seq, EncKeyID: manager.config.EncKeyID}, manifest, manager.config.VaultPub, manager.config.Signer)
	closeErr := file.Close()
	if sealErr != nil {
		t.Fatal(sealErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
}

func openTestCapsule(t *testing.T, path string, vaultPrivate []byte) capsule.OpenResult {
	t.Helper()
	dek := testCapsuleDEK(t, path, vaultPrivate)
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	opened, openErr := capsule.OpenWithDEK(file, dek, t.TempDir(), capsule.Limits{})
	closeErr := file.Close()
	clear(dek)
	if openErr != nil {
		t.Fatal(openErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	return opened
}

func testCapsuleDEK(t *testing.T, path string, vaultPrivate []byte) []byte {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	header, err := capsule.InspectHeader(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := capsule.UnwrapDEK(header, vaultPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return dek
}

func encryptChromixTestValue(t *testing.T, password string, iterations int, plaintext []byte) []byte {
	t.Helper()
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	plain := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	key := pbkdf2.Key([]byte(password), []byte("saltysalt"), iterations, 16, sha1.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, []byte("                ")).CryptBlocks(ciphertext, plain)
	return append([]byte("v10"), ciphertext...)
}
