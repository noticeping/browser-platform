package nodeweb

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

const testAdminPassword = "test-admin-password"
const testRecoveryPassphrase = "test-node-recovery-passphrase"

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
var tokenPattern = regexp.MustCompile(`id="minted-node-token"[^>]*>\s*([^<]+)`)
var idPattern = regexp.MustCompile(`/browsers/([a-f0-9]+)/?$`)

func TestNodewebChildProcess(t *testing.T) {
	if os.Getenv("BP_NODEWEB_TEST_CHILD") != "1" {
		return
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	<-signals
	os.Exit(0)
}

func TestNodeServerCapsuleImportAndMCP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native signal helper is exercised on Unix-like test hosts")
	}
	firstDir := t.TempDir()
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go testSOCKSProbe(proxyListener)
	first, firstHTTP := startTestNode(t, firstDir)
	defer first.Close()
	login(t, firstHTTP.client, firstHTTP.url)
	csrf := pageCSRF(t, firstHTTP.client, firstHTTP.url+"/")

	badForm := url.Values{"csrf": {"wrong"}, "name": {"csrf-check"}}
	response := postForm(t, firstHTTP.client, firstHTTP.url+"/browsers", badForm)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid CSRF token returned %d", response.StatusCode)
	}
	response.Body.Close()

	createForm := url.Values{
		"csrf": {csrf}, "name": {"Integration browser"}, "engine": {"chromix"}, "display_driver": {"selkies"},
		"region_id": {"region-us"}, "display_id": {"auto"}, "os_persona": {"linux"}, "cache_mode": {"local_cached"},
		"lease_policy": {"offline_autonomous"}, "custom_proxy_url": {"socks5://user:pass@" + proxyListener.Addr().String()},
		"tags": {"integration, v3"}, "notes": {"nodeweb integration"},
	}
	response = postForm(t, firstHTTP.client, firstHTTP.url+"/browsers", createForm)
	response.Body.Close()
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	matches := idPattern.FindStringSubmatch(location.Path)
	if len(matches) != 2 {
		t.Fatalf("browser create did not redirect to detail page: %s", response.Request.URL)
	}
	browserID := matches[1]
	created, err := first.store.LoadBrowser(browserID)
	if err != nil {
		t.Fatal(err)
	}
	var createdPolicy map[string]json.RawMessage
	if err := json.Unmarshal([]byte(created.Config.PolicyJSON), &createdPolicy); err != nil {
		t.Fatal(err)
	}
	if _, ok := createdPolicy["display_driver"]; ok {
		t.Fatalf("standalone browser policy contains display_driver: %s", created.Config.PolicyJSON)
	}
	csrf = pageCSRF(t, firstHTTP.client, firstHTTP.url+"/")
	response = postForm(t, firstHTTP.client, firstHTTP.url+"/browsers/"+browserID+"/start", url.Values{"csrf": {csrf}})
	if response.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("browser start returned %d: %s", response.StatusCode, body)
	}
	response.Body.Close()
	viewResponse, err := firstHTTP.client.Get(firstHTTP.url + "/browsers/" + browserID + "/view")
	if err != nil {
		t.Fatal(err)
	}
	viewBody, err := io.ReadAll(viewResponse.Body)
	viewResponse.Body.Close()
	if err != nil || !strings.Contains(string(viewBody), "/view/handoff?code=") {
		t.Fatalf("view handoff was not rendered: %v", err)
	}
	csrf = pageCSRF(t, firstHTTP.client, firstHTTP.url+"/")
	response = postForm(t, firstHTTP.client, firstHTTP.url+"/browsers/"+browserID+"/stop", url.Values{"csrf": {csrf}})
	response.Body.Close()
	waitForCapsule(t, first.store, browserID, 1)

	download, err := firstHTTP.client.Get(firstHTTP.url + "/browsers/" + browserID + "/capsules/latest")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := io.ReadAll(download.Body)
	download.Body.Close()
	if err != nil || len(bundle) == 0 {
		t.Fatalf("capsule download failed: %v", err)
	}

	secondDir := t.TempDir()
	second, secondHTTP := startTestNode(t, secondDir)
	defer second.Close()
	login(t, secondHTTP.client, secondHTTP.url)
	csrf = pageCSRF(t, secondHTTP.client, secondHTTP.url+"/")
	response = postCapsule(t, secondHTTP.client, secondHTTP.url+"/capsules/import", csrf, testRecoveryPassphrase, bundle)
	response.Body.Close()
	imported, err := second.store.LoadBrowser(browserID)
	if err != nil || imported.StateSeq != 1 || imported.RunState != "stopped" {
		t.Fatalf("imported browser record is invalid: %#v, %v", imported, err)
	}
	templates, err := second.store.ListLocalTemplates()
	if err != nil || len(templates) != 0 {
		t.Fatalf("capsule import polluted local templates: %#v, %v", templates, err)
	}
	proxies, err := second.store.ListLocalProxies()
	if err != nil || len(proxies) != 0 {
		t.Fatalf("capsule import polluted local proxies: %#v, %v", proxies, err)
	}
	csrf = pageCSRF(t, secondHTTP.client, secondHTTP.url+"/")
	response = postForm(t, secondHTTP.client, secondHTTP.url+"/browsers/"+browserID+"/extract-template", url.Values{"csrf": {csrf}, "template_name": {"Imported fingerprint"}})
	response.Body.Close()
	response = postForm(t, secondHTTP.client, secondHTTP.url+"/browsers/"+browserID+"/extract-proxy", url.Values{"csrf": {csrf}, "proxy_name": {"Imported proxy"}})
	response.Body.Close()
	templates, err = second.store.ListLocalTemplates()
	if err != nil || len(templates) != 1 {
		t.Fatalf("manual template extraction failed: %#v, %v", templates, err)
	}
	proxies, err = second.store.ListLocalProxies()
	if err != nil || len(proxies) != 1 {
		t.Fatalf("manual proxy extraction failed: %#v, %v", proxies, err)
	}
	_, password, err := second.store.GetLocalProxy(proxies[0].ID)
	if err != nil || password != "pass" {
		t.Fatalf("extracted proxy password was not preserved: %q, %v", password, err)
	}

	csrf = pageCSRF(t, secondHTTP.client, secondHTTP.url+"/")
	response = postForm(t, secondHTTP.client, secondHTTP.url+"/tokens", url.Values{"csrf": {csrf}, "scope_browser_id": {"*"}})
	tokenPage, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	tokenMatches := tokenPattern.FindSubmatch(tokenPage)
	if len(tokenMatches) != 2 {
		t.Fatal("new MCP token was not displayed")
	}
	token := strings.TrimSpace(string(tokenMatches[1]))
	if !strings.HasPrefix(token, "bpnode1.") {
		t.Fatalf("unexpected token format %q", token)
	}
	sessionID := initializeMCP(t, secondHTTP.url, token)
	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_list","arguments":{}}}`
	req, err := http.NewRequest(http.MethodPost, secondHTTP.url+"/mcp", strings.NewReader(callBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Mcp-Session-Id", sessionID)
	req.Header.Set("Content-Type", "application/json")
	mcpResponse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, err := io.ReadAll(mcpResponse.Body)
	mcpResponse.Body.Close()
	if err != nil || mcpResponse.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), browserID) {
		t.Fatalf("browser_list MCP call failed: status %d body %s error %v", mcpResponse.StatusCode, mcpBody, err)
	}

	first.Close()
	second.Close()
}

func TestNodeImportCapsuleUsesAvailableDisplayDriver(t *testing.T) {
	node, _ := startTestNode(t, t.TempDir())
	defer node.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	backend, err := noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{
		EngineRoot:  t.TempDir(),
		XvncCommand: noderuntime.CommandConfig{Executable: executable},
	})
	if err != nil {
		t.Fatal(err)
	}
	node.server.cfg.RuntimeBackend = backend
	if got := strings.Join(node.server.availableDisplayDrivers(), ","); got != "xvnc" {
		t.Fatalf("available drivers = %s", got)
	}
	vault, err := capsule.GenerateVaultKey("source-enc-key", testRecoveryPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := capsule.Manifest{BrowserID: "browser-pure-xvnc", Name: "Legacy driver capsule", Engine: "chromix",
		Policy: json.RawMessage(`{"display_driver":"selkies","cache_mode":"local_cached","lease_policy":"offline_autonomous"}`)}
	var bundle bytes.Buffer
	_, err = capsule.Seal(&bundle, t.TempDir(), nil, capsule.SealMeta{BrowserID: manifest.BrowserID, OwnerEpoch: 1,
		StateSeq: 1, EncKeyID: "source-enc-key"}, manifest,
		capsule.VaultKeyPair{PublicKey: vault.PublicKey, PassSlot: vault.PassSlot},
		capsule.Signer{SigKeyID: "source-signer", PrivateKey: signingKey})
	if err != nil {
		t.Fatal(err)
	}
	login(t, node.client, node.http.URL)
	csrf := pageCSRF(t, node.client, node.http.URL+"/")
	response := postCapsule(t, node.client, node.http.URL+"/capsules/import", csrf, testRecoveryPassphrase, bundle.Bytes())
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("capsule import returned %d", response.StatusCode)
	}
	imported, err := node.store.LoadBrowser(manifest.BrowserID)
	if err != nil || imported.Config.DisplayDriver != "xvnc" {
		t.Fatalf("imported display driver = %q, %v", imported.Config.DisplayDriver, err)
	}
}

func TestBrowserSnapshotContainsDisplayFieldsWithoutProxyCredentials(t *testing.T) {
	node, _ := startTestNode(t, t.TempDir())
	defer node.Close()
	browserID := "browser-snapshot"
	if err := node.store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	proxyCipher, err := node.server.sealProxy(proxyConfig{Mode: localrelay.ModeSOCKS5, UpstreamAddr: "proxy.example:1080",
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
	snapshotJSON := node.server.browserSnapshotJSON(browser)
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

type testHTTPNode struct {
	url    string
	client *http.Client
}

type testNode struct {
	server *Server
	store  *sqlstore.NodeStore
	http   *httptest.Server
	client *http.Client
}

func (node *testNode) Close() {
	node.http.Close()
	_ = node.server.Close()
}

func startTestNode(t *testing.T, dir string) (*testNode, testHTTPNode) {
	t.Helper()
	store, err := sqlstore.OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	engineRoot := filepath.Join(dir, "engines")
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	enginePath := filepath.Join(engineRoot, "test-engine")
	if err := copyFile(executable, enginePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(enginePath, 0o700); err != nil {
		t.Fatal(err)
	}
	childArgs := []string{"-test.run=TestNodewebChildProcess"}
	native, err := noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{
		EngineRoot:     engineRoot,
		SelkiesCommand: noderuntime.CommandConfig{Executable: executable, Args: childArgs, Env: map[string]string{"BP_NODEWEB_TEST_CHILD": "1"}},
		XvncCommand:    noderuntime.CommandConfig{Executable: executable, Args: childArgs, Env: map[string]string{"BP_NODEWEB_TEST_CHILD": "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	plugin := testPlugin{args: childArgs}
	server, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1", Backend: "native", EngineRoot: engineRoot,
		RuntimeBackend: native, Store: store, AdminPassword: testAdminPassword, RecoveryPassphrase: testRecoveryPassphrase,
		Plugins: map[string]engines.Plugin{"chromix": plugin, "camoufox": plugin}})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(server)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	node := &testNode{server: server, store: store, http: httpServer, client: client}
	return node, testHTTPNode{url: httpServer.URL, client: client}
}

type testPlugin struct{ args []string }

func (plugin testPlugin) Name() string { return "chromix" }

func (plugin testPlugin) BuildLaunchSpec(engines.LaunchInput) (engines.LaunchSpec, error) {
	return engines.LaunchSpec{ExecutableRel: "test-engine", Args: plugin.args, Env: map[string]string{"BP_NODEWEB_TEST_CHILD": "1"}, GracefulStop: engines.GracefulStopProcessSignal}, nil
}

func testSOCKSProbe(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			var greeting [3]byte
			_, _ = io.ReadFull(connection, greeting[:])
			_, _ = connection.Write([]byte{5, greeting[2]})
			if greeting[2] != 2 {
				return
			}
			var authHeader [2]byte
			_, _ = io.ReadFull(connection, authHeader[:])
			credentials := make([]byte, int(authHeader[1])+1)
			_, _ = io.ReadFull(connection, credentials)
			password := make([]byte, int(credentials[len(credentials)-1]))
			_, _ = io.ReadFull(connection, password)
			_, _ = connection.Write([]byte{1, 0})
		}()
	}
}

func login(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	response, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	response = postForm(t, client, baseURL+"/login", url.Values{"password": {testAdminPassword}})
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("login returned %d", response.StatusCode)
	}
}

func pageCSRF(t *testing.T, client *http.Client, pageURL string) string {
	t.Helper()
	response, err := client.Get(pageURL)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	match := csrfPattern.FindSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("page did not include a CSRF token: %s", pageURL)
	}
	return string(match[1])
}

func postForm(t *testing.T, client *http.Client, target string, values url.Values) *http.Response {
	t.Helper()
	response, err := client.PostForm(target, values)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func postCapsule(t *testing.T, client *http.Client, target, csrf, passphrase string, bundle []byte) *http.Response {
	t.Helper()
	reader, writer := io.Pipe()
	multipartWriter := multipart.NewWriter(writer)
	contentType := multipartWriter.FormDataContentType()
	go func() {
		defer writer.Close()
		_ = multipartWriter.WriteField("csrf", csrf)
		_ = multipartWriter.WriteField("passphrase", passphrase)
		file, err := multipartWriter.CreateFormFile("capsule", "restore.bpbundle")
		if err == nil {
			_, err = file.Write(bundle)
		}
		if err != nil {
			writer.CloseWithError(err)
			return
		}
		_ = multipartWriter.Close()
	}()
	request, err := http.NewRequest(http.MethodPost, target, reader)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", contentType)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func waitForCapsule(t *testing.T, store *sqlstore.NodeStore, browserID string, stateSeq uint64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		browser, err := store.LoadBrowser(browserID)
		if err == nil && browser.StateSeq == stateSeq && browser.RunState == "stopped" {
			capsules, err := store.ListCapsules(browserID)
			if err == nil && len(capsules) > 0 {
				if _, err := os.Stat(capsules[0].Path); err == nil {
					return
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("browser %s did not seal state sequence %d", browserID, stateSeq)
}

func initializeMCP(t *testing.T, endpoint, token string) string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	request, err := http.NewRequest(http.MethodPost, endpoint+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("MCP initialize returned %d", response.StatusCode)
	}
	return response.Header.Get("Mcp-Session-Id")
}

func TestNativeDisplayDriverEnvironmentIsIndependent(t *testing.T) {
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
	node, _ := startTestNode(t, filepath.Join(t.TempDir(), "node"))
	defer node.Close()
	handler := node.server.internalTunnelHandler()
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
}
