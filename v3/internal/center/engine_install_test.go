package center

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/engines"
)

func TestNodeEngineCheckUpdatesEndpoint(t *testing.T) {
	mockGitHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/xiaozhou26/Chromix/releases":
			_, _ = fmt.Fprint(w, `[{"tag_name":"v158.0.1","draft":false,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/chromix.zip","digest":"sha256:ABCDEF","size":123}]}]`)
		case "/repos/daijro/camoufox/releases":
			_, _ = fmt.Fprint(w, `[{"tag_name":"v159.0-beta.44","draft":false,"prerelease":true,"assets":[{"name":"camoufox-159.0-beta.44-lin.x86_64.zip","browser_download_url":"https://example.invalid/camoufox.zip","digest":"SHA256:123ABC","size":456}]}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mockGitHub.Close)

	now := time.Now().Truncate(time.Second)
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{
		Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "recovery test passphrase 123",
		AllowLoopbackCertHeader: true, Now: func() time.Time { return now }, UpstreamAPIBase: mockGitHub.URL,
	})
	if err != nil {
		panel.Close()
		t.Fatal(err)
	}
	panel.Config.Handler = service
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: now}
	t.Cleanup(func() {
		panel.Close()
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})

	enrollment := test.enroll(t, "node-engine-updates", "")
	capabilities := `{"goos":"linux","goarch":"amd64","installed_engines":[{"engine":"chromix","version":"157.0.8103.78"},{"engine":"camoufox","version":"159.0-beta.100"}]}`
	if err := test.server.store.RecordNodeHeartbeat(enrollment.NodeID, now.Unix(), capabilities); err != nil {
		t.Fatal(err)
	}
	client, _ := test.login(t)
	response, err := client.Get(test.http.URL + "/nodes/" + enrollment.NodeID + "/engines/check-updates?force=1")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET check-updates status = %d", response.StatusCode)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", response.Header.Get("Cache-Control"))
	}
	var result struct {
		GOOS      string                             `json:"goos"`
		GOARCH    string                             `json:"goarch"`
		CheckedAt int64                              `json:"checked_at"`
		Releases  map[string]engines.UpstreamRelease `json:"releases"`
		Relations map[string]engines.VersionRelation `json:"relations"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.GOOS != "linux" || result.GOARCH != "amd64" || result.CheckedAt == 0 {
		t.Fatalf("platform/checked_at = %#v", result)
	}
	chromix := result.Releases["chromix"]
	if chromix.Version != "158.0.1" || chromix.URL != "https://example.invalid/chromix.zip" || chromix.SHA256 != "abcdef" || chromix.Error != "" {
		t.Fatalf("chromix release = %#v", chromix)
	}
	camoufox := result.Releases["camoufox"]
	if camoufox.Version != "159.0-beta.44" || camoufox.URL != "https://example.invalid/camoufox.zip" || camoufox.SHA256 != "123abc" || camoufox.Error != "" {
		t.Fatalf("camoufox release = %#v", camoufox)
	}
	if result.Relations["chromix"] != engines.VersionUpdateMajor || result.Relations["camoufox"] != engines.VersionAhead {
		t.Fatalf("release relations = %#v", result.Relations)
	}

	capabilities = `{"goos":"linux","goarch":"amd64","installed_engines":[{"engine":"chromix","version":"157.0.8103.78-myfork"},{"engine":"camoufox","version":"159.0-beta.100"}]}`
	if err := test.server.store.RecordNodeHeartbeat(enrollment.NodeID, now.Unix(), capabilities); err != nil {
		t.Fatal(err)
	}
	customResponse, err := client.Get(test.http.URL + "/nodes/" + enrollment.NodeID + "/engines/check-updates?force=1")
	if err != nil {
		t.Fatal(err)
	}
	defer customResponse.Body.Close()
	var customResult struct {
		Relations map[string]engines.VersionRelation `json:"relations"`
	}
	if err := json.NewDecoder(customResponse.Body).Decode(&customResult); err != nil {
		t.Fatal(err)
	}
	if customResponse.StatusCode != http.StatusOK || customResult.Relations["chromix"] != engines.VersionCustom {
		t.Fatalf("custom version relation = %d %#v", customResponse.StatusCode, customResult.Relations)
	}
}

func TestNodesCheckVersionRefreshesEngineUpdates(t *testing.T) {
	var requestMu sync.Mutex
	upstreamRequests := make(map[string]int)
	mockGitHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMu.Lock()
		upstreamRequests[r.URL.Path]++
		requestMu.Unlock()
		switch r.URL.Path {
		case "/repos/noticeping/browser-platform/releases/latest":
			_, _ = fmt.Fprint(w, `{"tag_name":"v3.0.17","draft":false,"assets":[]}`)
		case "/repos/xiaozhou26/Chromix/releases":
			_, _ = fmt.Fprint(w, `[{"tag_name":"v158.0.1","draft":false,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/chromix.zip"}]}]`)
		case "/repos/daijro/camoufox/releases":
			_, _ = fmt.Fprint(w, `[{"tag_name":"v159.0-beta.44","draft":false,"prerelease":true,"assets":[{"name":"camoufox-159.0-beta.44-lin.x86_64.zip","browser_download_url":"https://example.invalid/camoufox.zip"}]}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mockGitHub.Close)

	now := time.Now().Truncate(time.Second)
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{
		Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "recovery test passphrase 123",
		AllowLoopbackCertHeader: true, Now: func() time.Time { return now },
		UpstreamAPIBase: mockGitHub.URL, ReleaseAPIBase: mockGitHub.URL,
	})
	if err != nil {
		panel.Close()
		t.Fatal(err)
	}
	panel.Config.Handler = service
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: now}
	t.Cleanup(func() {
		panel.Close()
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})

	versions := map[string]string{
		"node-patch-update": "158.0.0",
		"node-major-update": "157.0.8103.78",
		"node-ahead":        "159.0.0",
		"node-custom":       "157.0.8103.78-myfork",
	}
	for nodeID, version := range versions {
		enrollment := test.enroll(t, nodeID, "")
		capabilities := fmt.Sprintf(`{"goos":"linux","goarch":"amd64","installed_engines":[{"engine":"chromix","version":%q}]}`, version)
		if err := service.store.RecordNodeHeartbeat(enrollment.NodeID, now.Unix(), capabilities); err != nil {
			t.Fatal(err)
		}
	}

	client, csrf := test.login(t)
	form := url.Values{"csrf": {csrf}, "return": {"/nodes"}}
	request, err := http.NewRequest(http.MethodPost, test.http.URL+"/settings/system/check", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", test.http.URL)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/nodes" {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("check redirect = %d, location %q, body %s", response.StatusCode, response.Header.Get("Location"), body)
	}
	response.Body.Close()

	for nodeID, want := range map[string]string{
		"node-patch-update": string(engines.VersionUpdatePatch),
		"node-major-update": string(engines.VersionUpdateMajor),
		"node-ahead":        "",
		"node-custom":       "",
	} {
		node, err := service.store.GetNode(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		summary := service.nodeSummary(node, 0)
		if len(summary.InstalledEngines) != 1 {
			t.Fatalf("%s installed engines = %#v", nodeID, summary.InstalledEngines)
		}
		pill := summary.InstalledEngines[0]
		encodedPill, err := json.Marshal(pill)
		if err != nil {
			t.Fatal(err)
		}
		var pillFields map[string]json.RawMessage
		if err := json.Unmarshal(encodedPill, &pillFields); err != nil {
			t.Fatal(err)
		}
		if pillFields["Engine"] == nil || pillFields["Version"] == nil || pillFields["engine"] != nil || pillFields["version"] != nil {
			t.Errorf("%s engine pill JSON keys changed: %s", nodeID, encodedPill)
		}
		if pill.UpdateRelation != want {
			t.Errorf("%s update relation = %q, want %q", nodeID, pill.UpdateRelation, want)
		}
		if want != "" && pill.UpstreamVersion != "158.0.1" {
			t.Errorf("%s upstream version = %q", nodeID, pill.UpstreamVersion)
		}
		if want == "" && pill.UpstreamVersion != "" {
			t.Errorf("%s unexpectedly has upstream version %q", nodeID, pill.UpstreamVersion)
		}
	}

	page, err := client.Get(test.http.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || page.StatusCode != http.StatusOK {
		t.Fatalf("GET /nodes = %d, %v", page.StatusCode, err)
	}
	if !strings.Contains(string(body), "另有 2 个节点发现可更新内核（chromix v158.0.1）") {
		t.Fatalf("nodes flash omitted deduplicated engine update summary: %s", body)
	}

	requestMu.Lock()
	defer requestMu.Unlock()
	if upstreamRequests["/repos/xiaozhou26/Chromix/releases"] != 1 || upstreamRequests["/repos/daijro/camoufox/releases"] != 1 {
		t.Fatalf("upstream requests were not deduplicated by platform: %#v", upstreamRequests)
	}
}

func TestNodeEngineInstallOverMTLSTunnel(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "node-engine-install", "")
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(test.server)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(mtls.Close)
	_, nodeStore, _, _ := startCenterTunnelNode(t, test.http.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node tunnel did not come online")
	}
	client, csrf := test.login(t)
	pageResp, err := client.Get(test.http.URL + "/nodes/" + enrollment.NodeID + "/engines")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	if pageResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /nodes/%s/engines status = %d", enrollment.NodeID, pageResp.StatusCode)
	}
	for _, needle := range []string{"data-tab-group=\"node-engines-tabs\"", "data-engine-installer", "data-engine-card=\"chromix\"", "data-engine-card=\"camoufox\"", "手动登记本地目录"} {
		if !bytes.Contains(pageBody, []byte(needle)) {
			t.Fatalf("engines page missing %q", needle)
		}
	}
	archive := engineInstallTestZip(t, "camoufox", []byte("installed camoufox"))
	digest := sha256.Sum256(archive)
	archiveServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(archive)))
		_, _ = io.Copy(w, bytes.NewReader(archive))
	}))
	t.Cleanup(archiveServer.Close)
	form := url.Values{
		"csrf": {csrf}, "engine": {"camoufox"}, "version": {"test-version"}, "url": {archiveServer.URL},
		"sha256": {hex.EncodeToString(digest[:])},
	}
	request, err := http.NewRequest(http.MethodPost, test.http.URL+"/nodes/"+enrollment.NodeID+"/engines/install", bytes.NewBufferString(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var started struct {
		Stage string `json:"stage"`
	}
	err = json.NewDecoder(response.Body).Decode(&started)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusAccepted || started.Stage != "downloading" {
		t.Fatalf("install response = %d, %#v, %v", response.StatusCode, started, err)
	}
	statusURL := test.http.URL + "/nodes/" + enrollment.NodeID + "/engines/install-status"
	var status NodeEngineInstallStatusResponse
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		statusResponse, err := client.Get(statusURL)
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewDecoder(statusResponse.Body).Decode(&status)
		cacheControl := statusResponse.Header.Get("Cache-Control")
		statusResponse.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if statusResponse.StatusCode != http.StatusOK || cacheControl != "no-store" {
			t.Fatalf("install status response = %d, cache-control %q", statusResponse.StatusCode, cacheControl)
		}
		if status.Jobs["camoufox"].Stage == "done" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status.Jobs["camoufox"].Stage != "done" {
		t.Fatalf("install job did not finish: %#v", status.Jobs["camoufox"])
	}
	if status.GOOS == "" || status.GOARCH == "" || status.EngineRoot == "" || len(status.Engines) == 0 {
		t.Fatalf("center status is missing node engine data: %#v", status)
	}
	installedBinary, err := os.ReadFile(filepath.Join(status.EngineRoot, "camoufox", "camoufox"))
	if err != nil || string(installedBinary) != "installed camoufox" {
		t.Fatalf("installed engine binary = %q, %v", installedBinary, err)
	}
	registered, err := nodeStore.ListEngines()
	if err != nil || len(registered) != 1 || registered[0].Engine != "camoufox" || registered[0].Version != "test-version" {
		t.Fatalf("node SQLite engine registration = %#v, %v", registered, err)
	}
	cancelArchiveStarted := make(chan struct{})
	cancelArchiveStopped := make(chan struct{})
	cancelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("z"), 1024))
		w.(http.Flusher).Flush()
		close(cancelArchiveStarted)
		<-r.Context().Done()
		close(cancelArchiveStopped)
	}))
	t.Cleanup(cancelServer.Close)
	cancelForm := url.Values{"csrf": {csrf}, "engine": {"chromix"}, "url": {cancelServer.URL}}
	cancelRequest, err := http.NewRequest(http.MethodPost, test.http.URL+"/nodes/"+enrollment.NodeID+"/engines/install", bytes.NewBufferString(cancelForm.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	cancelRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cancelRequest.Header.Set("Accept", "application/json")
	cancelResponse, err := client.Do(cancelRequest)
	if err != nil {
		t.Fatal(err)
	}
	cancelResponse.Body.Close()
	if cancelResponse.StatusCode != http.StatusAccepted {
		t.Fatalf("second install start status = %d", cancelResponse.StatusCode)
	}
	<-cancelArchiveStarted
	cancelForm = url.Values{"csrf": {csrf}, "engine": {"chromix"}}
	cancelRequest, err = http.NewRequest(http.MethodPost, test.http.URL+"/nodes/"+enrollment.NodeID+"/engines/install/cancel", bytes.NewBufferString(cancelForm.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	cancelRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cancelRequest.Header.Set("Accept", "application/json")
	cancelResponse, err = client.Do(cancelRequest)
	if err != nil {
		t.Fatal(err)
	}
	var cancelled struct {
		Stage  string `json:"stage"`
		Active bool   `json:"active"`
	}
	err = json.NewDecoder(cancelResponse.Body).Decode(&cancelled)
	cancelResponse.Body.Close()
	if err != nil || cancelResponse.StatusCode != http.StatusOK || cancelled.Stage != "cancelled" || cancelled.Active {
		t.Fatalf("cancel response = %d, %#v, %v", cancelResponse.StatusCode, cancelled, err)
	}
	select {
	case <-cancelArchiveStopped:
	case <-time.After(5 * time.Second):
		t.Fatal("node did not stop the cancelled download")
	}
	statusResponse, err := client.Get(statusURL)
	if err != nil {
		t.Fatal(err)
	}
	var finalStatus NodeEngineInstallStatusResponse
	err = json.NewDecoder(statusResponse.Body).Decode(&finalStatus)
	statusResponse.Body.Close()
	if err != nil || finalStatus.Jobs["chromix"].Stage != "cancelled" {
		t.Fatalf("final cancellation status = %#v, %v", finalStatus.Jobs["chromix"], err)
	}
}

func engineInstallTestZip(t *testing.T, engine string, binary []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	header := &zip.FileHeader{Name: "package/" + engine}
	header.SetMode(0o755)
	file, err := writer.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(binary); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
