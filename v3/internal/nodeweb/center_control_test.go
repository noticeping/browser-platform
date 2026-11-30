package nodeweb

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
)

func TestCenterDispatchCustomFingerprintSeedAndUpdatePreservation(t *testing.T) {
	node := startTestNode(t)
	region := fptemplates.RegionTemplate{ID: "region-test", Name: "Test Region", Timezone: "Europe/Paris", Languages: []string{"fr-FR"}}
	display := fptemplates.DisplayTemplate{ID: "display-test", Name: "Test Display", Mode: "fixed", DPR: "fixed-2", Width: 1600, Height: 900}
	fingerprintJSON, _ := json.Marshal(noderuntime.FingerprintConfig{Region: region, Display: display, OSPersona: "linux"})
	request := dispatchedBrowser{BrowserID: "browser-custom", OwnerEpoch: 1, Name: "Custom", Engine: "chromix",
		OSPersona: "linux", DisplayDriver: "selkies", RegionID: region.ID, DisplayID: display.ID,
		FingerprintJSON: string(fingerprintJSON), ProxyURL: "http://user:pass@127.0.0.1:3128", ProxySuffixMode: "dot"}
	config, err := node.dispatchedConfig(request)
	if err != nil {
		t.Fatal(err)
	}
	var first noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(config.FingerprintJSON), &first); err != nil {
		t.Fatal(err)
	}
	if first.Seed == 0 || first.Seed != deterministicSeed(request.BrowserID) || first.Persona.Engine != "chromix" || first.Persona.FingerprintSeed != first.Seed {
		t.Fatalf("dispatched fingerprint defaults = %#v", first)
	}
	if _, err := node.createDispatchedBrowser(request); err != nil {
		t.Fatal(err)
	}
	updatedRegion := fptemplates.RegionTemplate{ID: "region-updated", Name: "Updated Region", Timezone: "Asia/Tokyo", Languages: []string{"ja-JP"}}
	updatedDisplay := fptemplates.DisplayTemplate{ID: "display-updated", Name: "Updated Display", Mode: "fixed", DPR: "fixed-3", Width: 1920, Height: 1080}
	updatedJSON, _ := json.Marshal(noderuntime.FingerprintConfig{Seed: 99, Persona: fptemplates.DeriveRoundPersona("other", "camoufox", "round-2", ""),
		Region: updatedRegion, Display: updatedDisplay, OSPersona: "windows"})
	payload, _ := json.Marshal(map[string]string{"name": "Updated", "display_driver": "selkies", "os_persona": "windows",
		"region_id": updatedRegion.ID, "display_id": updatedDisplay.ID, "proxy_mode": "keep", "fingerprint_json": string(updatedJSON),
		"proxy_suffix_mode": "dot", "proxy_ca_pem": "", "cache_mode": "local_cached", "lease_policy": "offline_autonomous"})
	recorder := httptest.NewRecorder()
	requestHTTP := httptest.NewRequest(http.MethodPost, "/_center/browsers/browser-custom/config", strings.NewReader(string(payload)))
	node.internalTunnelHandler().ServeHTTP(recorder, requestHTTP)
	if recorder.Code != http.StatusOK {
		t.Fatalf("custom fingerprint update returned %d: %s", recorder.Code, recorder.Body.String())
	}
	stored, err := node.store.LoadBrowser("browser-custom")
	if err != nil {
		t.Fatal(err)
	}
	var after noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(stored.Config.FingerprintJSON), &after); err != nil {
		t.Fatal(err)
	}
	if after.Region.ID != updatedRegion.ID || after.Display.ID != updatedDisplay.ID || after.OSPersona != "windows" ||
		after.Seed != first.Seed || after.Persona != first.Persona {
		t.Fatalf("updated fingerprint = %#v, original %#v", after, first)
	}
	proxyPlain, err := node.store.OpenSecret(stored.Config.ProxyCipher)
	if err != nil {
		t.Fatal(err)
	}
	var proxy proxyConfig
	if err := json.Unmarshal([]byte(proxyPlain), &proxy); err != nil || proxy.UsernameSuffixMode != "dot" {
		t.Fatalf("updated proxy config = %#v, %v", proxy, err)
	}
}

func TestCenterProxyConnectivityTestLoopback(t *testing.T) {
	node := startTestNode(t)
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		connection, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = bufio.NewReader(connection).ReadString('\n')
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection established\r\n\r\n")
	}()
	host, portText, _ := net.SplitHostPort(proxyListener.Addr().String())
	port, _ := strconv.Atoi(portText)
	body := fmt.Sprintf(`{"protocol":"http","host":%q,"port":%d,"username":"user","password":"pass","username_suffix_mode":"dot"}`, host, port)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/_center/proxies/test", strings.NewReader(body))
	node.internalTunnelHandler().ServeHTTP(recorder, request)
	var result struct {
		OK        bool  `json:"ok"`
		LatencyMs int64 `json:"latency_ms"`
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || !result.OK || result.LatencyMs < 0 {
		t.Fatalf("loopback proxy probe = %d %s", recorder.Code, recorder.Body.String())
	}
	if result.LatencyMs == 0 {
		t.Log("loopback proxy handshake completed within the current timer tick")
	}
}

func TestCenterDirectOriginControlUpdatesAndClears(t *testing.T) {
	node := startTestNode(t)
	handler := node.internalTunnelHandler()

	request := httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(`{"direct_origin":" https://direct.example/// "}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent || node.display.AllowedOrigin() != "https://direct.example" {
		t.Fatalf("direct origin update = %d, %q, %s", recorder.Code, node.display.AllowedOrigin(), recorder.Body.String())
	}
	stored, err := node.store.GetSetting("direct_origin")
	if err != nil || stored != "https://direct.example" {
		t.Fatalf("stored direct origin = %q, %v", stored, err)
	}
	if err := node.store.CreateBrowser("direct-origin-browser", 1); err != nil {
		t.Fatal(err)
	}
	code := node.display.IssueHandoff("direct-origin-browser", "viewer", time.Minute)
	viewer, err := node.display.ExchangeHandoff(code)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/view/direct-origin-browser/_bp/collab", strings.NewReader(`{"action":"end_operation"}`))
	request.Header.Set("Origin", "https://direct.example")
	request.AddCookie(viewer.Cookie)
	recorder = httptest.NewRecorder()
	node.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("direct _bp request returned %d: %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(`{"direct_origin":"https://direct.example/path"}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || node.display.AllowedOrigin() != "https://direct.example" {
		t.Fatalf("invalid direct origin update = %d, %q", recorder.Code, node.display.AllowedOrigin())
	}

	request = httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(`{"direct_origin":""}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent || node.display.AllowedOrigin() != node.defaultOrigin {
		t.Fatalf("direct origin clear = %d, %q", recorder.Code, node.display.AllowedOrigin())
	}
	stored, err = node.store.GetSetting("direct_origin")
	if err != nil || stored != "" {
		t.Fatalf("cleared direct origin = %q, %v", stored, err)
	}
}

type imagePullRuntimeBackend struct {
	noderuntime.RuntimeBackend
	pulled []string
	err    error
}

func (b *imagePullRuntimeBackend) PullConfiguredImages(context.Context) ([]string, error) {
	return b.pulled, b.err
}

func TestCenterUpgradeAndDockerImageTunnelEndpoints(t *testing.T) {
	node := startTestNode(t)
	handler := node.internalTunnelHandler()
	containerized := true
	node.updater = selfupdate.NewUpdater(selfupdate.UpdaterConfig{Component: "node", Containerized: &containerized})
	request := httptest.NewRequest(http.MethodGet, "/_center/upgrade", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	var status struct {
		Capabilities selfupdate.Capabilities  `json:"capabilities"`
		Status       selfupdate.UpgradeStatus `json:"status"`
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &status) != nil || status.Capabilities.Supported || status.Status.Stage != "" {
		t.Fatalf("GET upgrade = %d %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/_center/upgrade", strings.NewReader(`{"url":"https://example.invalid/release.tar.gz"}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), status.Capabilities.Reason) {
		t.Fatalf("POST unsupported upgrade = %d %s", recorder.Code, recorder.Body.String())
	}

	backend := &imagePullRuntimeBackend{pulled: []string{"team/relay:latest", "team/browser:latest"}}
	node.cfg.RuntimeBackend = backend
	request = httptest.NewRequest(http.MethodPost, "/_center/docker/pull-images", nil)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	var result struct {
		Pulled []string `json:"pulled"`
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || !reflect.DeepEqual(result.Pulled, backend.pulled) {
		t.Fatalf("image pull = %d %s", recorder.Code, recorder.Body.String())
	}
	backend.err = errors.New("registry unavailable")
	request = httptest.NewRequest(http.MethodPost, "/_center/docker/pull-images", nil)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway || !strings.Contains(recorder.Body.String(), backend.err.Error()) {
		t.Fatalf("failed image pull = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestStartupUsesOnlyValidStoredDirectOrigin(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		stored   string
		expected string
	}{
		{name: "valid stored origin", stored: "https://stored.example", expected: "https://stored.example"},
		{name: "invalid stored origin", stored: "ftp://stored.example", expected: "http://127.0.0.1"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := sqlstore.OpenNodeStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting("direct_origin", testCase.stored); err != nil {
				store.Close()
				t.Fatal(err)
			}
			server, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1", Backend: "native", Store: store,
				RecoveryPassphrase: "startup origin recovery passphrase"})
			if err != nil {
				store.Close()
				t.Fatal(err)
			}
			defer server.Close()
			if server.display.AllowedOrigin() != testCase.expected {
				t.Fatalf("startup allowed origin = %q, want %q", server.display.AllowedOrigin(), testCase.expected)
			}
		})
	}
}
