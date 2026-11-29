package nodeweb

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
)

func TestCenterDispatchCustomFingerprintSeedAndUpdatePreservation(t *testing.T) {
	node, _ := startTestNode(t, t.TempDir())
	defer node.Close()
	region := fptemplates.RegionTemplate{ID: "region-test", Name: "Test Region", Timezone: "Europe/Paris", Languages: []string{"fr-FR"}}
	display := fptemplates.DisplayTemplate{ID: "display-test", Name: "Test Display", Mode: "fixed", DPR: "fixed-2", Width: 1600, Height: 900}
	fingerprintJSON, _ := json.Marshal(noderuntime.FingerprintConfig{Region: region, Display: display, OSPersona: "linux"})
	request := dispatchedBrowser{BrowserID: "browser-custom", OwnerEpoch: 1, Name: "Custom", Engine: "chromix",
		OSPersona: "linux", DisplayDriver: "selkies", RegionID: region.ID, DisplayID: display.ID,
		FingerprintJSON: string(fingerprintJSON), ProxyURL: "http://user:pass@127.0.0.1:3128", ProxySuffixMode: "dot"}
	config, err := node.server.dispatchedConfig(request)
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
	if _, err := node.server.createDispatchedBrowser(request); err != nil {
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
	node.server.internalTunnelHandler().ServeHTTP(recorder, requestHTTP)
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
	node, _ := startTestNode(t, t.TempDir())
	defer node.Close()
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
	node.server.internalTunnelHandler().ServeHTTP(recorder, request)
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
