package center

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/noderuntime"
)

func TestFingerprintHealthProxyAttribution(t *testing.T) {
	test := newCenterTest(t)
	proxyWithoutCountry := StructuredProxyInput{ID: "proxy-no-country", Name: "No country proxy", Protocol: "socks5", Auth: "none",
		Host: "proxy-one.example", Port: 1080, ExitIPMode: "dynamic", State: "active"}
	if _, err := test.server.SaveStructuredProxy(proxyWithoutCountry); err != nil {
		t.Fatal(err)
	}
	proxyWithCountry := StructuredProxyInput{ID: "proxy-us", Name: "US proxy", Protocol: "http", Auth: "none",
		Host: "proxy-two.example", Port: 8080, ExitIPMode: "dynamic", ExitCountry: "US", State: "active"}
	if _, err := test.server.SaveStructuredProxy(proxyWithCountry); err != nil {
		t.Fatal(err)
	}

	saveBrowser := func(browserID, proxySummary string, desired *centerDispatchedBrowser) {
		t.Helper()
		snapshotJSON, err := json.Marshal(browserSnapshot{Name: browserID, ProxySummary: proxySummary})
		if err != nil {
			t.Fatal(err)
		}
		if err := test.server.store.RegisterNodeBrowser(browserID, "proxy-attribution-node", 1, "offline_autonomous", 0, string(snapshotJSON)); err != nil {
			t.Fatal(err)
		}
		if desired == nil {
			return
		}
		desiredJSON, err := json.Marshal(desired)
		if err != nil {
			t.Fatal(err)
		}
		if err := test.server.store.SaveDesiredBrowserConfig(browserID, string(desiredJSON)); err != nil {
			t.Fatal(err)
		}
	}

	saveBrowser("browser-proxy-no-country", "SOCKS5 proxy-one.example:1080", &centerDispatchedBrowser{GlobalProxyID: proxyWithoutCountry.ID})
	saveBrowser("browser-proxy-restored", "HTTP proxy-two.example:8080", nil)
	saveBrowser("browser-proxy-custom", "socks5://custom.example:9999", &centerDispatchedBrowser{ProxyURL: "socks5://custom.example:9999"})
	saveBrowser("browser-proxy-direct", "direct", nil)

	restoredBrowser, err := test.server.store.GetBrowser("browser-proxy-restored")
	if err != nil {
		t.Fatal(err)
	}
	globalProxy, err := test.server.GetStructuredProxy(proxyWithCountry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !browserReferencesProxy(test.server, restoredBrowser, globalProxy) {
		t.Fatal("restored browser did not match its global proxy from the snapshot summary")
	}

	health, err := test.server.BuildFingerprintHealth()
	if err != nil {
		t.Fatal(err)
	}
	rows := make(map[string]FingerprintHealthRow, len(health.Rows))
	for _, row := range health.Rows {
		rows[row.BrowserID] = row
	}
	noCountry := rows["browser-proxy-no-country"]
	if noCountry.ProxyName != proxyWithoutCountry.Name || noCountry.ProxyDeclaredCountry != "" || noCountry.ProxyDetectedCountry != "" {
		t.Errorf("proxy without country attribution = %#v", noCountry)
	}
	restored := rows["browser-proxy-restored"]
	if restored.ProxyName != proxyWithCountry.Name || restored.ProxyDeclaredCountry != "US" {
		t.Errorf("restored proxy attribution = %#v", restored)
	}
	custom := rows["browser-proxy-custom"]
	if custom.ProxyName != "" || custom.ProxySummary == "" {
		t.Errorf("custom proxy attribution = %#v", custom)
	}
	direct := rows["browser-proxy-direct"]
	if direct.ProxyName != "" || direct.ProxySummary != "" {
		t.Errorf("direct proxy attribution = %#v", direct)
	}
}

func TestP3MCPToolsCredentialFillZeroLeakCollabAndFleetHealth(t *testing.T) {
	const topSecret = "SuperSecret-VW-Password-99!"
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer broker-p3-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/items/vw-p3":
			_, _ = io.WriteString(w, `{"id":"vw-p3","name":"Portal","folder":"Ops","uris":["https://portal.example"],"username":"ops","has_password":true,"has_totp":true}`)
		case "/v1/resolve":
			_, _ = io.WriteString(w, `{"item_id":"vw-p3","field":"password","value":"`+topSecret+`","expires_in_seconds":0}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer broker.Close()

	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{
		Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center p3 recovery passphrase ok",
		CredBrokerURL: broker.URL, CredBrokerToken: "broker-p3-token",
	})
	if err != nil {
		panel.Close()
		t.Fatal(err)
	}
	panel.Config.Handler = service
	tlsConfig, err := service.NodeTLSConfig()
	if err != nil {
		service.Close()
		panel.Close()
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(service)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(func() {
		mtls.Close()
		panel.Close()
		_ = service.Close()
	})

	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-p3", "")
	_, _, _, _ = startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node tunnel did not come online")
	}

	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "br-p3-1", OwnerNodeID: enrollment.NodeID, Name: "P3 Main",
		Engine: "chromix", DisplayDriver: "xvnc", RegionID: "region-us", DisplayID: "auto",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "br-p3-2", OwnerNodeID: enrollment.NodeID, Name: "P3 Drift",
		Engine: "chromix", DisplayDriver: "xvnc", RegionID: "region-de", DisplayID: "auto",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := service.UpdateBrowserPolicy(ctx, "br-p3-1", func(p *noderuntime.BrowserPolicy) error {
		p.Accounts = []noderuntime.BrowserAccount{{
			ID: "acc-p3", Site: "portal.example", Account: "ops", Status: "active",
			Source: "broker", ItemID: "vw-p3", Folder: "Ops", HasSecret: true, HasTOTP: true, UpdatedAt: time.Now().UTC(),
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Mint two MCP tokens: one without allow_credential_fill, one with allow_credential_fill=true
	noFillSecret := "bpai1.p3nofilltoken1234567890"
	if err := service.store.SaveMCPTokenRich(noFillSecret, "no-fill", `{"mode":"all"}`, 0, false, false); err != nil {
		t.Fatal(err)
	}
	fillSecret := "bpai1.p3withfilltoken12345678"
	if err := service.store.SaveMCPTokenRich(fillSecret, "with-fill", `{"mode":"all"}`, 0, true, false); err != nil {
		t.Fatal(err)
	}
	initMCP := func(token string) string {
		req, _ := http.NewRequest(http.MethodPost, panel.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := panel.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		sid := resp.Header.Get("Mcp-Session-Id")
		if resp.StatusCode != http.StatusOK || sid == "" {
			t.Fatalf("MCP init = %d sid=%q", resp.StatusCode, sid)
		}
		return sid
	}
	rpc := func(token, sid, body string) []byte {
		req, _ := http.NewRequest(http.MethodPost, panel.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", sid)
		resp, err := panel.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP rpc = %d %s", resp.StatusCode, data)
		}
		return data
	}

	// 2. Verify tools/list exposes 26 tools (22 node + 4 center)
	sidNoFill := initMCP(noFillSecret)
	listRaw := rpc(noFillSecret, sidNoFill, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var listEnvelope struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRaw, &listEnvelope); err != nil || len(listEnvelope.Result.Tools) != 26 {
		t.Fatalf("tools/list count = %d err=%v raw=%s", len(listEnvelope.Result.Tools), err, listRaw)
	}

	// 3. list_browser_accounts returns metadata only
	accRaw := rpc(noFillSecret, sidNoFill, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_browser_accounts","arguments":{"browser_id":"br-p3-1"}}}`)
	if !bytes.Contains(accRaw, []byte("portal.example")) || bytes.Contains(accRaw, []byte(topSecret)) {
		t.Fatalf("list_browser_accounts unexpected = %s", accRaw)
	}

	// 4. fill_credential denied when allow_credential_fill=false
	deniedRaw := rpc(noFillSecret, sidNoFill, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fill_credential","arguments":{"browser_id":"br-p3-1","item_id":"vw-p3","field":"password","target":"portal.example","reason":"login"}}}`)
	if !bytes.Contains(deniedRaw, []byte("not allowed to fill credentials")) || bytes.Contains(deniedRaw, []byte(topSecret)) {
		t.Fatalf("fill_credential should be denied: %s", deniedRaw)
	}

	// 5. fill_credential with allow_credential_fill=true never leaks secret even on delivery failure (browser stopped)
	sidFill := initMCP(fillSecret)
	fillRaw := rpc(fillSecret, sidFill, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fill_credential","arguments":{"browser_id":"br-p3-1","item_id":"vw-p3","field":"password","target":"portal.example","reason":"login"}}}`)
	if bytes.Contains(fillRaw, []byte(topSecret)) {
		t.Fatalf("fill_credential leaked plaintext secret in response: %s", fillRaw)
	}

	// 5b. Tunnel MCP forwarding works without requiring node mcp_token in heartbeat capabilities
	statusRaw := rpc(noFillSecret, sidNoFill, `{"jsonrpc":"2.0","id":51,"method":"tools/call","params":{"name":"browser_status","arguments":{"browser_id":"br-p3-1"}}}`)
	if !bytes.Contains(statusRaw, []byte("br-p3-1")) || !bytes.Contains(statusRaw, []byte(`"isError":false`)) {
		t.Fatalf("tunnel MCP browser_status failed: %s", statusRaw)
	}

	// 6. Collab takeover/resume over tunnel
	st, err := service.ApplyCollabAction(ctx, "br-p3-1", "takeover", "verify login")
	if err != nil || !st.Active || st.Owner != "human" {
		t.Fatalf("ApplyCollabAction takeover = %#v err=%v", st, err)
	}
	gotCollab, err := service.GetCollabState(ctx, "br-p3-1")
	if err != nil || gotCollab.Owner != "human" {
		t.Fatalf("GetCollabState = %#v err=%v", gotCollab, err)
	}

	// 7. BuildFingerprintHealth detects engine version drift across browsers
	rec1, _ := service.store.GetBrowser("br-p3-1")
	rec2, _ := service.store.GetBrowser("br-p3-2")
	var snap1, snap2 browserSnapshot
	_ = json.Unmarshal([]byte(rec1.SnapshotJSON), &snap1)
	_ = json.Unmarshal([]byte(rec2.SnapshotJSON), &snap2)
	snap1.Engine, snap1.EngineVersion, snap1.RegionID, snap1.Timezone = "chromix", "157.0.1", "region-us", "America/New_York"
	snap2.Engine, snap2.EngineVersion, snap2.RegionID, snap2.Timezone = "chromix", "158.0.0", "region-de", "Europe/Berlin"
	b1, _ := json.Marshal(snap1)
	b2, _ := json.Marshal(snap2)
	_ = service.store.SyncCenterBrowserState(rec1.ID, rec1.LeasePolicy, rec1.ConfigRev, rec1.LeaseDeadlineUnix, rec1.LatestStateSeq, string(b1))
	_ = service.store.SyncCenterBrowserState(rec2.ID, rec2.LeasePolicy, rec2.ConfigRev, rec2.LeaseDeadlineUnix, rec2.LatestStateSeq, string(b2))
	health, err := service.BuildFingerprintHealth()
	if err != nil {
		t.Fatal(err)
	}
	if health.Summary.Total != 2 || !health.Summary.EngineDrift || len(health.Summary.EngineVersions) != 2 {
		t.Fatalf("BuildFingerprintHealth summary = %#v", health.Summary)
	}
	if len(health.Rows) != 2 || health.Rows[0].BrowserName == "" || health.Rows[0].OwnerNodeName == "" {
		t.Fatalf("BuildFingerprintHealth rows = %#v", health.Rows)
	}

	// 8. Verify P3 Center UI pages & floating widget asset endpoints render cleanly
	adminClient, _ := test.login(t)
	for _, path := range []string{"/fingerprints/health", "/browsers/br-p3-1?tab=fingerprint", "/browsers/br-p3-1?tab=collab", "/view/br-p3-1/_bp/collab.js", "/view/br-p3-1/_bp/cred_widget.js", "/view/br-p3-1/_bp/collab"} {
		resp, err := adminClient.Get(panel.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", path, resp.StatusCode, body)
		}
	}

	// 9. Verify node capability linkage for engine and display driver
	capsJSON := `{"backend":"native","display_drivers":["xvnc"],"installed_engines":[{"engine":"chromix","version":"157.0.8103.78"}]}`
	if err := service.store.RecordNodeHeartbeat(enrollment.NodeID, time.Now().Unix(), capsJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "br-cap-bad-eng", OwnerNodeID: enrollment.NodeID, Name: "Bad Engine",
		Engine: "camoufox", DisplayDriver: "xvnc", RegionID: "region-us", DisplayID: "auto",
	}); err == nil {
		t.Fatal("expected uninstalled engine camoufox to be rejected for node")
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "br-cap-bad-drv", OwnerNodeID: enrollment.NodeID, Name: "Bad Driver",
		Engine: "chromix", DisplayDriver: "selkies", RegionID: "region-us", DisplayID: "auto",
	}); err == nil {
		t.Fatal("expected unavailable display driver selkies to be rejected for node")
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "br-cap-auto", OwnerNodeID: enrollment.NodeID, Name: "Auto Caps",
		RegionID: "region-us", DisplayID: "auto",
	}); err != nil {
		t.Fatalf("expected auto-defaulted node capability browser to succeed: %v", err)
	}
	if _, err := service.UpdateManagedBrowserConfig("br-cap-auto", ManagedBrowserConfig{
		Name: "Auto Caps", DisplayDriver: "selkies", OSPersona: "linux", RegionID: "region-us", DisplayID: "auto",
		CacheMode: "local_cached", LeasePolicy: "offline_autonomous",
	}); err == nil {
		t.Fatal("expected edit to unavailable display driver selkies to be rejected")
	}
}
