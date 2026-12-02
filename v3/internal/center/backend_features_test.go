package center

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func TestCustomPresetsPersistAndDispatchOverTunnel(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center custom preset recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-custom-presets", "")
	_, nodeStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node did not establish its mTLS tunnel")
	}
	region := fptemplates.RegionTemplate{ID: "region-lab", Name: "Lab Region", Timezone: "Europe/Paris", Languages: []string{"fr-FR", "fr"}}
	display := fptemplates.DisplayTemplate{ID: "display-lab", Name: "Lab 2x", Mode: "fixed", DPR: "fixed-2", Width: 1600, Height: 900}
	if err := service.SaveCustomRegion(region); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveCustomDisplay(display); err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-custom-presets", OwnerNodeID: enrollment.NodeID,
		Engine: "chromix", RegionID: region.ID, DisplayID: display.ID, Tags: []string{"lab"}})
	if err != nil || created.ID != "browser-custom-presets" {
		t.Fatalf("custom preset browser create = %#v, %v", created, err)
	}
	local, err := nodeStore.LoadBrowser("browser-custom-presets")
	if err != nil {
		t.Fatal(err)
	}
	var before noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(local.Config.FingerprintJSON), &before); err != nil {
		t.Fatal(err)
	}
	if before.Region.ID != region.ID || before.Display.ID != display.ID || before.Seed == 0 || before.Persona.Engine != "chromix" {
		t.Fatalf("custom fingerprint dispatch = %#v", before)
	}
	if _, err := service.UpdateManagedBrowserConfig("browser-custom-presets", ManagedBrowserConfig{Name: "Updated custom",
		DisplayDriver: "selkies", OSPersona: "linux", RegionID: region.ID, DisplayID: display.ID,
		ProxyMode: "keep", CacheMode: "local_cached", LeasePolicy: "offline_autonomous", Tags: []string{"lab", "updated"}}); err != nil {
		t.Fatalf("custom preset config update = %v", err)
	}
	local, err = nodeStore.LoadBrowser("browser-custom-presets")
	if err != nil {
		t.Fatal(err)
	}
	var after noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(local.Config.FingerprintJSON), &after); err != nil {
		t.Fatal(err)
	}
	if after.Region.ID != region.ID || after.Display.ID != display.ID || after.Seed != before.Seed || after.Persona != before.Persona {
		t.Fatalf("custom fingerprint update did not preserve stable identity: before=%#v after=%#v", before, after)
	}
	if got, ok := service.FindRegion(region.ID); !ok || got.Name != region.Name || len(service.AllRegions()) != len(fptemplates.BuiltinRegions())+1 {
		t.Fatalf("custom region retrieval = %#v, %v", got, ok)
	}
	if got, ok := service.FindDisplay(display.ID); !ok || got.DPR != display.DPR || len(service.AllDisplays()) != len(fptemplates.BuiltinDisplays())+1 {
		t.Fatalf("custom display retrieval = %#v, %v", got, ok)
	}
	if err := service.SaveCustomRegion(fptemplates.RegionTemplate{ID: "region-lab", Name: "Updated", Timezone: "Europe/London", Languages: []string{"en-GB"}}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveCustomDisplay(fptemplates.DisplayTemplate{ID: display.ID, Name: "Updated 3x", Mode: "fixed", DPR: "fixed-3", Width: 1600, Height: 900}); err != nil {
		t.Fatal(err)
	}
	if len(service.CustomRegions()) != 1 || service.CustomRegions()[0].Name != "Updated" || len(service.CustomDisplays()) != 1 || service.CustomDisplays()[0].DPR != "fixed-3" {
		t.Fatal("custom preset upsert did not replace the existing IDs")
	}
	if err := service.SaveCustomRegion(fptemplates.RegionTemplate{ID: "region-us", Name: "collision", Timezone: "UTC", Languages: []string{"en"}}); err == nil {
		t.Fatal("builtin region collision was accepted")
	}
	if err := service.DeleteCustomRegion(region.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteCustomDisplay(display.ID); err != nil {
		t.Fatal(err)
	}
	if len(service.CustomRegions()) != 0 || len(service.CustomDisplays()) != 0 {
		t.Fatal("custom presets remained after deletion")
	}
}

func TestStructuredProxyCRUDProbeBatchAndGeoIPFallback(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center proxy recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-proxy-probe", "")
	_, nodeStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node did not establish its mTLS tunnel")
	}
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		for {
			connection, acceptErr := proxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = bufio.NewReader(connection).ReadString('\n')
				_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection established\r\n\r\n")
			}()
		}
	}()
	host, portText, _ := net.SplitHostPort(proxyListener.Addr().String())
	port, _ := strconv.Atoi(portText)
	input := StructuredProxyInput{ID: "proxy-sticky", Name: "Resin sticky", Protocol: "http", Auth: "username_password",
		Host: host, Port: port, Username: "resin-user", Password: "proxy-secret", ExitIPMode: "dynamic",
		UsernameSuffixMode: "dot", State: "active"}
	if id, err := service.SaveStructuredProxy(input); err != nil || id != input.ID {
		t.Fatalf("structured proxy save = %q, %v", id, err)
	}
	updated := input
	updated.Password, updated.Username = "", ""
	updated.Name = "Resin sticky updated"
	if _, err := service.SaveStructuredProxy(updated); err != nil {
		t.Fatal(err)
	}
	proxy, err := service.GetStructuredProxy(input.ID)
	if err != nil || !proxy.HasPassword || proxy.Username != "resin-user" || proxy.UsernameSuffixMode != "dot" || proxy.Name != updated.Name {
		t.Fatalf("structured proxy update = %#v, %v", proxy, err)
	}
	if err := service.store.UpsertNode(enrollment.NodeID, "Probe node", enrollment.CertSerial, nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := service.store.CreateBrowser("browser-proxy-reference", enrollment.NodeID, "offline_autonomous", 0); err != nil {
		t.Fatal(err)
	}
	if err := service.store.SaveDesiredBrowserConfig("browser-proxy-reference", `{"global_proxy_id":"proxy-sticky"}`); err != nil {
		t.Fatal(err)
	}
	listed, err := service.ListStructuredProxies()
	if err != nil || len(listed) != 1 || len(listed[0].ReferencingBrowsers) != 1 {
		t.Fatalf("structured proxy listing = %#v, %v", listed, err)
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-sticky", OwnerNodeID: enrollment.NodeID,
		Engine: "chromix", RegionID: "region-us", DisplayID: "auto", GlobalProxyID: input.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateManagedBrowserConfig("browser-sticky", ManagedBrowserConfig{Name: "Sticky updated",
		DisplayDriver: "selkies", OSPersona: "linux", RegionID: "region-us", DisplayID: "auto", GlobalProxyID: input.ID,
		CacheMode: "local_cached", LeasePolicy: "offline_autonomous", Tags: []string{"sticky"}}); err != nil {
		t.Fatalf("sticky proxy update = %v", err)
	}
	local, err := nodeStore.LoadBrowser("browser-sticky")
	if err != nil {
		t.Fatal(err)
	}
	proxyPlain, err := nodeStore.OpenSecret(local.Config.ProxyCipher)
	if err != nil {
		t.Fatal(err)
	}
	var localProxy struct {
		UsernameSuffixMode string `json:"username_suffix_mode"`
		Username           string `json:"username"`
	}
	if err := json.Unmarshal([]byte(proxyPlain), &localProxy); err != nil || localProxy.UsernameSuffixMode != "dot" || localProxy.Username != "resin-user" {
		t.Fatalf("sticky proxy node config = %#v, %v", localProxy, err)
	}
	for index := 0; index < 2; index++ {
		copy := input
		copy.ID = "proxy-batch-" + strconv.Itoa(index)
		copy.Name = copy.ID
		if _, err := service.SaveStructuredProxy(copy); err != nil {
			t.Fatal(err)
		}
	}
	results, err := service.BatchTestProxiesViaNode(context.Background(), enrollment.NodeID, []string{input.ID})
	if err != nil || len(results) != 1 || !results[0].OK || results[0].NodeID != enrollment.NodeID || results[0].ObservedAt == 0 {
		t.Fatalf("mTLS proxy probe = %#v, %v", results, err)
	}
	results, err = service.BatchTestProxiesViaNode(context.Background(), enrollment.NodeID, nil)
	if err != nil || len(results) != 3 {
		t.Fatalf("batch proxy probe = %d results, %v", len(results), err)
	}
	if err := service.SetStructuredProxyState(input.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.BatchTestProxiesViaNode(context.Background(), enrollment.NodeID, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteStructuredProxy(input.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetStructuredProxy(input.ID); err == nil {
		t.Fatal("deleted proxy remained in global_proxies")
	}
	t.Setenv("BP_GEOIP_MMDB", filepath.Join(t.TempDir(), "missing.mmdb"))
	if country := service.Country("203.0.113.1"); country != "" {
		t.Fatalf("unconfigured GeoIP country = %q", country)
	}
	enabled, source, defaultPath := service.GeoIPStatus()
	if enabled || source != "" || defaultPath != filepath.Join(service.cfg.Dir, "dbip-country-lite.mmdb") {
		t.Fatalf("GeoIP status = %v, %q, %q", enabled, source, defaultPath)
	}
}

func TestTagScopedMCPCallAuditAndOAuthPKCEFlow(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		scope string
		id    string
		tags  []string
		allow bool
	}{
		{"single", `{"mode":"single","browser_id":"browser-a"}`, "browser-a", nil, true},
		{"browsers", `{"mode":"browsers","browser_ids":["browser-a","browser-b"]}`, "browser-b", nil, true},
		{"tags", `{"mode":"tags","tags":["team-blue"]}`, "browser-a", []string{"team-blue"}, true},
		{"all", `{"mode":"all"}`, "browser-any", nil, true},
		{"tag-denied", `{"mode":"tags","tags":["team-blue"]}`, "browser-a", []string{"team-red"}, false},
	} {
		if got := scopeAllowsBrowser(testCase.scope, testCase.id, testCase.tags); got != testCase.allow {
			t.Fatalf("scope mode %s allowed=%v want=%v", testCase.name, got, testCase.allow)
		}
	}
	test := newCenterTest(t)
	node := newNodeMCP(t, "node-tags")
	defer node.Close()
	capabilities, _ := json.Marshal(nodeCapabilities{MCPURL: node.URL + "/mcp", MCPToken: "node-token"})
	if err := test.server.store.UpsertNode("node-tags", "Tags node", "serial", nil, string(capabilities), test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	for id, tags := range map[string][]string{"browser-tagged": {"team-blue"}, "browser-other": {"team-red"}} {
		if _, err := test.server.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: id, OwnerNodeID: "node-tags",
			Engine: "chromix", RegionID: "region-us", DisplayID: "auto", Tags: tags}); err != nil {
			t.Fatal(err)
		}
	}
	if err := test.server.store.SaveMCPTokenRich("bpai1.tags-token", "tag access", `{"mode":"tags","tags":["team-blue"]}`, 0, true, false); err != nil {
		t.Fatal(err)
	}
	mcpClient := test.client
	_, session := initializeCenterMCP(t, test.http.URL, "bpai1.tags-token", mcpClient)
	callMCP := func(browserID string) (*http.Response, []byte) {
		body, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]interface{}{"name": "browser_status", "arguments": map[string]string{"browser_id": browserID}}})
		request, _ := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer bpai1.tags-token")
		request.Header.Set("Mcp-Session-Id", session)
		request.Header.Set("Content-Type", "application/json")
		response, err := mcpClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		return response, data
	}
	allowed, body := callMCP("browser-tagged")
	if allowed.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("node-tags")) {
		t.Fatalf("tag-scoped MCP call = %d %s", allowed.StatusCode, body)
	}
	denied, body := callMCP("browser-other")
	if denied.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("token scope does not include")) {
		t.Fatalf("out-of-scope MCP call = %d %s", denied.StatusCode, body)
	}
	audits, err := test.server.store.ListMCPAudits(sqlstore.MCPAuditFilter{TokenID: "", Tool: "browser_status"})
	if err != nil || len(audits) != 2 || audits[0].TokenLabel != "tag access" {
		t.Fatalf("MCP audit rows = %#v, %v", audits, err)
	}
	if summary := SummarizeMCPAudits(audits); summary.Total != 2 || summary.Succeeded != 1 || summary.Failed != 1 || summary.P95Ms < summary.AvgMs {
		t.Fatalf("MCP audit summary = %#v", summary)
	}
	client, csrf := test.login(t)
	redirectURI := "http://127.0.0.1:38080/callback"
	registration, _ := json.Marshal(map[string]interface{}{"client_name": "OAuth test", "redirect_uris": []string{redirectURI}})
	registerRequest, _ := http.NewRequest(http.MethodPost, test.http.URL+"/oauth/register", bytes.NewReader(registration))
	registerRequest.Header.Set("Content-Type", "application/json")
	registeredResponse, err := client.Do(registerRequest)
	if err != nil {
		t.Fatal(err)
	}
	var registered struct {
		ClientID string `json:"client_id"`
	}
	if registeredResponse.StatusCode != http.StatusCreated || json.NewDecoder(registeredResponse.Body).Decode(&registered) != nil {
		registeredResponse.Body.Close()
		t.Fatalf("OAuth registration status = %d", registeredResponse.StatusCode)
	}
	registeredResponse.Body.Close()
	verifier := strings.Repeat("v", 48)
	challengeHash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeHash[:])
	query := url.Values{"client_id": {registered.ClientID}, "response_type": {"code"}, "redirect_uri": {redirectURI},
		"state": {"state-test"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {test.http.URL + "/mcp"}, "scope": {`{"mode":"all"}`}}
	authorizePage, err := client.Get(test.http.URL + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(authorizePage.Body)
	authorizePage.Body.Close()
	if authorizePage.StatusCode != http.StatusOK || !bytes.Contains(pageBody, []byte("OAuth test")) {
		t.Fatalf("OAuth authorize page = %d %s", authorizePage.StatusCode, pageBody)
	}
	form := url.Values{"csrf": {csrf}, "client_id": {registered.ClientID}, "response_type": {"code"}, "redirect_uri": {redirectURI},
		"state": {"state-test"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {test.http.URL + "/mcp"}, "scope": {`{"mode":"all"}`}, "decision": {"allow"}, "allow_credential_fill": {"true"}}
	authorizeResponse := postForm(t, client, test.http.URL+"/oauth/authorize", form)
	authorizeLocation, _ := url.Parse(authorizeResponse.Header.Get("Location"))
	authorizeResponse.Body.Close()
	code := authorizeLocation.Query().Get("code")
	if authorizeResponse.StatusCode != http.StatusSeeOther || code == "" || authorizeLocation.Query().Get("state") != "state-test" {
		t.Fatalf("OAuth authorization redirect = %d %q", authorizeResponse.StatusCode, authorizeResponse.Header.Get("Location"))
	}
	tokenForm := url.Values{"grant_type": {"authorization_code"}, "client_id": {registered.ClientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {test.http.URL + "/mcp"}}
	tokenResponse := postForm(t, client, test.http.URL+"/oauth/token", tokenForm)
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if tokenResponse.StatusCode != http.StatusOK || json.NewDecoder(tokenResponse.Body).Decode(&tokens) != nil {
		tokenResponse.Body.Close()
		t.Fatalf("OAuth token exchange status = %d", tokenResponse.StatusCode)
	}
	tokenResponse.Body.Close()
	_, oauthSession := initializeCenterMCP(t, test.http.URL, tokens.AccessToken, client)
	request, _ := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_list","arguments":{}}}`))
	request.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	request.Header.Set("Mcp-Session-Id", oauthSession)
	request.Header.Set("Content-Type", "application/json")
	mcpResponse, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(mcpResponse.Body)
	mcpResponse.Body.Close()
	if mcpResponse.StatusCode != http.StatusOK || !bytes.Contains(mcpBody, []byte("browser-tagged")) {
		t.Fatalf("OAuth MCP call = %d %s", mcpResponse.StatusCode, mcpBody)
	}
	refreshResponse := postForm(t, client, test.http.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"client_id": {registered.ClientID}, "refresh_token": {tokens.RefreshToken}})
	var rotated struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if refreshResponse.StatusCode != http.StatusOK || json.NewDecoder(refreshResponse.Body).Decode(&rotated) != nil {
		refreshResponse.Body.Close()
		t.Fatalf("OAuth refresh status = %d", refreshResponse.StatusCode)
	}
	refreshResponse.Body.Close()
	replay := postForm(t, client, test.http.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"client_id": {registered.ClientID}, "refresh_token": {tokens.RefreshToken}})
	replay.Body.Close()
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("OAuth refresh replay status = %d", replay.StatusCode)
	}
	unauthorized, err := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthorized.Header.Set("Authorization", "Bearer "+rotated.AccessToken)
	unauthorizedResponse, err := client.Do(unauthorized)
	if err != nil {
		t.Fatal(err)
	}
	unauthorizedResponse.Body.Close()
	if unauthorizedResponse.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthorizedResponse.Header.Get("WWW-Authenticate"), "oauth-protected-resource/mcp") {
		t.Fatalf("revoked OAuth access response = %d %q", unauthorizedResponse.StatusCode, unauthorizedResponse.Header.Get("WWW-Authenticate"))
	}
	revoke := postForm(t, client, test.http.URL+"/oauth/revoke", url.Values{"token": {rotated.RefreshToken}, "client_id": {registered.ClientID}})
	revoke.Body.Close()
	if revoke.StatusCode != http.StatusOK {
		t.Fatalf("OAuth revoke status = %d", revoke.StatusCode)
	}
}
