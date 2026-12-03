package center

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func TestAutomationSessionTokenPermissionErrors(t *testing.T) {
	test := newCenterTest(t)
	for _, request := range []struct {
		name          string
		authorization string
		status        int
		code          string
	}{
		{name: "missing token", status: http.StatusUnauthorized, code: "unauthorized"},
		{name: "oauth token", authorization: "Bearer bpoa1.oauth-test", status: http.StatusForbidden, code: "forbidden"},
	} {
		t.Run(request.name, func(t *testing.T) {
			httpRequest := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
			if request.authorization != "" {
				httpRequest.Header.Set("Authorization", request.authorization)
			}
			response := httptest.NewRecorder()
			test.server.ServeHTTP(response, httpRequest)
			assertSessionError(t, response, request.status, request.code)
		})
	}
	if err := test.server.store.SaveMCPTokenRich("bpai1.sessions-disabled", "disabled", `{"mode":"all"}`, 0, false, false); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	request.Header.Set("Authorization", "Bearer bpai1.sessions-disabled")
	response := httptest.NewRecorder()
	test.server.ServeHTTP(response, request)
	assertSessionError(t, response, http.StatusForbidden, "forbidden")
}

func TestMCPTokenThreeStatePermissionsAndForms(t *testing.T) {
	test := newCenterTest(t)
	if err := test.server.store.SaveMCPTokenRich("bpai1.managed-only", "managed only", `{"mode":"all"}`, 0, false, false); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveMCPTokenRich("bpai1.automation-only", "automation only", `{"mode":"none"}`, 0, false, true); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveMCPTokenRich("bpai1.both-permissions", "both", `{"mode":"all"}`, 0, true, true); err != nil {
		t.Fatal(err)
	}
	apiStatus := func(token string) (int, string) {
		t.Helper()
		request, _ := http.NewRequest(http.MethodGet, test.http.URL+"/api/v1/sessions", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(body)
	}
	mcpStatus := func(token string) int {
		t.Helper()
		request, _ := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if status, _ := apiStatus("bpai1.managed-only"); status != http.StatusForbidden {
		t.Fatalf("managed-only automation API status = %d", status)
	}
	if status := mcpStatus("bpai1.managed-only"); status != http.StatusOK {
		t.Fatalf("managed-only MCP initialize status = %d", status)
	}
	if status, body := apiStatus("bpai1.automation-only"); status != http.StatusOK || !strings.Contains(body, `"sessions":[]`) {
		t.Fatalf("automation-only API response = %d %s", status, body)
	}
	if status := mcpStatus("bpai1.automation-only"); status != http.StatusForbidden {
		t.Fatalf("automation-only MCP status = %d", status)
	}
	if status, _ := apiStatus("bpai1.both-permissions"); status != http.StatusOK {
		t.Fatalf("combined API status = %d", status)
	}
	if status := mcpStatus("bpai1.both-permissions"); status != http.StatusOK {
		t.Fatalf("combined MCP initialize status = %d", status)
	}
	mode, _, _, _, summary, chips := parseTokenScopeUI(`{"mode":"none"}`, nil)
	if mode != "none" || summary != "仅临时会话（不授权受管浏览器）" || chips != nil {
		t.Fatalf("none scope UI summary = %q %q %#v", mode, summary, chips)
	}

	adminClient, csrf := test.login(t)
	form := url.Values{"csrf": {csrf}, "label": {"none-requires-automation"}, "scope_mode": {"none"},
		"allow_credential_fill": {"1"}}
	response, err := adminClient.PostForm(test.http.URL+"/tokens", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("rejected none token form status = %d", response.StatusCode)
	}
	manualTokens, err := test.server.store.ListMCPTokensRich()
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range manualTokens {
		if token.Label == "none-requires-automation" {
			t.Fatal("none token without automation permission was persisted")
		}
	}
	form.Set("allow_automation_sessions", "1")
	form.Set("label", "none-automation-only-form")
	response, err = adminClient.PostForm(test.http.URL+"/tokens", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	manualTokens, err = test.server.store.ListMCPTokensRich()
	if err != nil {
		t.Fatal(err)
	}
	createdNone := false
	for _, token := range manualTokens {
		if token.Label == "none-automation-only-form" {
			createdNone = true
			if token.Scopes != `{"mode":"none"}` || token.AllowCredentialFill {
				t.Fatalf("none token persisted scope/credential permission = %q %v", token.Scopes, token.AllowCredentialFill)
			}
		}
	}
	if !createdNone {
		t.Fatal("none token with automation permission was not persisted")
	}

	editToken := "bpai1.edit-none-requires-automation"
	if err := test.server.store.SaveMCPTokenRich(editToken, "edit-none", `{"mode":"all"}`, 0, false, false); err != nil {
		t.Fatal(err)
	}
	editForm := url.Values{"csrf": {csrf}, "scope_mode": {"none"}, "allow_credential_fill": {"1"}}
	response, err = adminClient.PostForm(test.http.URL+"/tokens/"+mustTokenHash(t, editToken)+"/edit", editForm)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	updated, err := test.server.store.GetMCPToken(mustTokenHash(t, editToken))
	if err != nil {
		t.Fatal(err)
	}
	if updated.Scopes != `{"mode":"all"}` {
		t.Fatalf("edit accepted none scope without automation permission: %q", updated.Scopes)
	}
}

func TestAutomationSessionsGlobalSwitchTerminatesAndRestoresProtocol(t *testing.T) {
	test, _ := startAutomationSessionsTunnelTest(t, "automation-switch-node", 1, "bpai1.automation-switch", automationCDEchoBrowser)
	created, responseBody := createTestAutomationSession(t, test, "bpai1.automation-switch", "xvnc")
	if created.SessionID == "" {
		t.Fatalf("session create response was empty: %s", responseBody)
	}
	conn, reader, wsResponse := openAutomationSessionWebSocket(t, created.WSURL, "")
	if wsResponse.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		t.Fatalf("automation websocket status before switch = %d", wsResponse.StatusCode)
	}
	adminClient, csrf := test.login(t)
	form := url.Values{"csrf": {csrf}, "enabled": {"0"}}
	response, err := adminClient.PostForm(test.http.URL+"/settings/automation-sessions", form)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/settings?tab=policies" {
		conn.Close()
		t.Fatalf("disable switch response = %d %q", response.StatusCode, response.Header.Get("Location"))
	}
	settingsResponse, err := adminClient.Get(test.http.URL + "/settings?tab=policies")
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	settingsBody, _ := io.ReadAll(settingsResponse.Body)
	settingsResponse.Body.Close()
	if !strings.Contains(string(settingsBody), "已终止 1 个会话") {
		t.Fatalf("global switch flash omitted terminated-session count: %s", settingsBody)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := reader.ReadByte(); err == nil {
		conn.Close()
		t.Fatal("global switch left the active websocket open")
	}
	conn.Close()
	request, _ := http.NewRequest(http.MethodGet, test.http.URL+"/api/v1/sessions", nil)
	request.Header.Set("Authorization", "Bearer bpai1.automation-switch")
	response, err = test.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "protocol_disabled") {
		t.Fatalf("disabled automation API response = %d %s", response.StatusCode, body)
	}
	form.Set("enabled", "1")
	response, err = adminClient.PostForm(test.http.URL+"/settings/automation-sessions", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("enable switch response = %d", response.StatusCode)
	}
	if _, body = createTestAutomationSession(t, test, "bpai1.automation-switch", "headless"); !strings.Contains(string(body), "session_id") {
		t.Fatalf("automation protocol did not recover: %s", body)
	}
	if !test.server.AutomationSessionsEnabled() {
		t.Fatal("automation protocol remains disabled after enabling")
	}
}

func TestAutomationSessionQuotaRefreshesNodeStateOverMTLS(t *testing.T) {
	browserScript := strings.Replace(automationCDEchoBrowser, "import sys\n", "import sys\nimport os\nimport threading\n", 1)
	browserScript = strings.Replace(browserScript, "listener.listen(8)\n", "listener.listen(8)\nthreading.Timer(0.5, lambda: os._exit(0)).start()\n", 1)
	test, enrollment := startAutomationSessionsTunnelTest(t, "automation-quota-node", 1, "bpai1.automation-quota", browserScript)
	first, body := createTestAutomationSession(t, test, "bpai1.automation-quota", "headless")
	if first.SessionID == "" {
		t.Fatalf("initial session create response was empty: %s", body)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		response, err := test.server.nodeTunnelRequest(context.Background(), enrollment.NodeID, http.MethodGet, "/_center/sessions", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var sessions struct {
			Sessions []noderuntime.EphemeralSessionSummary `json:"sessions"`
		}
		decodeErr := json.NewDecoder(response.Body).Decode(&sessions)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil {
			t.Fatalf("read node sessions after browser exit = %d, %v", response.StatusCode, decodeErr)
		}
		if len(sessions.Sessions) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("node session did not exit on its own")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sessions := test.server.ListAllAutomationSessions(); len(sessions) != 1 || sessions[0].SessionID != first.SessionID {
		t.Fatalf("center refreshed before the next create request: %#v", sessions)
	}
	second, body := createTestAutomationSession(t, test, "bpai1.automation-quota", "headless")
	if second.SessionID == "" {
		t.Fatalf("center returned a false quota response after node session exit: %s", body)
	}
}

func startAutomationSessionsTunnelTest(t *testing.T, nodeID string, maxSessions int, token, browserScript string) (*centerTest, enrollResponse) {
	t.Helper()
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", mustTestExecutable(t))
	t.Setenv("BP_CENTER_TEST_ALLOW_SESSION_VIEW", "1")
	test := newCenterTest(t)
	enrollment := test.enroll(t, nodeID, "")
	mtlsServer, _ := startNodeMTLSServer(t, test.server, []enrollResponse{enrollment})
	_, nodeStore, _, nodeDir := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollment, true)
	if err := nodeStore.SaveEngine(sqlstore.EngineRecord{Engine: "chromix", Version: "test", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, InstallDir: filepath.Join(nodeDir, "engines", "chromix"), InstalledAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "engines", "chromix", "chrome"), []byte(browserScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(nodeDir, "engines", "chromix", "chrome"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node did not connect to center over mTLS")
	}
	capabilities, err := json.Marshal(struct {
		InstalledEngines []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
		DisplayDrivers []string                           `json:"display_drivers"`
		MemTotalMiB    uint64                             `json:"mem_total_mib"`
		MemUsedMiB     uint64                             `json:"mem_used_mib"`
		Automation     noderuntime.AutomationCapabilities `json:"automation_capabilities"`
	}{InstalledEngines: []struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}{{Engine: "chromix", Version: "test"}}, DisplayDrivers: []string{"xvnc"}, MemTotalMiB: 4096,
		Automation: noderuntime.AutomationCapabilities{
			EngineProtocols: map[string][]string{"chromix": {"cdp"}, "camoufox": {"bidi"}},
			DisplayModes:    []string{"xvnc", "headless"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(enrollment.NodeID, test.now.Unix(), string(capabilities)); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeAutomationLimit(enrollment.NodeID, maxSessions); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveMCPTokenRich(token, "automation test", `{"mode":"all"}`, 0, false, true); err != nil {
		t.Fatal(err)
	}
	return test, enrollment
}

func createTestAutomationSession(t *testing.T, test *centerTest, token, displayMode string) (automationSessionResponse, []byte) {
	t.Helper()
	body, err := json.Marshal(struct {
		DisplayMode string `json:"display_mode"`
	}{DisplayMode: displayMode})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := test.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("create automation session status = %d %s", response.StatusCode, encoded)
	}
	var created automationSessionResponse
	if err := json.Unmarshal(encoded, &created); err != nil {
		t.Fatal(err)
	}
	return created, encoded
}

func TestSelectAutomationNode(t *testing.T) {
	request := automationSessionRequest{Engine: "chromix", Protocol: "cdp", DisplayMode: "xvnc"}
	candidate := func(id string, online bool, engine bool, maxSessions, tracked, active int, displayModes []string, memoryTotal, memoryUsed uint64) automationNodeSnapshot {
		installed := []string{}
		if engine {
			installed = append(installed, "chromix")
		}
		return automationNodeSnapshot{NodeID: id, Online: online, InstalledEngines: installed, MaxSessions: maxSessions,
			TrackedActive: tracked, MemTotalMiB: memoryTotal, MemUsedMiB: memoryUsed,
			AutomationCaps: &noderuntime.AutomationCapabilities{
				EngineProtocols: map[string][]string{"chromix": {"cdp"}},
				DisplayModes:    displayModes,
				ActiveSessions:  active,
			}}
	}

	selected, selectionErr := selectAutomationNode([]automationNodeSnapshot{
		candidate("offline", false, true, 8, 0, 0, []string{"xvnc"}, 4096, 0),
		candidate("headless", true, true, 8, 0, 0, []string{"headless"}, 4096, 0),
		candidate("disabled", true, true, 0, 0, 0, []string{"xvnc"}, 4096, 0),
	}, request, 512, 2048)
	if selectionErr == nil || selectionErr.Code != "no_eligible_node" {
		t.Fatalf("ineligible nodes result = %#v, %#v", selected, selectionErr)
	}
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("engine-missing", true, false, 8, 0, 0, []string{"xvnc"}, 4096, 0),
	}, request, 512, 2048)
	if selectionErr == nil || selectionErr.Code != "engine_not_installed" {
		t.Fatalf("missing engine result = %#v", selectionErr)
	}
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("full", true, true, 2, 0, 2, []string{"xvnc"}, 4096, 0),
	}, request, 512, 2048)
	if selectionErr == nil || selectionErr.Code != "quota_exceeded" {
		t.Fatalf("full quota result = %#v", selectionErr)
	}
	unsupportedProtocol := request
	unsupportedProtocol.Protocol = "bidi"
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("protocol-mismatch", true, true, 4, 0, 0, []string{"xvnc"}, 4096, 0),
	}, unsupportedProtocol, 512, 2048)
	if selectionErr == nil || selectionErr.Code != "no_eligible_node" {
		t.Fatalf("unsupported protocol result = %#v", selectionErr)
	}
	selected, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("low-memory", true, true, 4, 0, 0, []string{"xvnc"}, 1024, 900),
		candidate("active-one", true, true, 4, 1, 0, []string{"xvnc"}, 4096, 512),
		candidate("active-one-more-ram", true, true, 4, 1, 0, []string{"xvnc"}, 8192, 1024),
	}, request, 512, 2048)
	if selectionErr != nil || selected.NodeID != "active-one-more-ram" {
		t.Fatalf("active and free-memory ordering = %q, %v", selected.NodeID, selectionErr)
	}
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("low-memory-only", true, true, 4, 0, 0, []string{"xvnc"}, 1024, 900),
	}, request, 512, 2048)
	if selectionErr == nil || selectionErr.Status != http.StatusServiceUnavailable || selectionErr.Code != "insufficient_resources" {
		t.Fatalf("sole low-memory candidate with guardrail = %#v, want 503 insufficient_resources", selectionErr)
	}
	explicitLowMem := request
	explicitLowMem.NodeID = "low-memory-only"
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("low-memory-only", true, true, 4, 0, 0, []string{"xvnc"}, 1024, 900),
	}, explicitLowMem, 512, 2048)
	if selectionErr == nil || selectionErr.Status != http.StatusServiceUnavailable || selectionErr.Code != "insufficient_resources" {
		t.Fatalf("explicit low-memory node = %#v, want 503 insufficient_resources", selectionErr)
	}
	lowDisk := candidate("low-disk-only", true, true, 4, 0, 0, []string{"xvnc"}, 8192, 512)
	lowDisk.DiskTotalMiB = 4096
	lowDisk.DiskUsedMiB = 3000
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{lowDisk}, request, 512, 2048)
	if selectionErr == nil || selectionErr.Status != http.StatusServiceUnavailable || selectionErr.Code != "insufficient_resources" {
		t.Fatalf("low-disk candidate = %#v, want 503 insufficient_resources", selectionErr)
	}
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("low-memory-only", true, true, 4, 0, 0, []string{"xvnc"}, 1024, 900),
	}, request, 0, 0)
	if selectionErr != nil {
		t.Fatalf("disabled guardrail rejected low-memory candidate: %v", selectionErr)
	}
	camoufoxReq := automationSessionRequest{Engine: "camoufox", Protocol: "bidi", DisplayMode: "headless"}
	bidiCapable := automationNodeSnapshot{
		NodeID: "bidi-cap-no-bin", Online: true, InstalledEngines: []string{"chromix"}, MaxSessions: 4,
		MemTotalMiB: 4096,
		AutomationCaps: &noderuntime.AutomationCapabilities{
			EngineProtocols: map[string][]string{"chromix": {"cdp"}, "camoufox": {"bidi"}},
			DisplayModes:    []string{"headless", "xvnc"},
		},
	}
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{bidiCapable}, camoufoxReq, 512, 2048)
	if selectionErr == nil || selectionErr.Code != "engine_not_installed" {
		t.Fatalf("node supporting bidi without camoufox installed = %#v, want engine_not_installed", selectionErr)
	}
	_, selectionErr = selectAutomationNode([]automationNodeSnapshot{
		candidate("chromix-only-cap", true, true, 4, 0, 0, []string{"headless", "xvnc"}, 4096, 0),
	}, camoufoxReq, 512, 2048)
	if selectionErr == nil || selectionErr.Code != "no_eligible_node" {
		t.Fatalf("node without camoufox capability = %#v, want no_eligible_node", selectionErr)
	}
}

func TestNodeAutomationLimitPreservesDirectSettings(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "automation-limit-node", "")
	if err := test.server.SaveNodeDirectSettings(enrollment.NodeID, NodeDirectSettings{
		DirectOrigin: "https://node.example.test", PreferDirect: true, HeartbeatIntervalSeconds: 45,
	}); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeAutomationLimit(enrollment.NodeID, 3); err != nil {
		t.Fatal(err)
	}
	settings, err := test.server.NodeDirectConfig(enrollment.NodeID)
	if err != nil || settings.MaxEphemeralSessions != 3 || settings.DirectOrigin != "https://node.example.test" ||
		!settings.PreferDirect || settings.HeartbeatIntervalSeconds != 45 {
		t.Fatalf("node direct settings after automation limit = %#v, %v", settings, err)
	}
	for _, limit := range []int{-1, 65} {
		if err := test.server.SaveNodeAutomationLimit(enrollment.NodeID, limit); err == nil {
			t.Fatalf("automation limit %d was accepted", limit)
		}
	}
}

func TestAutomationHeartbeatReconciliation(t *testing.T) {
	test := newCenterTest(t)
	service := test.server
	service.reconcileNodeAutomationSessions("node-a", "Node A", &noderuntime.AutomationCapabilities{Sessions: []noderuntime.EphemeralSessionSummary{
		{SessionID: "sess-recovered", CreatedAt: 10, ExpiresAt: 50},
	}})
	if rows := service.ListAllAutomationSessions(); len(rows) != 1 || rows[0].SessionID != "sess-recovered" || !rows[0].Recovered {
		t.Fatalf("fresh center did not recover the node session index: %#v", rows)
	}
	service.autoSessMu.Lock()
	service.autoSessions["sess-live"] = &centerAutomationSession{NodeID: "node-a", Summary: noderuntime.EphemeralSessionSummary{
		SessionID: "sess-live", CreatedAt: 20, ExpiresAt: 30, ActiveClients: 1,
	}}
	service.autoSessCancels["sess-live"] = make(map[string]context.CancelFunc)
	connectionContext, cancel := context.WithCancel(context.Background())
	service.autoSessCancels["sess-live"]["test"] = cancel
	service.autoSessMu.Unlock()
	service.reconcileNodeAutomationSessions("node-a", "Node A", &noderuntime.AutomationCapabilities{Sessions: []noderuntime.EphemeralSessionSummary{
		{SessionID: "sess-live", CreatedAt: 20, ExpiresAt: 40, ActiveClients: 2},
		{SessionID: "sess-recovered", CreatedAt: 10, ExpiresAt: 50},
	}})
	if connectionContext.Err() != nil {
		t.Fatal("heartbeat reconciliation cancelled a live session connection")
	}
	rows := service.ListAllAutomationSessions()
	if len(rows) != 2 || rows[0].SessionID != "sess-live" || rows[0].ExpiresAt != 40 || rows[0].ActiveClients != 2 ||
		rows[1].SessionID != "sess-recovered" || !rows[1].Recovered {
		t.Fatalf("reconciled automation sessions = %#v", rows)
	}
	service.reconcileNodeAutomationSessions("node-a", "Node A", &noderuntime.AutomationCapabilities{})
	if connectionContext.Err() == nil || len(service.ListAllAutomationSessions()) != 0 {
		t.Fatal("heartbeat did not remove stale sessions and cancel connections")
	}
}

func TestAutomationSessionsAPIAndAdminViewOverTunnel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux process groups and Unix sockets")
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", mustTestExecutable(t))
	t.Setenv("BP_CENTER_TEST_ALLOW_SESSION_VIEW", "1")
	test := newCenterTest(t)
	enrollment := test.enroll(t, "automation-api-node", "")
	mtlsServer, _ := startNodeMTLSServer(t, test.server, []enrollResponse{enrollment})
	_, nodeStore, _, nodeDir := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollment, true)
	if err := nodeStore.SaveEngine(sqlstore.EngineRecord{Engine: "chromix", Version: "test", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, InstallDir: filepath.Join(nodeDir, "engines", "chromix"), InstalledAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "engines", "chromix", "chrome"), []byte(automationCDEchoBrowser), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(nodeDir, "engines", "chromix", "chrome"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node did not connect to center over mTLS")
	}
	installed := []struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}{{Engine: "chromix", Version: "test"}}
	capabilities, err := json.Marshal(struct {
		InstalledEngines []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
		DisplayDrivers []string                           `json:"display_drivers"`
		MemTotalMiB    uint64                             `json:"mem_total_mib"`
		MemUsedMiB     uint64                             `json:"mem_used_mib"`
		Automation     noderuntime.AutomationCapabilities `json:"automation_capabilities"`
	}{InstalledEngines: installed, DisplayDrivers: []string{"xvnc"}, MemTotalMiB: 4096,
		Automation: noderuntime.AutomationCapabilities{
			EngineProtocols: map[string][]string{"chromix": {"cdp"}, "camoufox": {"bidi"}},
			DisplayModes:    []string{"xvnc", "headless"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(enrollment.NodeID, test.now.Unix(), string(capabilities)); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeAutomationLimit(enrollment.NodeID, 0); err != nil {
		t.Fatal(err)
	}
	tokenA := "bpai1.automation-owner-a"
	tokenB := "bpai1.automation-owner-b"
	if err := test.server.store.SaveMCPTokenRich(tokenA, "owner A", `{"mode":"all"}`, 0, false, true); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveMCPTokenRich(tokenB, "owner B", `{"mode":"all"}`, 0, false, true); err != nil {
		t.Fatal(err)
	}
	create := func(displayMode string) (automationSessionResponse, []byte) {
		t.Helper()
		body, err := json.Marshal(struct {
			DisplayMode string `json:"display_mode"`
			TTLSeconds  int    `json:"ttl_seconds"`
		}{DisplayMode: displayMode, TTLSeconds: 7200})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+tokenA)
		request.Header.Set("Content-Type", "application/json")
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		encoded, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("create %s session = %d %s", displayMode, response.StatusCode, encoded)
		}
		var created automationSessionResponse
		if err := json.Unmarshal(encoded, &created); err != nil {
			t.Fatal(err)
		}
		return created, encoded
	}
	blockedRequest := httptest.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions", strings.NewReader(`{}`))
	blockedRequest.Header.Set("Authorization", "Bearer "+tokenA)
	blockedResponse := httptest.NewRecorder()
	test.server.ServeHTTP(blockedResponse, blockedRequest)
	assertSessionError(t, blockedResponse, http.StatusUnprocessableEntity, "no_eligible_node")
	if err := test.server.SaveNodeAutomationLimit(enrollment.NodeID, 2); err != nil {
		t.Fatal(err)
	}
	xvnc, xvncJSON := create("xvnc")
	if xvnc.ViewURL == "" || !strings.HasPrefix(xvnc.WSURL, "ws://") ||
		strings.Contains(string(xvncJSON), "cdp_ws_url") || strings.Contains(string(xvncJSON), "connect_secret") {
		t.Fatal("xvnc session response fields are invalid")
	}
	headless, headlessJSON := create("headless")
	var headlessFields map[string]json.RawMessage
	if err := json.Unmarshal(headlessJSON, &headlessFields); err != nil {
		t.Fatal(err)
	}
	if _, found := headlessFields["view_url"]; found {
		t.Fatal("headless response contains view_url")
	}
	listRequest, _ := http.NewRequest(http.MethodGet, test.http.URL+"/api/v1/sessions", nil)
	listRequest.Header.Set("Authorization", "Bearer "+tokenA)
	listResponse, err := test.client.Do(listRequest)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(listResponse.Body)
	listResponse.Body.Close()
	if listResponse.StatusCode != http.StatusOK || strings.Contains(string(listBody), "token=") || strings.Contains(string(listBody), "connect_secret") {
		t.Fatalf("session list response status %d or contains connection credentials", listResponse.StatusCode)
	}
	for _, operation := range []struct {
		method string
		path   string
		body   string
	}{
		{method: http.MethodGet, path: "/api/v1/sessions/" + xvnc.SessionID},
		{method: http.MethodPost, path: "/api/v1/sessions/" + xvnc.SessionID + "/extend", body: `{"extend_seconds":30}`},
		{method: http.MethodDelete, path: "/api/v1/sessions/" + xvnc.SessionID},
	} {
		request, _ := http.NewRequest(operation.method, test.http.URL+operation.path, strings.NewReader(operation.body))
		request.Header.Set("Authorization", "Bearer "+tokenB)
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		responseBody, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-token %s %s = %d %s", operation.method, operation.path, response.StatusCode, responseBody)
		}
	}
	extendRequest, _ := http.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions/"+xvnc.SessionID+"/extend", strings.NewReader(`{"extend_seconds":7200}`))
	extendRequest.Header.Set("Authorization", "Bearer "+tokenA)
	extendRequest.Header.Set("Content-Type", "application/json")
	extendResponse, err := test.client.Do(extendRequest)
	if err != nil {
		t.Fatal(err)
	}
	var extended automationSessionResponse
	if err := json.NewDecoder(extendResponse.Body).Decode(&extended); err != nil {
		extendResponse.Body.Close()
		t.Fatal(err)
	}
	extendResponse.Body.Close()
	if extendResponse.StatusCode != http.StatusOK || extended.ExpiresAt > extended.CreatedAt+7200 {
		t.Fatalf("session extension = %#v, status %d", extended, extendResponse.StatusCode)
	}
	conn, reader, response := openAutomationSessionWebSocket(t, xvnc.WSURL, "")
	if response.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		t.Fatalf("connect without Origin status = %d", response.StatusCode)
	}
	sendAndReadCenterTunnelFrame(t, conn, reader)
	adminClient, csrf := test.login(t)
	viewResponse, err := adminClient.Get(xvnc.ViewURL)
	if err != nil {
		t.Fatal(err)
	}
	viewBody, _ := io.ReadAll(viewResponse.Body)
	viewResponse.Body.Close()
	if viewResponse.StatusCode != http.StatusOK || strings.Contains(string(viewBody), "cred_widget.js") || strings.Contains(string(viewBody), "collab.js") {
		t.Fatalf("bare admin view response = %d %s", viewResponse.StatusCode, viewBody)
	}
	headlessView, err := adminClient.Get(test.http.URL + "/sessions/" + headless.SessionID + "/view/")
	if err != nil {
		t.Fatal(err)
	}
	headlessView.Body.Close()
	if headlessView.StatusCode != http.StatusNotFound {
		t.Fatalf("headless admin view status = %d", headlessView.StatusCode)
	}
	badOrigin, _, badOriginResponse := openAutomationSessionWebSocket(t, xvnc.WSURL, "https://evil.example")
	badOrigin.Close()
	if badOriginResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched websocket Origin status = %d", badOriginResponse.StatusCode)
	}
	values := url.Values{"csrf": {csrf}}
	revokeRequest, _ := http.NewRequest(http.MethodPost, test.http.URL+"/tokens/"+mustTokenHash(t, tokenA)+"/revoke", strings.NewReader(values.Encode()))
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeResponse, err := adminClient.Do(revokeRequest)
	if err != nil {
		t.Fatal(err)
	}
	revokeResponse.Body.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := reader.ReadByte(); err == nil {
		conn.Close()
		t.Fatal("token revocation left the active websocket open")
	}
	conn.Close()
	for _, sessionID := range []string{xvnc.SessionID, headless.SessionID} {
		response, err := test.server.nodeTunnelRequest(context.Background(), enrollment.NodeID, http.MethodGet,
			"/_center/sessions/"+sessionID, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("revoked token left node session %s active: %d", sessionID, response.StatusCode)
		}
	}
}

func TestAutomationSessionCamoufoxBiDiOverTunnel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux process groups and Unix sockets")
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", mustTestExecutable(t))
	test := newCenterTest(t)
	enrollment := test.enroll(t, "bidi-api-node", "")
	mtlsServer, _ := startNodeMTLSServer(t, test.server, []enrollResponse{enrollment})
	_, nodeStore, _, nodeDir := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollment, true)
	camoufoxDir := filepath.Join(nodeDir, "engines", "camoufox")
	if err := os.MkdirAll(camoufoxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := nodeStore.SaveEngine(sqlstore.EngineRecord{Engine: "camoufox", Version: "159.0-beta.43", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, InstallDir: camoufoxDir, InstalledAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(camoufoxDir, "camoufox"), []byte(automationBiDiEchoBrowser), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(camoufoxDir, "camoufox"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node did not connect to center over mTLS")
	}
	capabilities, err := json.Marshal(struct {
		InstalledEngines []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
		DisplayDrivers []string                           `json:"display_drivers"`
		MemTotalMiB    uint64                             `json:"mem_total_mib"`
		MemUsedMiB     uint64                             `json:"mem_used_mib"`
		Automation     noderuntime.AutomationCapabilities `json:"automation_capabilities"`
	}{
		InstalledEngines: []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		}{{Engine: "camoufox", Version: "159.0-beta.43"}},
		DisplayDrivers: []string{"xvnc"},
		MemTotalMiB:    4096,
		Automation: noderuntime.AutomationCapabilities{
			EngineProtocols: map[string][]string{"chromix": {"cdp"}, "camoufox": {"bidi"}},
			DisplayModes:    []string{"xvnc", "headless"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(enrollment.NodeID, test.now.Unix(), string(capabilities)); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeAutomationLimit(enrollment.NodeID, 2); err != nil {
		t.Fatal(err)
	}
	token := "bpai1.bidi-owner"
	if err := test.server.store.SaveMCPTokenRich(token, "bidi owner", `{"mode":"none"}`, 0, false, true); err != nil {
		t.Fatal(err)
	}

	mismatchRequest := httptest.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions",
		strings.NewReader(`{"engine":"camoufox","protocol":"cdp","display_mode":"headless"}`))
	mismatchRequest.Header.Set("Authorization", "Bearer "+token)
	mismatchResponse := httptest.NewRecorder()
	test.server.ServeHTTP(mismatchResponse, mismatchRequest)
	assertSessionError(t, mismatchResponse, http.StatusBadRequest, "invalid_request")

	postCreate := func(payload string) (automationSessionResponse, string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("POST /api/v1/sessions %s = %d %s", payload, response.StatusCode, body)
		}
		var created automationSessionResponse
		if err := json.Unmarshal(body, &created); err != nil {
			t.Fatal(err)
		}
		return created, string(body)
	}

	for _, payload := range []string{
		`{"engine":"camoufox","display_mode":"headless"}`,
		`{"protocol":"bidi","display_mode":"headless"}`,
	} {
		created, raw := postCreate(payload)
		if created.Engine != "camoufox" || created.Protocol != "bidi" || created.DisplayMode != "headless" ||
			!strings.HasPrefix(created.WSURL, "ws://") || strings.Contains(raw, "cdp_ws_url") {
			t.Fatalf("bidi session response for %s = %#v (%s)", payload, created, raw)
		}
		conn, reader, wsResp := openAutomationSessionWebSocket(t, created.WSURL, "")
		if wsResp.StatusCode != http.StatusSwitchingProtocols {
			conn.Close()
			t.Fatalf("bidi connect %s status = %d", payload, wsResp.StatusCode)
		}
		sendAndReadCenterTunnelFrame(t, conn, reader)
		conn.Close()

		deleteRequest, _ := http.NewRequest(http.MethodDelete, test.http.URL+"/api/v1/sessions/"+created.SessionID, nil)
		deleteRequest.Header.Set("Authorization", "Bearer "+token)
		deleteResponse, err := test.client.Do(deleteRequest)
		if err != nil {
			t.Fatal(err)
		}
		deleteResponse.Body.Close()
		if deleteResponse.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE bidi session = %d", deleteResponse.StatusCode)
		}
	}
}

func openAutomationSessionWebSocket(t *testing.T, address, origin string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	parsed, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", parsed.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte("automation-session-websocket-key"))
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", parsed.RequestURI(), parsed.Host, key)
	if err == nil && origin != "" {
		_, err = fmt.Fprintf(conn, "Origin: %s\r\n", origin)
	}
	if err == nil {
		_, err = io.WriteString(conn, "\r\n")
	}
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn, reader, response
}

func mustTestExecutable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func mustTokenHash(t *testing.T, token string) string {
	t.Helper()
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

const automationCDEchoBrowser = `#!/usr/bin/env python3
import base64
import hashlib
import pathlib
import socket
import struct
import sys

profile = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--user-data-dir="))
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(8)
port = listener.getsockname()[1]
pathlib.Path(profile, "DevToolsActivePort").write_text(str(port) + "\n/devtools/browser/automation-test\n")

def read_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data

while True:
    conn, _ = listener.accept()
    try:
        request = b""
        while b"\r\n\r\n" not in request:
            request += conn.recv(4096)
        lines = request.split(b"\r\n")
        method, path, _ = lines[0].decode().split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if not line:
                break
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        if method != "GET" or path != "/devtools/browser/automation-test" or "origin" in headers or "cookie" in headers or "authorization" in headers:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            continue
        key = headers["sec-websocket-key"]
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").encode())
        while True:
            first, second = read_exact(conn, 2)
            opcode = first & 15
            length = second & 127
            if length == 126:
                length = struct.unpack("!H", read_exact(conn, 2))[0]
            if length == 127:
                length = struct.unpack("!Q", read_exact(conn, 8))[0]
            mask = b""
            if second & 128:
                mask = read_exact(conn, 4)
            payload = read_exact(conn, length)
            if mask:
                payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            if length < 126:
                conn.sendall(bytes((128 | opcode, length)) + payload)
            if opcode == 8:
                break
    except (EOFError, OSError, ValueError, KeyError):
        pass
    finally:
        conn.close()
`

const automationBiDiEchoBrowser = `#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import pathlib
import socket
import struct
import sys

args = sys.argv[1:]
profile = args[args.index("--profile") + 1]
if "--headless" not in args or "--remote-debugging-port=0" not in args or "DISPLAY" in os.environ:
    sys.exit(2)
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(8)
port = listener.getsockname()[1]
pathlib.Path(profile, "WebDriverBiDiServer.json").write_text(json.dumps({"ws_host": "localhost", "ws_port": port}))

def read_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data

while True:
    conn, _ = listener.accept()
    try:
        request = b""
        while b"\r\n\r\n" not in request:
            request += conn.recv(4096)
        lines = request.split(b"\r\n")
        method, path, _ = lines[0].decode().split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if not line:
                break
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        if (
            method != "GET"
            or path != "/session"
            or headers.get("host") != f"localhost:{port}"
            or "origin" in headers
            or "cookie" in headers
            or "authorization" in headers
        ):
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            continue
        key = headers["sec-websocket-key"]
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").encode())
        while True:
            first, second = read_exact(conn, 2)
            opcode = first & 15
            length = second & 127
            if length == 126:
                length = struct.unpack("!H", read_exact(conn, 2))[0]
            if length == 127:
                length = struct.unpack("!Q", read_exact(conn, 8))[0]
            mask = b""
            if second & 128:
                mask = read_exact(conn, 4)
            payload = read_exact(conn, length)
            if mask:
                payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            if length < 126:
                conn.sendall(bytes((128 | opcode, length)) + payload)
            if opcode == 8:
                break
    except (EOFError, OSError, ValueError, KeyError):
        pass
    finally:
        conn.close()
`

func assertSessionError(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var result struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("session error response JSON %q: %v", response.Body.String(), err)
	}
	if response.Code != status || result.Code != code || result.Message == "" {
		t.Fatalf("session error response = %d %#v, want %d %q", response.Code, result, status, code)
	}
}

func TestAutomationSessionUIAndControls(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "ui-auto-node", "")
	client, csrf := test.login(t)

	getHTML := func(path string) string {
		t.Helper()
		resp, err := client.Get(test.http.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", path, resp.StatusCode, string(body))
		}
		return string(body)
	}

	idleHTML := getHTML("/")
	if strings.Contains(idleHTML, "ephemeral-sessions-bar") {
		t.Fatalf("idle directory should hide active ephemeral sessions bar")
	}

	now := test.now.Unix()
	test.server.reconcileNodeAutomationSessions(enrollment.NodeID, "ui-auto-node", &noderuntime.AutomationCapabilities{
		EngineProtocols: map[string][]string{"chromix": {"cdp"}, "camoufox": {"bidi"}},
		DisplayModes:    []string{"headless", "xvnc"},
		ActiveSessions:  2,
		Sessions: []noderuntime.EphemeralSessionSummary{
			{
				SessionID: "sess-xvnc-1", Engine: "chromix", Protocol: "cdp", DisplayMode: "xvnc",
				Label: "watch-job", CreatedAt: now - 30, ExpiresAt: now + 1500, ActiveClients: 1, HasView: true,
			},
			{
				SessionID: "sess-headless-2", Engine: "camoufox", Protocol: "bidi", DisplayMode: "headless",
				CreatedAt: now - 10, ExpiresAt: now + 4500, ActiveClients: 0, HasView: false,
			},
		},
	})

	activeHTML := getHTML("/")
	for _, want := range []string{
		"ephemeral-sessions-bar",
		"watch-job",
		"sess-xvnc-1",
		"sess-headless-2",
		"camoufox · bidi",
		"/sessions/sess-xvnc-1/view/",
		"/sessions/sess-xvnc-1/stop",
		"/sessions/sess-headless-2/stop",
		"恢复追踪",
		"剩余 25 分钟",
		"剩余 1 小时 15 分钟",
	} {
		if !strings.Contains(activeHTML, want) {
			t.Fatalf("active directory HTML missing %q", want)
		}
	}
	if strings.Contains(activeHTML, "/sessions/sess-headless-2/view/") {
		t.Fatalf("headless session must not render view link")
	}

	nodesHTML := getHTML("/nodes")
	if !strings.Contains(nodesHTML, `name="max_ephemeral_sessions"`) {
		t.Fatalf("/nodes edit dialog missing max_ephemeral_sessions field")
	}
	resp, err := client.PostForm(test.http.URL+"/nodes/"+enrollment.NodeID+"/direct", url.Values{
		"csrf":                   {csrf},
		"node_name":              {"ui-auto-node"},
		"direct_mode":            {"manual"},
		"max_ephemeral_sessions": {"4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /nodes/.../direct status = %d", resp.StatusCode)
	}
	cfg, err := test.server.NodeDirectConfig(enrollment.NodeID)
	if err != nil || cfg.MaxEphemeralSessions != 4 {
		t.Fatalf("saved MaxEphemeralSessions = %d, err = %v", cfg.MaxEphemeralSessions, err)
	}
	nodesUpdatedHTML := getHTML("/nodes")
	if !strings.Contains(nodesUpdatedHTML, "自动化 2 / 4") {
		t.Fatalf("/nodes load cell missing automation quota badge")
	}

	tokensHTML := getHTML("/tokens")
	if !strings.Contains(tokensHTML, `name="allow_automation_sessions"`) {
		t.Fatalf("/tokens create modal missing allow_automation_sessions checkbox")
	}
	resp, err = client.PostForm(test.http.URL+"/tokens", url.Values{
		"csrf":                      {csrf},
		"label":                     {"bot-cdp"},
		"scope_mode":                {"all"},
		"expiry_mode":               {"permanent"},
		"allow_automation_sessions": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /tokens status = %d", resp.StatusCode)
	}
	tokensAfterCreate := getHTML("/tokens")
	if !strings.Contains(tokensAfterCreate, `<span class="badge info">临时自动化会话</span>`) {
		t.Fatalf("/tokens missing automation session badge after create")
	}
	records, err := test.server.store.ListMCPTokensRich()
	if err != nil || len(records) != 1 || !records[0].AllowAutomationSessions {
		t.Fatalf("stored token allow_automation_sessions = %+v, err = %v", records, err)
	}
	resp, err = client.PostForm(test.http.URL+"/tokens/"+records[0].TokenHash+"/edit", url.Values{
		"csrf":        {csrf},
		"label":       {"bot-cdp"},
		"scope_mode":  {"all"},
		"expiry_mode": {"permanent"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /tokens/.../edit status = %d", resp.StatusCode)
	}
	tokensAfterEdit := getHTML("/tokens")
	if strings.Contains(tokensAfterEdit, `<span class="badge info">临时自动化会话</span>`) {
		t.Fatalf("/tokens still renders automation badge after disabling permission")
	}
	if !strings.Contains(tokensAfterEdit, `value="none"`) || !strings.Contains(tokensAfterEdit, `data-scope-panel="none"`) {
		t.Fatalf("/tokens missing none scope option or panel")
	}
	resp, err = client.PostForm(test.http.URL+"/tokens", url.Values{
		"csrf":                      {csrf},
		"label":                     {"ephemeral-only-ui"},
		"scope_mode":                {"none"},
		"expiry_mode":               {"permanent"},
		"allow_automation_sessions": {"1"},
		"max_automation_sessions":   {"3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /tokens none status = %d", resp.StatusCode)
	}
	tokensNoneHTML := getHTML("/tokens")
	if !strings.Contains(tokensNoneHTML, "仅临时会话（不授权受管浏览器）") ||
		!strings.Contains(tokensNoneHTML, `<span class="badge info">临时自动化会话 · 上限 3</span>`) ||
		!strings.Contains(tokensNoneHTML, `href="/audit/sessions"`) {
		t.Fatalf("/tokens missing none scope summary, per-token cap badge or audit link")
	}

	if err := test.server.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
		SessionID: "sess-ui-1", CreatedAt: now - 90, EndedAt: now - 30, DurationMs: 60000,
		TokenID: "tok-ui", TokenLabel: "ephemeral-only-ui", NodeID: enrollment.NodeID, NodeName: "ui-auto-node",
		Engine: "camoufox", Protocol: "bidi", DisplayMode: "headless", Label: "scrape-1", RemoteIP: "127.0.0.1",
		OK: true, EndReason: "client_delete",
	}); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
		CreatedAt: now - 10, DurationMs: 5, TokenID: "tok-ui", TokenLabel: "ephemeral-only-ui",
		Engine: "camoufox", Protocol: "bidi", DisplayMode: "headless", Label: "scrape-2", RemoteIP: "127.0.0.1",
		OK: false, ErrorCode: "token_quota_exceeded", Summary: "token automation session concurrency limit reached",
	}); err != nil {
		t.Fatal(err)
	}
	auditHTML := getHTML("/audit/sessions")
	for _, want := range []string{
		"临时会话审计",
		"sess-ui-1",
		"scrape-1",
		"scrape-2",
		"camoufox · bidi",
		"客户端删除",
		"失败 token_quota_exceeded",
		"50.0%",
	} {
		if !strings.Contains(auditHTML, want) {
			t.Fatalf("/audit/sessions missing %q", want)
		}
	}
	auditErrHTML := getHTML("/audit/sessions?result=err&engine=camoufox")
	if !strings.Contains(auditErrHTML, "scrape-2") || strings.Contains(auditErrHTML, "sess-ui-1") {
		t.Fatalf("/audit/sessions error filter mismatch")
	}

	settingsHTML := getHTML("/settings?tab=policies")
	for _, want := range []string{
		`action="/settings/automation-sessions"`,
		"CDP / BiDi",
		"停用协议并强杀活跃会话",
		"当前活跃 2",
	} {
		if !strings.Contains(settingsHTML, want) {
			t.Fatalf("/settings?tab=policies missing %q", want)
		}
	}
	resp, err = client.PostForm(test.http.URL+"/settings/automation-sessions", url.Values{
		"csrf":    {csrf},
		"enabled": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /settings/automation-sessions disable status = %d", resp.StatusCode)
	}
	settingsDisabledHTML := getHTML("/settings?tab=policies")
	if !strings.Contains(settingsDisabledHTML, "重新启用协议") || !strings.Contains(settingsDisabledHTML, "已停用") {
		t.Fatalf("/settings?tab=policies missing disabled protocol switch state")
	}
}

func TestFormatSessionRemaining(t *testing.T) {
	cases := []struct {
		expiresAt int64
		now       int64
		want      string
	}{
		{expiresAt: 0, now: 100, want: "运行中"},
		{expiresAt: 90, now: 100, want: "即将到期"},
		{expiresAt: 130, now: 100, want: "剩余 <1 分钟"},
		{expiresAt: 100 + 600, now: 100, want: "剩余 10 分钟"},
		{expiresAt: 100 + 3600, now: 100, want: "剩余 1 小时"},
		{expiresAt: 100 + 5400, now: 100, want: "剩余 1 小时 30 分钟"},
	}
	for _, tc := range cases {
		if got := formatSessionRemaining(tc.expiresAt, tc.now); got != tc.want {
			t.Fatalf("formatSessionRemaining(%d, %d) = %q, want %q", tc.expiresAt, tc.now, got, tc.want)
		}
	}
}

func TestAutomationSessionCapabilitiesTokenQuotaAndAudits(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux process groups and Unix sockets")
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", mustTestExecutable(t))
	test := newCenterTest(t)
	disabledNode := test.enroll(t, "main-account-node", "")
	activeNode := test.enroll(t, "auto-worker-node", "")
	mtlsServer, _ := startNodeMTLSServer(t, test.server, []enrollResponse{disabledNode, activeNode})
	_, nodeStore, _, nodeDir := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, activeNode, true)
	camoufoxDir := filepath.Join(nodeDir, "engines", "camoufox")
	if err := os.MkdirAll(camoufoxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := nodeStore.SaveEngine(sqlstore.EngineRecord{Engine: "camoufox", Version: "159.0-beta.43", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, InstallDir: camoufoxDir, InstalledAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(camoufoxDir, "camoufox"), []byte(automationBiDiEchoBrowser), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(camoufoxDir, "camoufox"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !waitForNodeTunnels(t, test.server, activeNode.NodeID) {
		t.Fatal("active node did not connect over mTLS")
	}
	capsBytes, err := json.Marshal(struct {
		InstalledEngines []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
		DisplayDrivers []string                           `json:"display_drivers"`
		MemTotalMiB    uint64                             `json:"mem_total_mib"`
		MemUsedMiB     uint64                             `json:"mem_used_mib"`
		Automation     noderuntime.AutomationCapabilities `json:"automation_capabilities"`
	}{
		InstalledEngines: []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		}{{Engine: "chromix", Version: "157"}, {Engine: "camoufox", Version: "159.0-beta.43"}},
		DisplayDrivers: []string{"xvnc"},
		MemTotalMiB:    8192,
		Automation: noderuntime.AutomationCapabilities{
			EngineProtocols: map[string][]string{"chromix": {"cdp"}, "camoufox": {"bidi"}},
			DisplayModes:    []string{"headless", "xvnc"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(disabledNode.NodeID, test.now.Unix(), string(capsBytes)); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(activeNode.NodeID, test.now.Unix(), string(capsBytes)); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeAutomationLimit(disabledNode.NodeID, 0); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeAutomationLimit(activeNode.NodeID, 4); err != nil {
		t.Fatal(err)
	}

	cappedToken := "bpai1.capped-token-1"
	unlimitedToken := "bpai1.unlimited-token"
	if err := test.server.store.SaveMCPTokenRich(cappedToken, "capped bot", `{"mode":"none"}`, 0, false, true, 1); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveMCPTokenRich(unlimitedToken, "unlimited bot", `{"mode":"none"}`, 0, false, true, 0); err != nil {
		t.Fatal(err)
	}

	getCaps := func(tok string) (automationCapabilitiesResponse, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, test.http.URL+"/api/v1/sessions/capabilities", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := test.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/sessions/capabilities = %d %s", resp.StatusCode, raw)
		}
		var out automationCapabilitiesResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out, string(raw)
	}

	capsUnlimited, rawUnlimited := getCaps(unlimitedToken)
	if !capsUnlimited.Enabled || len(capsUnlimited.Nodes) != 1 || capsUnlimited.Nodes[0].NodeName != "auto-worker-node" ||
		strings.Contains(rawUnlimited, "main-account-node") || capsUnlimited.Token.RemainingSessions != nil ||
		len(capsUnlimited.Engines) != 2 || capsUnlimited.Defaults.MaxLifetimeSeconds != 86400 {
		t.Fatalf("unexpected unlimited capabilities: %+v (%s)", capsUnlimited, rawUnlimited)
	}

	capsCapped, _ := getCaps(cappedToken)
	if capsCapped.Token.MaxSessions != 1 || capsCapped.Token.RemainingSessions == nil || *capsCapped.Token.RemainingSessions != 1 {
		t.Fatalf("unexpected capped token capabilities: %+v", capsCapped.Token)
	}

	// Create 1st session with capped token -> 201
	req1, _ := http.NewRequest(http.MethodPost, test.http.URL+"/api/v1/sessions", strings.NewReader(`{"engine":"camoufox","display_mode":"headless","label":"cap-1"}`))
	req1.Header.Set("Authorization", "Bearer "+cappedToken)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := test.client.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("first capped session = %d %s", resp1.StatusCode, body1)
	}
	var created1 automationSessionResponse
	if err := json.Unmarshal(body1, &created1); err != nil {
		t.Fatal(err)
	}

	capsBusy, _ := getCaps(cappedToken)
	if capsBusy.Token.ActiveSessions != 1 || capsBusy.Token.RemainingSessions == nil || *capsBusy.Token.RemainingSessions != 0 ||
		capsBusy.Nodes[0].AvailableSessions != 3 {
		t.Fatalf("capabilities while busy = %+v", capsBusy)
	}

	// Create 2nd session with capped token -> 429 token_quota_exceeded
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/sessions", strings.NewReader(`{"engine":"camoufox","display_mode":"headless","label":"cap-2"}`))
	req2.Header.Set("Authorization", "Bearer "+cappedToken)
	resp2 := httptest.NewRecorder()
	test.server.ServeHTTP(resp2, req2)
	assertSessionError(t, resp2, http.StatusTooManyRequests, "token_quota_exceeded")

	// DELETE 1st session -> finishes audit with client_delete
	delReq, _ := http.NewRequest(http.MethodDelete, test.http.URL+"/api/v1/sessions/"+created1.SessionID, nil)
	delReq.Header.Set("Authorization", "Bearer "+cappedToken)
	delResp, err := test.client.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE capped session = %d", delResp.StatusCode)
	}

	audits, err := test.server.store.ListSessionAudits(sqlstore.SessionAuditFilter{})
	if err != nil || len(audits) != 2 {
		t.Fatalf("session audits = %+v, err = %v", audits, err)
	}
	if audits[0].OK || audits[0].ErrorCode != "token_quota_exceeded" || audits[0].Label != "cap-2" {
		t.Fatalf("failed audit = %+v", audits[0])
	}
	if !audits[1].OK || audits[1].SessionID != created1.SessionID || audits[1].EndReason != "client_delete" ||
		audits[1].EndedAt == 0 || audits[1].Engine != "camoufox" || audits[1].Protocol != "bidi" {
		t.Fatalf("succeeded audit = %+v", audits[1])
	}

	// Reconcile expired session updates audit end_reason=ttl_expired
	if err := test.server.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
		SessionID: "sess-ttl-gone", CreatedAt: test.now.Unix() - 120, NodeID: activeNode.NodeID, OK: true,
	}); err != nil {
		t.Fatal(err)
	}
	test.server.autoSessMu.Lock()
	test.server.autoSessions["sess-ttl-gone"] = &centerAutomationSession{
		NodeID: activeNode.NodeID, NodeName: "auto-worker-node",
		Summary: noderuntime.EphemeralSessionSummary{SessionID: "sess-ttl-gone", ExpiresAt: test.now.Unix() - 1},
	}
	test.server.autoSessMu.Unlock()
	test.server.reconcileNodeAutomationSessions(activeNode.NodeID, "auto-worker-node", &noderuntime.AutomationCapabilities{})
	ttlAudits, err := test.server.store.ListSessionAudits(sqlstore.SessionAuditFilter{Query: "sess-ttl-gone"})
	if err != nil || len(ttlAudits) != 1 || ttlAudits[0].EndReason != "ttl_expired" {
		t.Fatalf("ttl_expired audit = %+v, err = %v", ttlAudits, err)
	}

	// Simulate low free memory below default 512 MiB guardrail -> capabilities available_sessions=0 and POST returns 503 insufficient_resources
	lowMemCaps, err := json.Marshal(struct {
		InstalledEngines []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
		DisplayDrivers []string                           `json:"display_drivers"`
		MemTotalMiB    uint64                             `json:"mem_total_mib"`
		MemUsedMiB     uint64                             `json:"mem_used_mib"`
		DiskTotalMiB   uint64                             `json:"disk_total_mib"`
		DiskUsedMiB    uint64                             `json:"disk_used_mib"`
		Automation     noderuntime.AutomationCapabilities `json:"automation_capabilities"`
	}{
		InstalledEngines: []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		}{{Engine: "camoufox", Version: "159.0-beta.43"}},
		DisplayDrivers: []string{"xvnc"},
		MemTotalMiB:    2048,
		MemUsedMiB:     1800,
		DiskTotalMiB:   10000,
		DiskUsedMiB:    1000,
		Automation: noderuntime.AutomationCapabilities{
			EngineProtocols: map[string][]string{"camoufox": {"bidi"}},
			DisplayModes:    []string{"headless", "xvnc"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(activeNode.NodeID, test.now.Unix(), string(lowMemCaps)); err != nil {
		t.Fatal(err)
	}
	capsLowMem, _ := getCaps(unlimitedToken)
	if capsLowMem.Guardrails.MinFreeMemMiB != noderuntime.DefaultMinFreeMemMiB ||
		len(capsLowMem.Nodes) != 1 || capsLowMem.Nodes[0].FreeMemMiB != 248 ||
		capsLowMem.Nodes[0].AvailableSessions != 0 || capsLowMem.Engines[0].AvailableQuota != 0 {
		t.Fatalf("low-memory capabilities = %+v", capsLowMem)
	}
	reqLow := httptest.NewRequest(http.MethodPost, "/api/v1/sessions", strings.NewReader(`{"engine":"camoufox","display_mode":"headless","label":"low-mem"}`))
	reqLow.Header.Set("Authorization", "Bearer "+unlimitedToken)
	respLow := httptest.NewRecorder()
	test.server.ServeHTTP(respLow, reqLow)
	assertSessionError(t, respLow, http.StatusServiceUnavailable, "insufficient_resources")
	lowAudits, err := test.server.store.ListSessionAudits(sqlstore.SessionAuditFilter{Query: "insufficient_resources"})
	if err != nil || len(lowAudits) != 1 || lowAudits[0].OK {
		t.Fatalf("insufficient_resources audit = %+v, err = %v", lowAudits, err)
	}
}
