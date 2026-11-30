package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/sqlstore"
)

type testTokens struct{}

func (testTokens) ValidateBearer(token string) (TokenClaims, error) {
	if token != "valid-token" {
		return TokenClaims{}, fmt.Errorf("invalid")
	}
	return TokenClaims{ID: "token-1", Scopes: []string{"browser-a"}}, nil
}

type testTargets struct{ target *testTarget }

func (targets testTargets) Target(string) (AutomationTarget, error) { return targets.target, nil }

type testTarget struct {
	mu      sync.Mutex
	visual  bool
	started chan struct{}
	release chan struct{}
	block   bool
}

func (target *testTarget) Capabilities() TargetCapabilities {
	target.mu.Lock()
	defer target.mu.Unlock()
	return TargetCapabilities{VisualInput: target.visual, Lifecycle: true}
}

func (target *testTarget) Screenshot(context.Context) ([]byte, error) { return []byte("png"), nil }
func (target *testTarget) Click(ctx context.Context, _, _ int, _ string) error {
	target.mu.Lock()
	block := target.block
	target.block = false
	target.mu.Unlock()
	if !block {
		return nil
	}
	close(target.started)
	select {
	case <-target.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (*testTarget) Move(context.Context, int, int) error                   { return nil }
func (*testTarget) Drag(context.Context, int, int, int, int, string) error { return nil }
func (*testTarget) TypeText(context.Context, string) error                 { return nil }
func (*testTarget) PressKey(context.Context, string) error                 { return nil }
func (*testTarget) Scroll(context.Context, int, int, int, int) error       { return nil }
func (*testTarget) Navigate(context.Context, string) error                 { return nil }
func (*testTarget) WaitStable(context.Context) error                       { return nil }
func (*testTarget) GetClipboard(context.Context) (string, error)           { return "clipboard", nil }
func (*testTarget) SetClipboard(context.Context, string) error             { return nil }

type testInstances struct {
	owner     string
	markCalls *int
	markErr   error
}

func (testInstances) List(context.Context) ([]BrowserInfo, error) {
	return []BrowserInfo{{ID: "browser-a", State: "running", Running: true}, {ID: "browser-b", State: "stopped"}}, nil
}
func (testInstances) Start(context.Context, string) error { return nil }
func (testInstances) Stop(context.Context, string) error  { return nil }
func (testInstances) Status(context.Context, string) (BrowserInfo, error) {
	return BrowserInfo{ID: "browser-a", State: "running", Running: true}, nil
}
func (testInstances) SwitchProxyRound(context.Context, string, string) error { return nil }
func (instances testInstances) CollabOwner(context.Context, string) (string, error) {
	return instances.owner, nil
}
func (instances testInstances) MarkAIActive(context.Context, string) error {
	if instances.markCalls != nil {
		(*instances.markCalls)++
	}
	return instances.markErr
}
func (testInstances) CollabHandoff(context.Context, string, string) error       { return nil }
func (testInstances) WaitForHuman(context.Context, string, time.Duration) error { return nil }
func (testInstances) EndOperation(context.Context, string, bool) error          { return nil }

type rpcTestReply struct {
	Result json.RawMessage `json:"result"`
}

type rpcTestToolDefinition struct {
	Name string `json:"name"`
}

type rpcTestToolList struct {
	Tools []rpcTestToolDefinition `json:"tools"`
}

type rpcTestToolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError"`
}

func TestStreamableHTTPAuthToolsAndVisualCapability(t *testing.T) {
	target := &testTarget{visual: true}
	server, _, _ := newTestServer(t, target)
	defer server.Close()
	sessionID := initializeMCP(t, server.URL, "valid-token", "")
	response := sendMCP(t, server.URL, "valid-token", sessionID, "", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("tools/list returned %d", response.StatusCode)
	}
	var reply rpcTestReply
	if err := json.NewDecoder(response.Body).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	var toolList rpcTestToolList
	if err := json.Unmarshal(reply.Result, &toolList); err != nil {
		t.Fatal(err)
	}
	if len(toolList.Tools) != 22 {
		t.Fatalf("tools/list returned %d tools", len(toolList.Tools))
	}
	toolNames := make(map[string]bool, len(toolList.Tools))
	for _, definition := range toolList.Tools {
		toolNames[definition.Name] = true
	}
	for _, name := range []string{"drag", "batch_actions", "request_human_handoff", "wait_for_human", "end_operation"} {
		if !toolNames[name] {
			t.Fatalf("tools/list omitted %q", name)
		}
	}
	dragReply := callMCP(t, server.URL, "valid-token", sessionID,
		`{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"drag","arguments":{"browser_id":"browser-a","from_x":1,"from_y":2,"to_x":3,"to_y":4}}}`)
	if dragReply.IsError {
		t.Fatalf("drag returned an error: %#v", dragReply)
	}
	toolReply := callMCP(t, server.URL, "valid-token", sessionID, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"click","arguments":{"browser_id":"browser-a","x":2,"y":3}}}`)
	if toolReply.IsError {
		t.Fatalf("click returned an error: %#v", toolReply)
	}
	target.mu.Lock()
	target.visual = false
	target.mu.Unlock()
	for _, name := range []string{"click", "screenshot"} {
		payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":%q,"arguments":{"browser_id":"browser-a"}}}`, name)
		reply := callMCP(t, server.URL, "valid-token", sessionID, payload)
		if !reply.IsError || !strings.Contains(reply.Content[0].Text, "visual input is unavailable") {
			t.Fatalf("%s was not denied for VisualInput=false: %#v", name, reply)
		}
	}
}

func TestVisualToolsAreBlockedDuringHumanOwnership(t *testing.T) {
	target := &testTarget{visual: true}
	server, mcp, _ := newTestServer(t, target)
	defer server.Close()
	mcp.config.Instances = testInstances{owner: "human"}
	sessionID := initializeMCP(t, server.URL, "valid-token", "")
	reply := callMCP(t, server.URL, "valid-token", sessionID,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"click","arguments":{"browser_id":"browser-a","x":1,"y":2}}}`)
	if !reply.IsError || !strings.Contains(reply.Content[0].Text, "owned by the human") {
		t.Fatalf("human-owned click was not blocked: %#v", reply)
	}
}

func TestVisualToolsMarkAIActive(t *testing.T) {
	target := &testTarget{visual: true}
	server, mcp, _ := newTestServer(t, target)
	defer server.Close()
	markCalls := 0
	mcp.config.Instances = testInstances{markCalls: &markCalls}
	sessionID := initializeMCP(t, server.URL, "valid-token", "")
	for _, name := range []string{"screenshot", "click"} {
		payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":%q,"arguments":{"browser_id":"browser-a","x":1,"y":2}}}`, name)
		reply := callMCP(t, server.URL, "valid-token", sessionID, payload)
		if reply.IsError {
			t.Fatalf("%s returned an error: %#v", name, reply)
		}
	}
	if markCalls != 2 {
		t.Fatalf("MarkAIActive calls = %d, want 2", markCalls)
	}
}

func TestHostOriginAndConcurrentAutomationLease(t *testing.T) {
	target := &testTarget{visual: true, started: make(chan struct{}), release: make(chan struct{}), block: true}
	server, mcp, store := newTestServer(t, target)
	defer server.Close()
	for _, request := range []struct {
		host   string
		origin string
	}{
		{host: "rebind.evil.com"},
		{origin: "https://evil.com"},
	} {
		req, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer valid-token")
		req.Header.Set("Content-Type", "application/json")
		if request.host != "" {
			req.Host = request.host
		}
		if request.origin != "" {
			req.Header.Set("Origin", request.origin)
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("rejected host/origin returned %d", response.StatusCode)
		}
		response.Body.Close()
	}
	first := initializeMCP(t, server.URL, "valid-token", "")
	second := initializeMCP(t, server.URL, "valid-token", "")
	firstResult := make(chan rpcTestToolResult, 1)
	go func() {
		firstResult <- callMCP(t, server.URL, "valid-token", first, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"click","arguments":{"browser_id":"browser-a","x":1,"y":1}}}`)
	}()
	select {
	case <-target.started:
	case <-time.After(time.Second):
		t.Fatal("first operation did not acquire its lease")
	}
	secondResult := callMCP(t, server.URL, "valid-token", second, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"click","arguments":{"browser_id":"browser-a","x":2,"y":2}}}`)
	if !secondResult.IsError || !strings.Contains(secondResult.Content[0].Text, "lease is held") {
		t.Fatalf("concurrent session was not rejected: %#v", secondResult)
	}
	if err := mcp.RevokeToken("token-1"); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-firstResult:
		if !result.IsError {
			t.Fatalf("revoked operation was allowed to complete: %#v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("token revocation did not interrupt the active operation")
	}
	if err := store.AcquireAutomationLease("browser-a", "next-session", "token-2", time.Minute); err != nil {
		t.Fatalf("revocation did not release the automation lease: %v", err)
	}
	if err := store.ReleaseAutomationLease("browser-a", "next-session"); err != nil {
		t.Fatal(err)
	}
}

func newTestServer(t *testing.T, target *testTarget) (*httptest.Server, *Server, *sqlstore.NodeStore) {
	t.Helper()
	store, err := sqlstore.OpenNodeStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.CreateBrowser("browser-a", 1); err != nil {
		t.Fatal(err)
	}
	mcp, err := New(Config{PanelOrigin: "https://panel.example", Store: store, Tokens: testTokens{}, Targets: testTargets{target}, Instances: testInstances{}, LeaseTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(mcp), mcp, store
}

func initializeMCP(t *testing.T, endpoint, token, origin string) string {
	t.Helper()
	response := sendMCP(t, endpoint, token, "", origin, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("initialize returned %d: %s", response.StatusCode, body)
	}
	sessionID := response.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatal("initialize did not return Mcp-Session-Id")
	}
	return sessionID
}

func callMCP(t *testing.T, endpoint, token, sessionID, payload string) rpcTestToolResult {
	t.Helper()
	response := sendMCP(t, endpoint, token, sessionID, "", payload)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("MCP call returned %d: %s", response.StatusCode, body)
	}
	var reply rpcTestReply
	if err := json.NewDecoder(response.Body).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	var result rpcTestToolResult
	if err := json.Unmarshal(reply.Result, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func sendMCP(t *testing.T, endpoint, token, sessionID, origin, payload string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, endpoint+"/mcp", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		request.Header.Set("Mcp-Session-Id", sessionID)
	}
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}
