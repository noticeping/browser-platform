package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/mcpserver"
)

type automationCall struct {
	Action string
	X      int
	Y      int
	FromX  int
	FromY  int
	ToX    int
	ToY    int
	DeltaX int
	DeltaY int
	Button string
	Text   string
	Key    string
	URL    string
	Value  string
}

type automationTestTarget struct {
	mu        sync.Mutex
	calls     []automationCall
	clipboard string
	fail      bool
}

func (*automationTestTarget) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{VisualInput: true, Lifecycle: true}
}

func (target *automationTestTarget) record(call automationCall) error {
	target.mu.Lock()
	target.calls = append(target.calls, call)
	fail := target.fail
	target.mu.Unlock()
	if fail {
		return errors.New("target failed")
	}
	return nil
}

func (target *automationTestTarget) Screenshot(context.Context) ([]byte, error) {
	if err := target.record(automationCall{Action: "screenshot"}); err != nil {
		return nil, err
	}
	return []byte("png-bytes"), nil
}

func (target *automationTestTarget) Click(_ context.Context, x, y int, button string) error {
	return target.record(automationCall{Action: "click", X: x, Y: y, Button: button})
}

func (target *automationTestTarget) Move(_ context.Context, x, y int) error {
	return target.record(automationCall{Action: "move", X: x, Y: y})
}

func (target *automationTestTarget) Drag(_ context.Context, fromX, fromY, toX, toY int, button string) error {
	return target.record(automationCall{Action: "drag", FromX: fromX, FromY: fromY, ToX: toX, ToY: toY, Button: button})
}

func (target *automationTestTarget) TypeText(_ context.Context, text string) error {
	return target.record(automationCall{Action: "type_text", Text: text})
}

func (target *automationTestTarget) PressKey(_ context.Context, key string) error {
	return target.record(automationCall{Action: "press_key", Key: key})
}

func (target *automationTestTarget) Scroll(_ context.Context, x, y, deltaX, deltaY int) error {
	return target.record(automationCall{Action: "scroll", X: x, Y: y, DeltaX: deltaX, DeltaY: deltaY})
}

func (target *automationTestTarget) Navigate(_ context.Context, rawURL string) error {
	return target.record(automationCall{Action: "navigate", URL: rawURL})
}

func (target *automationTestTarget) WaitStable(context.Context) error {
	return target.record(automationCall{Action: "wait_stable"})
}

func (target *automationTestTarget) GetClipboard(context.Context) (string, error) {
	if err := target.record(automationCall{Action: "get_clipboard"}); err != nil {
		return "", err
	}
	return target.clipboard, nil
}

func (target *automationTestTarget) SetClipboard(_ context.Context, value string) error {
	return target.record(automationCall{Action: "set_clipboard", Value: value})
}

func TestSocketTargetRoundTripsAutomationActions(t *testing.T) {
	dir := shortAutomationSocketDir(t)
	target := &automationTestTarget{clipboard: "clipboard text"}
	server, err := NewAutomationServer(filepath.Join(dir, "automation.sock"), target, "")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	socketTarget := NewSocketTarget(filepath.Join(dir, "automation.sock"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	image, err := socketTarget.Screenshot(ctx)
	if err != nil || string(image) != "png-bytes" {
		t.Fatalf("screenshot = %q, %v", image, err)
	}
	if err := socketTarget.Click(ctx, 1, 2, "right"); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.Move(ctx, 3, 4); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.Drag(ctx, 5, 6, 7, 8, "middle"); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.TypeText(ctx, "typed"); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.PressKey(ctx, "Return"); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.Scroll(ctx, 9, 10, 2, -3); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.Navigate(ctx, "https://example.test"); err != nil {
		t.Fatal(err)
	}
	if err := socketTarget.WaitStable(ctx); err != nil {
		t.Fatal(err)
	}
	clipboard, err := socketTarget.GetClipboard(ctx)
	if err != nil || clipboard != "clipboard text" {
		t.Fatalf("clipboard = %q, %v", clipboard, err)
	}
	if err := socketTarget.SetClipboard(ctx, "updated clipboard"); err != nil {
		t.Fatal(err)
	}
	want := []automationCall{
		{Action: "screenshot"},
		{Action: "click", X: 1, Y: 2, Button: "right"},
		{Action: "move", X: 3, Y: 4},
		{Action: "drag", FromX: 5, FromY: 6, ToX: 7, ToY: 8, Button: "middle"},
		{Action: "type_text", Text: "typed"},
		{Action: "press_key", Key: "Return"},
		{Action: "scroll", X: 9, Y: 10, DeltaX: 2, DeltaY: -3},
		{Action: "navigate", URL: "https://example.test"},
		{Action: "wait_stable"},
		{Action: "get_clipboard"},
		{Action: "set_clipboard", Value: "updated clipboard"},
	}
	target.mu.Lock()
	calls := append([]automationCall(nil), target.calls...)
	target.mu.Unlock()
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("automation calls = %#v", calls)
	}
}

func TestSocketTargetProbeBridgeForwardsToUnixHTTPAndCloses(t *testing.T) {
	dir := shortAutomationSocketDir(t)
	probeSocket := filepath.Join(dir, "fp5-probe.sock")
	probeListener, err := net.Listen("unix", probeSocket)
	if err != nil {
		t.Fatal(err)
	}
	probeServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "unix-probe:"+r.URL.Path)
	})}
	go func() { _ = probeServer.Serve(probeListener) }()
	t.Cleanup(func() { _ = probeServer.Close() })

	automationPath := filepath.Join(dir, "automation.sock")
	server, err := NewAutomationServer(automationPath, &automationTestTarget{}, probeSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	target := NewSocketTarget(automationPath)
	addr, closeBridge, err := target.OpenProbeBridge(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
		t.Fatalf("probe bridge address = %q, %v", addr, err)
	}
	response, err := http.Get("http://" + addr + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || string(body) != "unix-probe:/probe" {
		t.Fatalf("probe bridge response = %d %q, %v", response.StatusCode, body, readErr)
	}
	closeBridge()
	closeBridge()
	connection, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err == nil {
		connection.Close()
		t.Fatal("probe bridge accepted a connection after close")
	}
}

func TestAutomationServerRejectsInvalidActionsAndReportsTargetErrors(t *testing.T) {
	dir := shortAutomationSocketDir(t)
	target := &automationTestTarget{fail: true}
	server, err := NewAutomationServer(filepath.Join(dir, "automation.sock"), target, "")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "automation.sock"))
	}}
	client := &http.Client{Transport: transport}
	request := func(body string) int {
		t.Helper()
		response, err := client.Post("http://bp-automation/action", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if got := request(`{"action":"unknown"}`); got != http.StatusBadRequest {
		t.Fatalf("invalid action status = %d", got)
	}
	if got := request(`{"action":"click"}`); got != http.StatusBadGateway {
		t.Fatalf("target error status = %d", got)
	}
	if got := request(`{`); got != http.StatusBadRequest {
		t.Fatalf("invalid JSON status = %d", got)
	}
	if capabilities := NewSocketTarget(filepath.Join(dir, "automation.sock")).Capabilities(); !capabilities.VisualInput || !capabilities.Lifecycle {
		t.Fatalf("socket target capabilities = %#v", capabilities)
	}
}

func shortAutomationSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestAutomationActionRequestUsesFlatJSON(t *testing.T) {
	var request automationRequest
	if err := json.Unmarshal([]byte(`{"action":"drag","from_x":1,"from_y":2,"to_x":3,"to_y":4}`), &request); err != nil {
		t.Fatal(err)
	}
	if request.Action != "drag" || request.FromX != 1 || request.FromY != 2 || request.ToX != 3 || request.ToY != 4 {
		t.Fatalf("flat automation request = %#v", request)
	}
}
