package credbroker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/mcpserver"
	"browser-platform/v3/internal/sqlstore"
)

type testTargetResolver struct{ target *testAutomationTarget }

func (resolver testTargetResolver) Target(string) (mcpserver.AutomationTarget, error) {
	return resolver.target, nil
}

type testAutomationTarget struct {
	mu     sync.Mutex
	values []string
}

func (*testAutomationTarget) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{VisualInput: true, Lifecycle: true}
}
func (*testAutomationTarget) Screenshot(context.Context) ([]byte, error)    { return nil, nil }
func (*testAutomationTarget) Click(context.Context, int, int, string) error { return nil }
func (*testAutomationTarget) Move(context.Context, int, int) error          { return nil }
func (*testAutomationTarget) Drag(context.Context, int, int, int, int, string) error {
	return nil
}
func (target *testAutomationTarget) TypeText(_ context.Context, value string) error {
	target.mu.Lock()
	target.values = append(target.values, value)
	target.mu.Unlock()
	return nil
}
func (*testAutomationTarget) PressKey(context.Context, string) error           { return nil }
func (*testAutomationTarget) Scroll(context.Context, int, int, int, int) error { return nil }
func (*testAutomationTarget) Navigate(context.Context, string) error           { return nil }
func (*testAutomationTarget) WaitStable(context.Context) error                 { return nil }
func (*testAutomationTarget) GetClipboard(context.Context) (string, error)     { return "", nil }
func (*testAutomationTarget) SetClipboard(context.Context, string) error       { return nil }

type upstreamRequest struct {
	Ticket       string `json:"ticket"`
	SessionID    string `json:"session_id"`
	BrowserID    string `json:"browser_id"`
	OriginDomain string `json:"origin_domain"`
}

func TestTicketFillReplayDomainAndSecretRedaction(t *testing.T) {
	store, err := sqlstore.OpenNodeStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	target := &testAutomationTarget{}
	var requests int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var request upstreamRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode broker request: %v", err)
		}
		if request.Ticket != "ticket-one" || request.SessionID != "session-a" || request.BrowserID != "browser-a" || request.OriginDomain != "example.com" {
			t.Errorf("unexpected broker request binding: %#v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"username":"alice","password":"vault-password","totp_seed":"JBSWY3DPEHPK3PXP"}`))
	}))
	defer upstream.Close()
	clock := time.Unix(1_700_000_000, 0)
	client, err := New(Config{Endpoint: upstream.URL, Tickets: store, Targets: testTargetResolver{target}, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCredTicket("ticket-one", "session-a", "browser-a", "example.com", clock.Unix()+60); err != nil {
		t.Fatal(err)
	}
	if err := client.Fill(context.Background(), "ticket-one", "session-a", "browser-a", "EXAMPLE.COM"); err != nil {
		t.Fatal(err)
	}
	target.mu.Lock()
	values := append([]string(nil), target.values...)
	target.mu.Unlock()
	if len(values) != 3 || values[0] != "alice" || values[1] != "vault-password" || len(values[2]) != 6 {
		t.Fatalf("unexpected injected values: %#v", values)
	}
	if err := client.Fill(context.Background(), "ticket-one", "session-a", "browser-a", "example.com"); err == nil {
		t.Fatal("replayed credential ticket was accepted")
	}
	if err := store.CreateCredTicket("ticket-two", "session-a", "browser-a", "example.com", clock.Unix()+60); err != nil {
		t.Fatal(err)
	}
	if err := client.Fill(context.Background(), "ticket-two", "session-a", "browser-a", "attacker.example"); err == nil {
		t.Fatal("cross-domain ticket was accepted")
	}
	if requests != 1 {
		t.Fatalf("upstream received %d requests", requests)
	}
}

func TestUpstreamFailureDoesNotExposeCredentialText(t *testing.T) {
	store, err := sqlstore.OpenNodeStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("vault-password"))
	}))
	defer upstream.Close()
	clock := time.Unix(1_700_000_000, 0)
	client, err := New(Config{Endpoint: upstream.URL, Tickets: store, Targets: testTargetResolver{&testAutomationTarget{}}, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCredTicket("ticket-down", "session", "browser", "example.com", clock.Unix()+60); err != nil {
		t.Fatal(err)
	}
	err = client.Fill(context.Background(), "ticket-down", "session", "browser", "example.com")
	if err == nil || errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "vault-password") {
		t.Fatalf("upstream error was not safely redacted: %v", err)
	}
}
