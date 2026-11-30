package displayauth

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHandoffWebSocketRevocationAndScaling(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "display.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	backendChecked := make(chan struct{}, 1)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				request, readErr := http.ReadRequest(reader)
				if readErr != nil {
					return
				}
				if request.Header.Get("master-token") != "instance-secret" || request.Header.Get("X-Browser-ID") != "" {
					_, _ = fmt.Fprint(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
					return
				}
				backendChecked <- struct{}{}
				_, _ = fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: test-accept\r\n\r\n")
				_, _ = io.Copy(io.Discard, reader)
			}(conn)
		}
	}()
	service, err := New(Config{AllowedOrigin: "https://panel.example", Backends: map[string]Backend{"browser-a": {SocketPath: socketPath, MasterToken: "instance-secret"}, "fixed": {SocketPath: socketPath, MasterToken: "instance-secret", DPR: "fixed-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	code := service.IssueHandoff("browser-a", "viewer-7", time.Minute)
	handoff, err := service.ExchangeHandoff(code)
	if err != nil {
		t.Fatal(err)
	}
	if !handoff.Cookie.HttpOnly || handoff.Cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected viewer cookie attributes: %#v", handoff.Cookie)
	}
	if _, err := service.ExchangeHandoff(code); err != ErrHandoffInvalid {
		t.Fatalf("replayed handoff accepted: %v", err)
	}
	proxy := httptest.NewServer(service.ProxyHandler("browser-a"))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	address := proxyURL.Host
	request := func(origin string) net.Conn {
		conn, dialErr := net.Dial("tcp", address)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		_, writeErr := fmt.Fprintf(conn, "GET /stream HTTP/1.1\r\nHost: %s\r\nCookie: %s=%s\r\nOrigin: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGVzdA==\r\nSec-WebSocket-Version: 13\r\nmaster-token: forged\r\nX-Browser-ID: forged\r\n\r\n", address, service.config.CookieName, handoff.SessionID, origin)
		if writeErr != nil {
			t.Fatal(writeErr)
		}
		return conn
	}
	forbidden := request("https://evil.example")
	forbiddenResponse, err := http.ReadResponse(bufio.NewReader(forbidden), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if forbiddenResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("forged origin returned %d", forbiddenResponse.StatusCode)
	}
	forbidden.Close()
	if err := service.SetAllowedOrigin("https://direct.example"); err != nil {
		t.Fatal(err)
	}
	oldOrigin := request("https://panel.example")
	oldOriginResponse, err := http.ReadResponse(bufio.NewReader(oldOrigin), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if oldOriginResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("previous origin returned %d", oldOriginResponse.StatusCode)
	}
	oldOrigin.Close()
	client := request("https://direct.example")
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status is %d", response.StatusCode)
	}
	select {
	case <-backendChecked:
	case <-time.After(time.Second):
		t.Fatal("backend did not receive the authenticated upgrade")
	}
	service.RevokeSession(handoff.SessionID)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("websocket remained open after session revocation")
	}
	client.Close()

	value, err := service.SetScaling("browser-a", 125, 0)
	if err != nil || value.Percent != 125 || value.Revision != 1 || value.Locked {
		t.Fatalf("set scaling failed: %#v %v", value, err)
	}
	if _, err := service.SetScaling("browser-a", 150, 0); err != ErrScalingConflict {
		t.Fatalf("stale revision accepted: %v", err)
	}
	if _, err := service.SetScaling("browser-a", 110, 1); err != ErrScalingInvalid {
		t.Fatalf("invalid scaling step accepted: %v", err)
	}
	if _, err := service.SetScaling("fixed", 100, 0); err != ErrScalingInvalid {
		t.Fatalf("fixed-1 accepted nonzero scaling: %v", err)
	}
	fixed, err := service.GetScaling("fixed")
	if err != nil || fixed.Percent != 0 || !fixed.Locked {
		t.Fatalf("fixed-1 scaling is %#v, %v", fixed, err)
	}
	fixed, err = service.SetScaling("fixed", 0, 0)
	if err != nil || fixed.Percent != 0 || !fixed.Locked {
		t.Fatalf("fixed-1 set scaling is %#v, %v", fixed, err)
	}
}

func TestScalingDefaultAndBrowserRevocation(t *testing.T) {
	service, err := New(Config{AllowedOrigin: "https://panel.example", Backends: map[string]Backend{"b": {SocketPath: "/unused"}}})
	if err != nil {
		t.Fatal(err)
	}
	if value, err := service.GetScaling("b"); err != nil || value.Percent != 0 || value.Revision != 0 || value.Locked {
		t.Fatalf("default scale is %#v, %v", value, err)
	}
	code := service.IssueHandoff("b", "viewer", time.Minute)
	pending := service.IssueHandoff("b", "viewer-2", time.Minute)
	session, err := service.ExchangeHandoff(code)
	if err != nil {
		t.Fatal(err)
	}
	service.RevokeBrowser("b")
	if _, err := service.ExchangeHandoff(pending); err != ErrHandoffInvalid {
		t.Fatalf("browser revocation retained a pending handoff: %v", err)
	}
	if _, ok := service.sessions[session.SessionID]; ok {
		t.Fatal("browser revocation retained an active session")
	}
	if len(code) != 64 {
		t.Fatalf("handoff code length is %d", len(code))
	}
}

func TestSetAllowedOriginUpdatesOriginChecksAndCookieSecurity(t *testing.T) {
	service, err := New(Config{AllowedOrigin: "http://panel.example"})
	if err != nil {
		t.Fatal(err)
	}
	firstCode := service.IssueHandoff("browser", "viewer", time.Minute)
	firstSession, err := service.ExchangeHandoff(firstCode)
	if err != nil || firstSession.Cookie.Secure {
		t.Fatalf("initial handoff cookie = %#v, %v", firstSession.Cookie, err)
	}

	if err := service.SetAllowedOrigin("https://direct.example"); err != nil {
		t.Fatal(err)
	}
	if service.AllowedOrigin() != "https://direct.example" {
		t.Fatalf("updated origin = %q", service.AllowedOrigin())
	}
	handoff := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/view/handoff?code="+service.IssueHandoff("browser", "viewer", time.Minute), nil)
	request.Header.Set("Origin", "https://direct.example")
	service.HandoffHandler().ServeHTTP(handoff, request)
	if handoff.Code != http.StatusNoContent {
		t.Fatalf("new origin handoff returned %d", handoff.Code)
	}
	cookies := handoff.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("updated handoff cookies = %#v", cookies)
	}
	request = httptest.NewRequest(http.MethodPost, "/view/handoff?code="+service.IssueHandoff("browser", "viewer", time.Minute), nil)
	request.Header.Set("Origin", "http://panel.example")
	rejected := httptest.NewRecorder()
	service.HandoffHandler().ServeHTTP(rejected, request)
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("old origin handoff returned %d", rejected.Code)
	}
	if err := service.SetAllowedOrigin("ftp://direct.example"); err == nil {
		t.Fatal("non-HTTP origin was accepted")
	}
	if service.AllowedOrigin() != "https://direct.example" {
		t.Fatalf("invalid update changed origin to %q", service.AllowedOrigin())
	}
}

func TestDirectProxyBypassesViewerChecksAndBrowserRevocationClosesHTTP(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "direct.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	backendReached := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil || request.Header.Get("master-token") != "instance-secret" {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nready")
		backendReached <- struct{}{}
		_, _ = io.Copy(io.Discard, conn)
	}()
	service, err := New(Config{AllowedOrigin: "https://panel.example", Backends: map[string]Backend{
		"browser": {SocketPath: socketPath, MasterToken: "instance-secret"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(service.DirectProxyHandler("browser"))
	defer proxy.Close()
	request, err := http.NewRequest(http.MethodGet, proxy.URL+"/resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", "https://untrusted.example")
	response, err := proxy.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	bodyRead := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(response.Body)
		response.Body.Close()
		bodyRead <- err
	}()
	select {
	case <-backendReached:
	case <-time.After(time.Second):
		t.Fatal("direct proxy did not reach the Unix backend")
	}
	service.RemoveBackend("browser")
	select {
	case err := <-bodyRead:
		if err == nil {
			t.Fatal("direct HTTP stream ended normally after browser removal")
		}
	case <-time.After(time.Second):
		t.Fatal("direct HTTP stream remained open after browser removal")
	}
}
