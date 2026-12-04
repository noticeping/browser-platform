package displayauth

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

func TestViewerCookieDefaultTTLPathIsolationAndSlidingRenewal(t *testing.T) {
	defaultSvc, err := New(Config{AllowedOrigin: "https://direct.example"})
	if err != nil {
		t.Fatal(err)
	}
	defaultHandoff, err := defaultSvc.ExchangeHandoff(defaultSvc.IssueHandoff("browser-a", "viewer", time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if defaultHandoff.Cookie.Path != "/view/browser-a/" || defaultHandoff.Cookie.MaxAge != int((12*time.Hour)/time.Second) {
		t.Fatalf("default cookie = %#v", defaultHandoff.Cookie)
	}

	socketPath := filepath.Join(t.TempDir(), "renew.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				request, readErr := http.ReadRequest(bufio.NewReader(conn))
				if readErr != nil {
					return
				}
				if strings.EqualFold(request.Header.Get("Upgrade"), "websocket") {
					_, _ = fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ok\r\n\r\n")
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				body := "ok:" + request.URL.Path
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}(conn)
		}
	}()

	service, err := New(Config{
		AllowedOrigin: "https://direct.example",
		CookieTTL:     240 * time.Millisecond,
		Backends: map[string]Backend{
			"browser-a": {SocketPath: socketPath, MasterToken: "secret-a"},
			"browser-b": {SocketPath: socketPath, MasterToken: "secret-b"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	handoffA, err := service.ExchangeHandoff(service.IssueHandoff("browser-a", "viewer", time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	handoffB, err := service.ExchangeHandoff(service.IssueHandoff("browser-b", "viewer", time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if handoffA.Cookie.Path != "/view/browser-a/" || handoffB.Cookie.Path != "/view/browser-b/" {
		t.Fatalf("scoped cookie paths = %q, %q", handoffA.Cookie.Path, handoffB.Cookie.Path)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/set/a", func(w http.ResponseWriter, r *http.Request) {
		c := *handoffA.Cookie
		c.Secure = false
		http.SetCookie(w, &c)
	})
	mux.HandleFunc("/set/b", func(w http.ResponseWriter, r *http.Request) {
		c := *handoffB.Cookie
		c.Secure = false
		http.SetCookie(w, &c)
	})
	mux.Handle("/view/browser-a/", http.StripPrefix("/view/browser-a", service.ProxyHandler("browser-a")))
	mux.Handle("/view/browser-b/", http.StripPrefix("/view/browser-b", service.ProxyHandler("browser-b")))
	server := httptest.NewServer(mux)
	defer server.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Jar = jar
	resp, err := client.Get(server.URL + "/set/a")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.Get(server.URL + "/set/b")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	for _, id := range []string{"browser-a", "browser-b"} {
		viewResp, getErr := client.Get(server.URL + "/view/" + id + "/ping")
		if getErr != nil {
			t.Fatal(getErr)
		}
		body, _ := io.ReadAll(viewResp.Body)
		viewResp.Body.Close()
		if viewResp.StatusCode != http.StatusOK || string(body) != "ok:/ping" {
			t.Fatalf("scoped cookie request for %s = %d %q", id, viewResp.StatusCode, body)
		}
	}

	// Simulate legacy Path=/ cookie alongside scoped cookie in either order.
	multiReq := httptest.NewRequest(http.MethodGet, "/view/browser-a/ping", nil)
	multiReq.AddCookie(&http.Cookie{Name: "bp_viewer", Value: handoffB.SessionID})
	multiReq.AddCookie(&http.Cookie{Name: "bp_viewer", Value: handoffA.SessionID})
	if sid, ok := service.ValidateSession(multiReq, "browser-a"); !ok || sid != handoffA.SessionID {
		t.Fatalf("multi-cookie lookup failed: sid=%q ok=%v", sid, ok)
	}

	// Wait past renewal threshold (240ms/4 = 60ms) and verify forged WS origin does NOT renew.
	time.Sleep(80 * time.Millisecond)
	service.mu.Lock()
	beforeForged := service.sessions[handoffA.SessionID].expiresAt
	service.mu.Unlock()
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	wsConn, err := net.Dial("tcp", serverURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(wsConn, "GET /view/browser-a/stream HTTP/1.1\r\nHost: %s\r\nCookie: bp_viewer=%s\r\nOrigin: https://evil.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGVzdA==\r\nSec-WebSocket-Version: 13\r\n\r\n", serverURL.Host, handoffA.SessionID)
	forgedResp, err := http.ReadResponse(bufio.NewReader(wsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		wsConn.Close()
		t.Fatal(err)
	}
	wsConn.Close()
	if forgedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged ws origin returned %d", forgedResp.StatusCode)
	}
	service.mu.Lock()
	afterForged := service.sessions[handoffA.SessionID].expiresAt
	service.mu.Unlock()
	if !afterForged.Equal(beforeForged) {
		t.Fatalf("forged ws origin renewed session: before=%v after=%v", beforeForged, afterForged)
	}

	// Legitimate HTTP request renews session and emits Set-Cookie.
	renewedResp, err := client.Get(server.URL + "/view/browser-a/ping")
	if err != nil {
		t.Fatal(err)
	}
	renewedResp.Body.Close()
	if renewedResp.StatusCode != http.StatusOK {
		t.Fatalf("renewed request returned %d", renewedResp.StatusCode)
	}
	renewedCookies := renewedResp.Cookies()
	if len(renewedCookies) != 1 || renewedCookies[0].Path != "/view/browser-a/" || renewedCookies[0].Value != handoffA.SessionID {
		t.Fatalf("sliding renewal Set-Cookie = %#v", renewedCookies)
	}

	// Sleep past original 240ms expiry (80ms + 180ms = 260ms) and verify session is still valid.
	time.Sleep(180 * time.Millisecond)
	touchRec := httptest.NewRecorder()
	touchReq := httptest.NewRequest(http.MethodGet, "/view/browser-a/_bp/collab", nil)
	touchReq.AddCookie(&http.Cookie{Name: "bp_viewer", Value: handoffA.SessionID})
	if sid, ok := service.TouchSession(touchRec, touchReq, "browser-a"); !ok || sid != handoffA.SessionID {
		t.Fatalf("sliding renewed session expired prematurely: sid=%q ok=%v", sid, ok)
	}
	if len(touchRec.Result().Cookies()) != 1 {
		t.Fatalf("TouchSession did not emit renewed Set-Cookie: %#v", touchRec.Result().Cookies())
	}

	// Revocation still tears down the renewed session immediately.
	service.RevokeBrowser("browser-a")
	revokedReq := httptest.NewRequest(http.MethodGet, "/view/browser-a/ping", nil)
	revokedReq.AddCookie(&http.Cookie{Name: "bp_viewer", Value: handoffA.SessionID})
	revokedRec := httptest.NewRecorder()
	service.ProxyHandler("browser-a").ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session returned %d", revokedRec.Code)
	}
}
