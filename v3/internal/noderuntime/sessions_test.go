package noderuntime

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/displayauth"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/osutil"
)

const sessionBrowserScript = `#!/usr/bin/env python3
import base64
import hashlib
import json
import pathlib
import socket
import struct
import sys

profile = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--user-data-dir="))
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(8)
port = listener.getsockname()[1]
pathlib.Path(profile, "DevToolsActivePort").write_text(str(port) + "\n/devtools/browser/session-test\n")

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
        method, request_path, _ = lines[0].decode().split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if not line:
                break
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        pathlib.Path(profile, "ws-request.json").write_text(json.dumps({"method": method, "path": request_path, "headers": headers}))
        if method != "GET" or request_path != "/devtools/browser/session-test" or headers.get("host") != "127.0.0.1:" + str(port) or "origin" in headers or "cookie" in headers or "authorization" in headers or "x-forwarded-for" in headers or "x-forwarded-host" in headers or "x-forwarded-proto" in headers or "x-real-ip" in headers:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            conn.close()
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
            conn.sendall(bytes((128 | opcode, len(payload))) + payload)
            if opcode == 8:
                break
    except (EOFError, OSError, ValueError, KeyError):
        pass
    finally:
        conn.close()
`

const sessionDisplayScript = `#!/usr/bin/env python3
import os
import socket

path = os.environ["DISPLAY_SOCKET"]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
listener = socket.socket(socket.AF_UNIX)
listener.bind(path)
listener.listen(4)
while True:
    conn, _ = listener.accept()
    try:
        request = conn.recv(8192)
        body = b"view-ok"
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\n" + body)
    finally:
        conn.close()
`

func TestSessionManagerCreateProxyDisplayAndGrace(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := writeSessionEngines(t, root)
	display, err := displayauth.New(displayauth.Config{AllowedOrigin: "http://127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{
		EngineRoot: engineRoot, XvncCommand: CommandConfig{Executable: writeSessionDisplay(t, root)},
	})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewSessionManager(SessionManagerConfig{
		RootDir: filepath.Join(root, "ephemeral"), EngineRoot: engineRoot, Backend: backend, Display: display,
		DefaultDisconnectGrace: 250 * time.Millisecond, EndpointReadyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_center/sessions/"), "/")
		manager.ProxyControlWS(w, r, parts[0])
	}))
	defer server.Close()

	headless, err := manager.Create(context.Background(), sessionSpec("headless", "headless", 3))
	if err != nil {
		t.Fatal(err)
	}
	if headless.HasView {
		t.Fatalf("headless session summary = %#v", headless)
	}
	if _, err := os.Stat(filepath.Join(root, "ephemeral", headless.SessionID)); err != nil {
		t.Fatalf("headless session directory is missing: %v", err)
	}
	if got := manager.Capabilities([]string{"xvnc", "direct"}); got.ActiveSessions != 1 ||
		strings.Join(got.EngineProtocols["chromix"], ",") != "cdp" ||
		strings.Join(got.EngineProtocols["camoufox"], ",") != "bidi" || strings.Join(got.DisplayModes, ",") != "headless,xvnc,direct" {
		t.Fatalf("automation capabilities = %#v", got)
	}

	ws := connectSessionWebSocket(t, server.URL, headless.SessionID)
	writeClientFrame(t, ws, []byte("headless-frame"))
	if got := readServerFrame(t, ws); string(got) != "headless-frame" {
		t.Fatalf("echoed websocket frame = %q", got)
	}
	ws.Close()
	verifySessionWSRequest(t, filepath.Join(root, "ephemeral", headless.SessionID, "profile", "ws-request.json"))
	deadline := time.Now().Add(time.Second)
	for {
		summary, ok := manager.Get(headless.SessionID)
		if ok && summary.ActiveClients == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("websocket client count did not return to zero: %#v %v", summary, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}

	ws = connectSessionWebSocket(t, server.URL, headless.SessionID)
	ws.Close()
	time.Sleep(100 * time.Millisecond)
	ws = connectSessionWebSocket(t, server.URL, headless.SessionID)
	ws.Close()
	if _, ok := manager.Get(headless.SessionID); !ok {
		t.Fatal("reconnect during disconnect grace ended the session")
	}
	waitForSessionEnd(t, manager, filepath.Join(root, "ephemeral", headless.SessionID), headless.SessionID, time.Second)

	xvnc, err := manager.Create(context.Background(), sessionSpec("xvnc", "xvnc", 3))
	if err != nil {
		t.Fatal(err)
	}
	if !xvnc.HasView {
		t.Fatalf("xvnc session summary = %#v", xvnc)
	}
	waitForUnixSocket(t, filepath.Join(root, "ephemeral", xvnc.SessionID, "runtime", "display", "view.sock"))
	viewResponse := httptest.NewRecorder()
	display.DirectProxyHandler(xvnc.SessionID).ServeHTTP(viewResponse, httptest.NewRequest(http.MethodGet, "/health", nil))
	if viewResponse.Code != http.StatusOK || viewResponse.Body.String() != "view-ok" {
		t.Fatalf("xvnc display proxy response = %d %q", viewResponse.Code, viewResponse.Body.String())
	}
	if err := manager.Delete(context.Background(), xvnc.SessionID); err != nil {
		t.Fatal(err)
	}
	viewResponse = httptest.NewRecorder()
	display.DirectProxyHandler(xvnc.SessionID).ServeHTTP(viewResponse, httptest.NewRequest(http.MethodGet, "/health", nil))
	if viewResponse.Code != http.StatusBadGateway {
		t.Fatalf("display backend status after delete = %d", viewResponse.Code)
	}
	direct, err := manager.Create(context.Background(), sessionSpec("direct", "direct", 3))
	if err != nil || direct.HasView {
		t.Fatalf("direct session = %#v, %v", direct, err)
	}
	if err := manager.Delete(context.Background(), direct.SessionID); err != nil {
		t.Fatal(err)
	}
}

func TestSessionManagerQuotaIsAtomicAndExtendCapsAtMaxTTL(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := writeSessionEngines(t, root)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewSessionManager(SessionManagerConfig{
		RootDir: filepath.Join(root, "ephemeral"), EngineRoot: engineRoot, Backend: backend,
		DefaultTTL: 60 * time.Second, MaxTTL: 70 * time.Second, EndpointReadyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	start := make(chan struct{})
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for _, id := range []string{"quota-a", "quota-b"} {
		wait.Add(1)
		go func(sid string) {
			defer wait.Done()
			<-start
			_, createErr := manager.Create(context.Background(), sessionSpec(sid, "headless", 1))
			results <- createErr
		}(id)
	}
	close(start)
	wait.Wait()
	close(results)
	successes := 0
	quotaErrors := 0
	for err := range results {
		if err == nil {
			successes++
		}
		if errors.Is(err, ErrSessionQuotaExceeded) {
			quotaErrors++
		}
	}
	if successes != 1 || quotaErrors != 1 {
		t.Fatalf("concurrent create results: successes=%d quota errors=%d", successes, quotaErrors)
	}
	summary := manager.List()[0]
	if summary.ExpiresAt-summary.CreatedAt != 60 {
		t.Fatalf("initial expiry delta = %d", summary.ExpiresAt-summary.CreatedAt)
	}
	updated, err := manager.Extend(summary.SessionID, 60)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ExpiresAt-updated.CreatedAt != 70 {
		t.Fatalf("extended expiry delta = %d", updated.ExpiresAt-updated.CreatedAt)
	}
	updated, err = manager.Extend(summary.SessionID, 600)
	if err != nil || updated.ExpiresAt-updated.CreatedAt != 70 {
		t.Fatalf("expiry exceeded max TTL: %#v %v", updated, err)
	}
}

func TestSessionManagerCreateWaitsForStoppingSessionToReleaseQuota(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	engineDir := filepath.Join(engineRoot, "chromix")
	if err := os.MkdirAll(engineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(sessionBrowserScript, "import sys\n", "import sys\nimport os\nimport signal\nimport threading\nsignal.signal(signal.SIGINT, lambda *_: threading.Timer(0.5, lambda: os._exit(0)).start())\n", 1)
	writeSessionScript(t, filepath.Join(engineDir, "chrome"), script)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewSessionManager(SessionManagerConfig{
		RootDir: filepath.Join(root, "ephemeral"), EngineRoot: engineRoot, Backend: backend, EndpointReadyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if _, err := manager.Create(context.Background(), sessionSpec("stopping-session", "headless", 1)); err != nil {
		t.Fatal(err)
	}
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- manager.Delete(context.Background(), "stopping-session") }()
	deadline := time.Now().Add(time.Second)
	for {
		manager.mu.Lock()
		stoppingSession := manager.sessions["stopping-session"]
		stopping := stoppingSession != nil && stoppingSession.phase == sessionStopping
		manager.mu.Unlock()
		if stopping {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session did not enter stopping phase")
		}
		time.Sleep(time.Millisecond)
	}
	created := make(chan error, 1)
	go func() {
		_, createErr := manager.Create(context.Background(), sessionSpec("replacement-session", "headless", 1))
		created <- createErr
	}()
	select {
	case err := <-created:
		if err != nil {
			t.Fatalf("create after stopping session release = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("new session did not start after the stopping session released quota")
	}
	if err := <-deleteDone; err != nil {
		t.Fatal(err)
	}
}

func TestSessionManagerExtendSlidesWithinWindowAndStopsAtAbsoluteTTL(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := writeSessionEngines(t, root)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	manager, err := NewSessionManager(SessionManagerConfig{
		RootDir: filepath.Join(root, "ephemeral"), EngineRoot: engineRoot, Backend: backend,
		EndpointReadyTimeout: 5 * time.Second, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if manager.cfg.DefaultTTL != 30*time.Minute || manager.cfg.MaxTTL != 24*time.Hour || manager.cfg.MaxSlideWindow != 2*time.Hour {
		t.Fatalf("session manager TTL defaults = %s/%s/%s", manager.cfg.DefaultTTL, manager.cfg.MaxTTL, manager.cfg.MaxSlideWindow)
	}
	spec := sessionSpec("sliding-session", "headless", 1)
	spec.TTLSeconds = 7200
	initial, err := manager.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if initial.ExpiresAt != now.Add(2*time.Hour).Unix() {
		t.Fatalf("initial expiry = %d, want two-hour window", initial.ExpiresAt)
	}
	updated, err := manager.Extend(initial.SessionID, 7200)
	if err != nil || updated.ExpiresAt != now.Add(2*time.Hour).Unix() {
		t.Fatalf("same-time extension expiry = %#v, %v", updated, err)
	}
	for hour := 1; hour <= 23; hour++ {
		now = now.Add(time.Hour)
		updated, err = manager.Extend(initial.SessionID, 7200)
		if err != nil {
			t.Fatal(err)
		}
		want := now.Add(2 * time.Hour)
		if absoluteCap := time.Unix(initial.CreatedAt, 0).Add(24 * time.Hour); want.After(absoluteCap) {
			want = absoluteCap
		}
		if updated.ExpiresAt != want.Unix() {
			t.Fatalf("expiry after %d hours = %d, want %d", hour, updated.ExpiresAt, want.Unix())
		}
	}
}

func TestNewSessionManagerKillsStaleProcessBeforeRemovingDirectory(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := writeSessionEngines(t, root)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	staleDir := filepath.Join(root, "ephemeral", "sess-stale")
	runtimeDir := filepath.Join(staleDir, "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command("python3", "-c", "import time; time.sleep(120)")
	configureEphemeralProcessGroup(child)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if err := WriteEphemeralProcRecord(runtimeDir, EphemeralProcRecord{PGID: processGroupID(child), PID: child.Process.Pid, CreatedAt: time.Now().Unix()}); err != nil {
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatal(err)
	}
	manager, err := NewSessionManager(SessionManagerConfig{RootDir: filepath.Dir(staleDir), EngineRoot: engineRoot, Backend: backend})
	if err != nil {
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatal(err)
	}
	defer manager.Close()
	finished := make(chan error, 1)
	go func() { finished <- child.Wait() }()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("stale process remained alive after startup cleanup")
	}
	if _, err := os.Stat(staleDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale session directory still exists: %v", err)
	}
}

func sessionSpec(id, displayMode string, maxSessions int) CreateSessionSpec {
	return CreateSessionSpec{
		SessionID: id, Engine: "chromix", Protocol: "cdp", DisplayMode: displayMode, OSPersona: "linux",
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], MaxSessions: maxSessions,
	}
}

func writeSessionEngines(t *testing.T, root string) string {
	t.Helper()
	engineRoot := filepath.Join(root, "engines")
	engineDir := filepath.Join(engineRoot, "chromix")
	if err := os.MkdirAll(engineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSessionScript(t, filepath.Join(engineDir, "chrome"), sessionBrowserScript)
	return engineRoot
}

func writeSessionDisplay(t *testing.T, root string) string {
	t.Helper()
	path := filepath.Join(root, "xvnc")
	writeSessionScript(t, path, sessionDisplayScript)
	return path
}

func writeSessionScript(t *testing.T, path, script string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func requireLinuxSessionTest(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux process groups and Unix sockets")
	}
}

func connectSessionWebSocket(t *testing.T, serverURL, sid string) net.Conn {
	t.Helper()
	address := strings.TrimPrefix(serverURL, "http://")
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	_, err = fmt.Fprintf(conn, "GET /_center/sessions/%s/connect?ignore=1 HTTP/1.1\r\nHost: untrusted.example\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: https://untrusted.example\r\nCookie: secret=1\r\nAuthorization: Bearer secret\r\nX-Forwarded-For: 192.0.2.1\r\nX-Forwarded-Host: attacker.example\r\nX-Forwarded-Proto: https\r\nX-Real-IP: 192.0.2.2\r\n\r\n", sid, key)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		conn.Close()
		t.Fatalf("websocket handshake status = %q, %v", status, err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	return &bufferedConn{Conn: conn, reader: reader}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (conn *bufferedConn) Read(p []byte) (int, error) { return conn.reader.Read(p) }

func writeClientFrame(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	mask := [4]byte{7, 11, 13, 17}
	frame := []byte{0x81, 0x80 | byte(len(payload)), mask[0], mask[1], mask[2], mask[3]}
	for index, value := range payload {
		frame = append(frame, value^mask[index%len(mask)])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
}

func readServerFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatal(err)
	}
	length := int(header[1] & 127)
	if length == 126 {
		encoded := make([]byte, 2)
		if _, err := io.ReadFull(conn, encoded); err != nil {
			t.Fatal(err)
		}
		length = int(binary.BigEndian.Uint16(encoded))
	}
	if length == 127 {
		t.Fatal("test websocket frame is unexpectedly large")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func verifySessionWSRequest(t *testing.T, path string) {
	t.Helper()
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var request struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(encoded, &request); err != nil {
		t.Fatal(err)
	}
	if request.Method != http.MethodGet || request.Path != "/devtools/browser/session-test" || !strings.HasPrefix(request.Headers["host"], "127.0.0.1:") {
		t.Fatalf("rewritten websocket request = %#v", request)
	}
	for _, name := range []string{"origin", "cookie", "authorization", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip"} {
		if request.Headers[name] != "" {
			t.Errorf("forwarded sensitive header %q = %q", name, request.Headers[name])
		}
	}
}

func waitForSessionEnd(t *testing.T, manager *SessionManager, sessionDir, sid string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, ok := manager.Get(sid); !ok {
			if _, err := os.Stat(sessionDir); errors.Is(err, os.ErrNotExist) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("session %q did not end and clean up", sid)
}

func waitForUnixSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		info, err := os.Stat(path)
		if err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Unix socket %q did not become ready", path)
}

func TestSessionManagerCamoufoxBiDiLifecycle(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	camoufoxDir := filepath.Join(engineRoot, "camoufox")
	if err := os.MkdirAll(camoufoxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSessionScript(t, filepath.Join(camoufoxDir, "camoufox"), sessionBiDiBrowserScript)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewSessionManager(SessionManagerConfig{
		RootDir:                filepath.Join(root, "ephemeral"),
		EngineRoot:             engineRoot,
		Backend:                backend,
		DefaultDisconnectGrace: 250 * time.Millisecond,
		EndpointReadyTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_center/sessions/"), "/")
		manager.ProxyControlWS(w, r, parts[0])
	}))
	defer server.Close()

	spec := CreateSessionSpec{
		SessionID:   "camou-bidi-1",
		Engine:      "camoufox",
		DisplayMode: "headless",
		OSPersona:   "linux",
		Region:      fptemplates.BuiltinRegions()[0],
		Display:     fptemplates.BuiltinDisplays()[0],
		MaxSessions: 2,
	}
	summary, err := manager.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Engine != "camoufox" || summary.Protocol != "bidi" || summary.HasView {
		t.Fatalf("camoufox bidi summary = %#v", summary)
	}

	ws := connectSessionWebSocket(t, server.URL, summary.SessionID)
	writeClientFrame(t, ws, []byte(`{"id":1,"method":"session.new"}`))
	if got := string(readServerFrame(t, ws)); got != `{"id":1,"method":"session.new"}` {
		t.Fatalf("bidi websocket echo = %q", got)
	}
	ws.Close()

	encodedReq, err := os.ReadFile(filepath.Join(root, "ephemeral", summary.SessionID, "profile", "ws-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(encodedReq, &req); err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodGet || req.Path != "/session" || !strings.HasPrefix(req.Headers["host"], "localhost:") {
		t.Fatalf("rewritten bidi websocket request = %#v", req)
	}
	for _, name := range []string{"origin", "cookie", "authorization"} {
		if req.Headers[name] != "" {
			t.Errorf("forwarded sensitive header %q = %q", name, req.Headers[name])
		}
	}

	if err := manager.Delete(context.Background(), summary.SessionID); err != nil {
		t.Fatal(err)
	}
	waitForSessionEnd(t, manager, filepath.Join(root, "ephemeral", summary.SessionID), summary.SessionID, 2*time.Second)
}

const sessionBiDiBrowserScript = `#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import pathlib
import signal
import socket
import struct
import sys

def stop(*_):
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

args = sys.argv[1:]
profile = args[args.index("--profile") + 1]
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
        pathlib.Path(profile, "ws-request.json").write_text(json.dumps({"method": method, "path": path, "headers": headers}))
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

func TestSessionManagerResourceGuardrails(t *testing.T) {
	requireLinuxSessionTest(t)
	root := t.TempDir()
	engineRoot := writeSessionEngines(t, root)
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	telemetry := osutil.HostTelemetry{MemTotalMiB: 2048, MemUsedMiB: 1800, DiskTotalMiB: 4096, DiskUsedMiB: 3000}
	manager, err := NewSessionManager(SessionManagerConfig{
		RootDir:              filepath.Join(root, "ephemeral"),
		EngineRoot:           engineRoot,
		Backend:              backend,
		EndpointReadyTimeout: 5 * time.Second,
		HostStats:            func(string) osutil.HostTelemetry { return telemetry },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	spec := sessionSpec("guard-mem", "headless", 2)
	spec.MinFreeMemMiB = 512
	if _, err := manager.Create(context.Background(), spec); !errors.Is(err, ErrSessionInsufficientResources) {
		t.Fatalf("low free memory Create err = %v, want ErrSessionInsufficientResources", err)
	}

	specDisk := sessionSpec("guard-disk", "headless", 2)
	specDisk.MinFreeDiskMiB = 2048
	if _, err := manager.Create(context.Background(), specDisk); !errors.Is(err, ErrSessionInsufficientResources) {
		t.Fatalf("low free disk Create err = %v, want ErrSessionInsufficientResources", err)
	}

	specDisabled := sessionSpec("guard-disabled", "headless", 2)
	summary, err := manager.Create(context.Background(), specDisabled)
	if err != nil || summary.SessionID != "guard-disabled" {
		t.Fatalf("disabled guardrail Create = %+v, err = %v", summary, err)
	}
	if err := manager.Delete(context.Background(), summary.SessionID); err != nil {
		t.Fatal(err)
	}
}
