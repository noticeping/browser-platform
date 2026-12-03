package nodeweb

import (
	"bufio"
	"encoding/binary"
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

const nodeSessionBrowserScript = `#!/usr/bin/env python3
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
pathlib.Path(profile, "DevToolsActivePort").write_text(str(port) + "\n/devtools/browser/node-test\n")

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
        if method != "GET" or path != "/devtools/browser/node-test" or headers.get("host") != "127.0.0.1:" + str(port):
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

const nodeSessionDisplayScript = `#!/usr/bin/env python3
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
        conn.recv(8192)
        body = b"view-ok"
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\n" + body)
    finally:
        conn.close()
`

func TestCenterEphemeralSessionTunnelAndHeartbeat(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux process groups and Unix sockets")
	}
	root, err := os.MkdirTemp("", "bpn-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	nodeDir := filepath.Join(root, "node")
	engineRoot := filepath.Join(root, "engine-root")
	registeredEngineDir := filepath.Join(root, "registered-engines", "chromix")
	chromixDir := registeredEngineDir
	if err := os.MkdirAll(chromixDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeNodeSessionScript(t, filepath.Join(chromixDir, "chrome"), nodeSessionBrowserScript)
	displayScript := filepath.Join(root, "xvnc")
	writeNodeSessionScript(t, displayScript, nodeSessionDisplayScript)
	backend, err := noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{
		EngineRoot: engineRoot, XvncCommand: noderuntime.CommandConfig{Executable: displayScript},
	})
	if err != nil {
		t.Fatal(err)
	}
	node, err := New(Config{
		Dir: nodeDir, EngineRoot: engineRoot, PanelOrigin: "http://127.0.0.1", Backend: "native",
		RuntimeBackend: backend, RecoveryPassphrase: "session test recovery phrase",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.SaveEngine(sqlstore.EngineRecord{
		Engine: "chromix", Version: "test", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		InstallDir: registeredEngineDir, InstalledAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	httpServer := httptest.NewServer(node.internalTunnelHandler())
	defer httpServer.Close()
	client := httpServer.Client()

	create := func(displayMode string) noderuntime.EphemeralSessionSummary {
		t.Helper()
		body, err := json.Marshal(struct {
			Label       string `json:"label"`
			DisplayMode string `json:"display_mode"`
			TTLSeconds  int    `json:"ttl_seconds"`
			MaxSessions int    `json:"max_sessions"`
		}{Label: "node-test", DisplayMode: displayMode, TTLSeconds: 60, MaxSessions: 2})
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Post(httpServer.URL+"/_center/sessions", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusCreated {
			encoded, _ := io.ReadAll(response.Body)
			t.Fatalf("create %s status = %d: %s", displayMode, response.StatusCode, encoded)
		}
		var summary noderuntime.EphemeralSessionSummary
		if err := json.NewDecoder(response.Body).Decode(&summary); err != nil {
			t.Fatal(err)
		}
		return summary
	}

	xvnc := create("xvnc")
	getResponse, err := client.Get(httpServer.URL + "/_center/sessions")
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Sessions []noderuntime.EphemeralSessionSummary `json:"sessions"`
	}
	if err := json.NewDecoder(getResponse.Body).Decode(&listed); err != nil {
		getResponse.Body.Close()
		t.Fatal(err)
	}
	getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusOK || len(listed.Sessions) != 1 || listed.Sessions[0].SessionID != xvnc.SessionID {
		t.Fatalf("session list = %#v, status %d", listed, getResponse.StatusCode)
	}
	getResponse, err = client.Get(httpServer.URL + "/_center/sessions/" + xvnc.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	var fetched noderuntime.EphemeralSessionSummary
	if err := json.NewDecoder(getResponse.Body).Decode(&fetched); err != nil {
		getResponse.Body.Close()
		t.Fatal(err)
	}
	getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusOK || fetched.SessionID != xvnc.SessionID {
		t.Fatalf("session get = %#v, status %d", fetched, getResponse.StatusCode)
	}
	extendResponse, err := client.Post(httpServer.URL+"/_center/sessions/"+xvnc.SessionID+"/extend", "application/json", strings.NewReader(`{"extend_seconds":30}`))
	if err != nil {
		t.Fatal(err)
	}
	var extended noderuntime.EphemeralSessionSummary
	if err := json.NewDecoder(extendResponse.Body).Decode(&extended); err != nil {
		extendResponse.Body.Close()
		t.Fatal(err)
	}
	extendResponse.Body.Close()
	if extendResponse.StatusCode != http.StatusOK || extended.ExpiresAt-xvnc.ExpiresAt != 30 {
		t.Fatalf("session extend = %#v, status %d", extended, extendResponse.StatusCode)
	}

	ws := connectNodeSessionWebSocket(t, httpServer.URL, xvnc.SessionID)
	writeNodeSessionFrame(t, ws, []byte("node-tunnel-frame"))
	if got := string(readNodeSessionFrame(t, ws)); got != "node-tunnel-frame" {
		t.Fatalf("websocket echo = %q", got)
	}
	ws.Close()

	viewResponse, err := client.Get(httpServer.URL + "/_center/sessions/" + xvnc.SessionID + "/view/health")
	if err != nil {
		t.Fatal(err)
	}
	viewBody, _ := io.ReadAll(viewResponse.Body)
	viewResponse.Body.Close()
	if viewResponse.StatusCode != http.StatusOK || string(viewBody) != "view-ok" {
		t.Fatalf("xvnc view response = %d %q", viewResponse.StatusCode, viewBody)
	}

	headless := create("headless")
	viewResponse, err = client.Get(httpServer.URL + "/_center/sessions/" + headless.SessionID + "/view/health")
	if err != nil {
		t.Fatal(err)
	}
	viewResponse.Body.Close()
	if viewResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("headless view status = %d", viewResponse.StatusCode)
	}

	heartbeat, _, _ := node.buildHeartbeatRequest("", nil, nil)
	if heartbeat.Capabilities.AutomationCapabilities == nil {
		t.Fatal("heartbeat omitted automation capabilities")
	}
	capabilities := heartbeat.Capabilities.AutomationCapabilities
	if capabilities.ActiveSessions != 2 || len(capabilities.Sessions) != 2 ||
		!containsString(capabilities.DisplayModes, "headless") || !containsString(capabilities.DisplayModes, "xvnc") ||
		!containsString(capabilities.EngineProtocols["chromix"], "cdp") ||
		!containsString(capabilities.EngineProtocols["camoufox"], "bidi") {
		t.Fatalf("heartbeat automation capabilities = %#v", capabilities)
	}
	mismatchResp, err := client.Post(httpServer.URL+"/_center/sessions", "application/json",
		strings.NewReader(`{"engine":"camoufox","protocol":"cdp","display_mode":"headless","max_sessions":2}`))
	if err != nil {
		t.Fatal(err)
	}
	mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("camoufox+cdp status = %d, want 400", mismatchResp.StatusCode)
	}
	lowMemResp, err := client.Post(httpServer.URL+"/_center/sessions", "application/json",
		strings.NewReader(`{"engine":"chromix","protocol":"cdp","display_mode":"headless","max_sessions":4,"min_free_mem_mib":999999999}`))
	if err != nil {
		t.Fatal(err)
	}
	lowMemResp.Body.Close()
	if lowMemResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("insufficient resources status = %d, want 503", lowMemResp.StatusCode)
	}
	encodedHeartbeat, err := json.Marshal(heartbeat)
	if err != nil || !strings.Contains(string(encodedHeartbeat), `"automation_capabilities"`) {
		t.Fatalf("serialized heartbeat lacks automation capabilities: %v", err)
	}

	for _, summary := range []noderuntime.EphemeralSessionSummary{xvnc, headless} {
		request, err := http.NewRequest(http.MethodDelete, httpServer.URL+"/_center/sessions/"+summary.SessionID, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("delete %s status = %d", summary.SessionID, response.StatusCode)
		}
		if _, ok := node.sessions.Get(summary.SessionID); ok {
			t.Fatalf("session %s remained listed after deletion", summary.SessionID)
		}
	}
}

func writeNodeSessionScript(t *testing.T, path, source string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func connectNodeSessionWebSocket(t *testing.T, serverURL, sid string) net.Conn {
	t.Helper()
	parsed, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", parsed.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	if _, err := fmt.Fprintf(conn, "GET /_center/sessions/%s/connect HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: https://client.invalid\r\nCookie: session=secret\r\nAuthorization: Bearer secret\r\n\r\n", sid, parsed.Host, key); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		conn.Close()
		t.Fatalf("websocket handshake = %q, %v", status, err)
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
	return &nodeBufferedConn{Conn: conn, reader: reader}
}

type nodeBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (conn *nodeBufferedConn) Read(p []byte) (int, error) { return conn.reader.Read(p) }

func writeNodeSessionFrame(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	mask := [4]byte{3, 9, 15, 21}
	frame := []byte{0x81, 0x80 | byte(len(payload)), mask[0], mask[1], mask[2], mask[3]}
	for index, value := range payload {
		frame = append(frame, value^mask[index%len(mask)])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
}

func readNodeSessionFrame(t *testing.T, conn net.Conn) []byte {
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
		t.Fatal("node test websocket frame is too large")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
