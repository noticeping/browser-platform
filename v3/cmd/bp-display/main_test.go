package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestXvncArgsDisablesTCPListener(t *testing.T) {
	args := xvncArgs(":99", "/run/bp/vnc.sock", "1280x720")
	found := false
	for index, arg := range args {
		if arg == "-rfbport" {
			if index+1 >= len(args) || args[index+1] != "-1" {
				t.Fatalf("-rfbport argument sequence = %v", args)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("-rfbport is missing from %v", args)
	}
}

func TestResolveBinary(t *testing.T) {
	for _, binaries := range []struct {
		primary  string
		fallback string
	}{
		{primary: "Xvnc", fallback: "Xtigervnc"},
		{primary: "vncconfig", fallback: "tigervncconfig"},
	} {
		t.Run(binaries.primary, func(t *testing.T) {
			for _, test := range []struct {
				name           string
				includePrimary bool
				includeBackup  bool
				wantFallback   bool
			}{
				{name: "primary preferred", includePrimary: true, includeBackup: true},
				{name: "fallback used", includeBackup: true, wantFallback: true},
				{name: "primary name retained when missing", wantFallback: false},
			} {
				t.Run(test.name, func(t *testing.T) {
					path := t.TempDir()
					if test.includePrimary {
						if err := os.WriteFile(filepath.Join(path, binaries.primary), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
							t.Fatal(err)
						}
					}
					if test.includeBackup {
						if err := os.WriteFile(filepath.Join(path, binaries.fallback), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
							t.Fatal(err)
						}
					}
					t.Setenv("PATH", path)
					want := binaries.primary
					if test.includePrimary {
						want = filepath.Join(path, binaries.primary)
					}
					if test.wantFallback {
						want = filepath.Join(path, binaries.fallback)
					}
					if got := resolveBinary(binaries.primary, binaries.fallback); got != want {
						t.Fatalf("resolveBinary(%q, %q) = %q, want %q", binaries.primary, binaries.fallback, got, want)
					}
				})
			}
		})
	}
}

func TestApplyX11ScalingWritesDPIAndScaleFactor(t *testing.T) {
	for _, test := range []struct {
		percent    int
		wantDPI    int
		wantFactor int
	}{
		{percent: 0, wantDPI: 96, wantFactor: 1},
		{percent: 125, wantDPI: 120, wantFactor: 1},
		{percent: 200, wantDPI: 192, wantFactor: 1},
		{percent: 300, wantDPI: 288, wantFactor: 1},
	} {
		t.Run(strconv.Itoa(test.percent), func(t *testing.T) {
			path := t.TempDir() + "/.xsettingsd"
			dpi, err := applyX11Scaling(":bp-display-test", path, (*exec.Cmd)(nil), test.percent)
			if err != nil {
				t.Fatal(err)
			}
			if dpi != test.wantDPI {
				t.Fatalf("DPI = %d, want %d", dpi, test.wantDPI)
			}
			settings, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want := "Xft/DPI " + strconv.Itoa(test.wantDPI*1024) + "\nGdk/WindowScalingFactor " + strconv.Itoa(test.wantFactor) + "\n"
			if string(settings) != want {
				t.Fatalf("xsettings = %q, want %q", settings, want)
			}
		})
	}
}

func TestInternalIMEAndClipboardValidatePayloads(t *testing.T) {
	var mu sync.Mutex
	rec := httptest.NewRecorder()
	handleInternalIME(rec, httptest.NewRequest(http.MethodGet, "/_internal/ime", nil), ":99", &mu)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET ime status = %d, want 405", rec.Code)
	}
	rec = httptest.NewRecorder()
	handleInternalIME(rec, httptest.NewRequest(http.MethodPost, "/_internal/ime", strings.NewReader(`{"text":""}`)), ":99", &mu)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty ime status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handleInternalClipboard(rec, httptest.NewRequest(http.MethodDelete, "/_internal/clipboard", nil), ":99")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE clipboard status = %d, want 405", rec.Code)
	}
	rec = httptest.NewRecorder()
	handleInternalClipboard(rec, httptest.NewRequest(http.MethodPost, "/_internal/clipboard", strings.NewReader(`not-json`)), ":99")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad clipboard payload status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	handleInternalClipboard(rec, httptest.NewRequest(http.MethodPost, "/_internal/clipboard", strings.NewReader(`{"image_base64":"%%%invalid%%%"}`)), ":99")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid base64 image status = %d, want 400", rec.Code)
	}
}

func startDisplayWebSocketTest(t *testing.T) (net.Conn, *bufio.Reader, net.Conn, <-chan struct{}) {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "vnc.sock")
	vncListener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	handlerDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		serveWS(w, r, socketPath)
	}))
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := vncListener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	wsConn, err := net.Dial("tcp", address.Host)
	if err != nil {
		t.Fatal(err)
	}
	var vncConn net.Conn
	t.Cleanup(func() {
		wsConn.Close()
		if vncConn != nil {
			vncConn.Close()
		}
		vncListener.Close()
		server.Close()
		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Error("display websocket handler did not exit")
		}
	})
	_, err = fmt.Fprintf(wsConn, "GET /stream HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: display-test-key\r\nSec-WebSocket-Version: 13\r\n\r\n", address.Host)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(wsConn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket status = %d", response.StatusCode)
	}
	select {
	case vncConn = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("display websocket did not connect to VNC")
	}
	return wsConn, reader, vncConn, handlerDone
}

func writeClientWebSocketFrame(conn net.Conn, opcode byte, payload []byte) error {
	length := uint64(len(payload))
	headerLength := 2
	switch {
	case length < 126:
	case length <= 65535:
		headerLength = 4
	default:
		headerLength = 10
	}
	frame := make([]byte, headerLength+4+len(payload))
	frame[0] = 0x80 | opcode
	switch {
	case length < 126:
		frame[1] = 0x80 | byte(length)
	case length <= 65535:
		frame[1] = 0x80 | 126
		frame[2] = byte(length >> 8)
		frame[3] = byte(length)
	default:
		frame[1] = 0x80 | 127
		for index := 0; index < 8; index++ {
			frame[2+index] = byte(length >> (56 - 8*index))
		}
	}
	maskOffset := headerLength
	mask := [4]byte{9, 7, 5, 3}
	copy(frame[maskOffset:maskOffset+4], mask[:])
	for index, value := range payload {
		frame[maskOffset+4+index] = value ^ mask[index&3]
	}
	n, err := conn.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func readServerWebSocketFrame(reader *bufio.Reader) (byte, []byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	length := uint64(header[1] & 0x7f)
	switch length {
	case 126:
		var extended [2]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(extended[0])<<8 | uint64(extended[1])
	case 127:
		var extended [8]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return 0, nil, err
		}
		length = 0
		for _, value := range extended {
			length = length<<8 | uint64(value)
		}
	}
	payload := make([]byte, length)
	_, err := io.ReadFull(reader, payload)
	return header[0], payload, err
}

func TestDisplayWebSocketClientFrameLengths(t *testing.T) {
	wsConn, _, vncConn, _ := startDisplayWebSocketTest(t)
	for _, length := range []int{125, 126, 127, 128, 70000} {
		payload := bytes.Repeat([]byte{byte(length)}, length)
		if err := writeClientWebSocketFrame(wsConn, 2, payload); err != nil {
			t.Fatal(err)
		}
		if err := vncConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		actual := make([]byte, length)
		if _, err := io.ReadFull(vncConn, actual); err != nil {
			t.Fatalf("read VNC payload of length %d: %v", length, err)
		}
		if !bytes.Equal(actual, payload) {
			t.Fatalf("VNC payload length %d was corrupted", length)
		}
	}
}

func TestDisplayWebSocketPingAndVNCFramesStaySerialized(t *testing.T) {
	wsConn, reader, vncConn, _ := startDisplayWebSocketTest(t)
	const pingCount = 48
	expected := bytes.Repeat([]byte("vnc-frame-"), 24000)
	writeDone := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(expected); {
			end := offset + 4093
			if end > len(expected) {
				end = len(expected)
			}
			if _, err := vncConn.Write(expected[offset:end]); err != nil {
				writeDone <- err
				return
			}
			offset = end
		}
		writeDone <- nil
	}()
	pingDone := make(chan error, 1)
	go func() {
		for index := 0; index < pingCount; index++ {
			payload := []byte{byte(index), byte(index >> 8), 0xa5, 0x5a}
			if err := writeClientWebSocketFrame(wsConn, 9, payload); err != nil {
				pingDone <- err
				return
			}
		}
		pingDone <- nil
	}()
	_ = wsConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	actual := make([]byte, 0, len(expected))
	pongs := 0
	for len(actual) < len(expected) || pongs < pingCount {
		opcode, payload, err := readServerWebSocketFrame(reader)
		if err != nil {
			t.Fatal(err)
		}
		switch opcode & 0x0f {
		case 2:
			actual = append(actual, payload...)
		case 10:
			if pongs >= pingCount {
				t.Fatalf("unexpected pong payload %v", payload)
			}
			want := []byte{byte(pongs), byte(pongs >> 8), 0xa5, 0x5a}
			if !bytes.Equal(payload, want) {
				t.Fatalf("pong %d payload = %v, want %v", pongs, payload, want)
			}
			pongs++
		default:
			t.Fatalf("unexpected websocket opcode %d", opcode&0x0f)
		}
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if err := <-pingDone; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, expected) {
		t.Fatal("concurrent websocket control and VNC frames corrupted binary data")
	}
}

func TestDisplayWebSocketPeriodicPing(t *testing.T) {
	previous := wsPingInterval
	t.Cleanup(func() { wsPingInterval = previous })
	wsPingInterval = 20 * time.Millisecond
	wsConn, reader, _, _ := startDisplayWebSocketTest(t)
	if err := wsConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	opcode, payload, err := readServerWebSocketFrame(reader)
	if err != nil {
		t.Fatal(err)
	}
	if opcode != 0x89 || len(payload) != 0 {
		t.Fatalf("periodic ping frame = opcode %#x, payload length %d", opcode, len(payload))
	}
}

func TestViewerHTMLMobileFitKeyboardAndStability(t *testing.T) {
	for _, want := range []string{
		`interactive-widget=overlays-content`,
		`viewport-fit=cover`,
		`id="nv-kbd-fab"`,
		`id="nv-kbd-btn"`,
		`isPhoneViewport`,
		`computeMobileRemoteSize`,
		`RFB.messages.setDesktopSize`,
		`cur.clipViewport = false`,
		`syncViewportBox`,
		`toggleTouchKeyboard`,
		`isConnecting`,
		`window.addEventListener('online'`,
	} {
		if !strings.Contains(viewerHTML, want) {
			t.Errorf("viewerHTML missing mobile support token %q", want)
		}
	}
	if wsPingInterval != 15*time.Second || wsWriteTimeout != 45*time.Second {
		t.Errorf("ws timing = ping %v / write %v, want 15s / 45s", wsPingInterval, wsWriteTimeout)
	}
}
