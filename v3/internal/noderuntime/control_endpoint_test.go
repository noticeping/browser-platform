package noderuntime

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/engines"
)

func TestParseDevToolsActivePort(t *testing.T) {
	endpoint, err := ParseDevToolsActivePort([]byte("9222\n/devtools/browser/7f4e2a\n"))
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Host != "127.0.0.1" || endpoint.Port != 9222 || endpoint.Path != "/devtools/browser/7f4e2a" {
		t.Fatalf("endpoint = %+v", endpoint)
	}
}

func TestParseDevToolsActivePortRejectsInvalidInput(t *testing.T) {
	for _, raw := range []string{
		"0\n/devtools/browser/id",
		"70000\n/devtools/browser/id",
		"port\n/devtools/browser/id",
		"9222\n/json/list",
		"9222\n/devtools/browser/../page",
		"9222\n/devtools/browser/",
		"9222\n/devtools/browser/id with-space",
		"9222\n/devtools/browser/id\tinjected",
		"9222\n/devtools/browser/id\r",
		"9222\n/devtools/browser/id\ninjected",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := ParseDevToolsActivePort([]byte(raw)); err == nil {
				t.Fatalf("accepted invalid DevToolsActivePort %q", raw)
			}
		})
	}
}

func TestParseControlEndpointAndWebDriverBiDiServer(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost"} {
		raw := []byte(`{"ws_host":"` + host + `","ws_port":4444}`)
		endpoint, err := ParseControlEndpoint("bidi", raw)
		if err != nil {
			t.Fatal(err)
		}
		if endpoint != (ControlEndpoint{Host: host, Port: 4444, Path: "/session"}) {
			t.Fatalf("BiDi endpoint for %q = %+v", host, endpoint)
		}
	}
	cdp, err := ParseControlEndpoint("cdp", []byte("9222\n/devtools/browser/id\n"))
	if err != nil || cdp.Host != "127.0.0.1" || cdp.Port != 9222 {
		t.Fatalf("CDP endpoint = %+v, %v", cdp, err)
	}
	if !IsSupportedControlProtocol("cdp") || !IsSupportedControlProtocol("bidi") || IsSupportedControlProtocol("unknown") {
		t.Fatal("control protocol support did not delegate to engines")
	}
	if _, err := ParseControlEndpoint("unknown", nil); err == nil {
		t.Fatal("unknown control protocol was accepted")
	}
}

func TestManagerControlEndpointReadsAndCachesOnDemand(t *testing.T) {
	userDataDir := t.TempDir()
	endpointPath := filepath.Join(userDataDir, "DevToolsActivePort")
	if err := os.WriteFile(endpointPath, []byte("9222\n/devtools/browser/session\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := &runningInstance{
		userDataDir: userDataDir, controlProtocol: "cdp", controlEndpointFile: "DevToolsActivePort",
		exited: make(chan struct{}),
	}
	manager := &Manager{running: map[string]*runningInstance{"browser": entry}}
	endpoint, err := manager.ControlEndpoint(context.Background(), "browser")
	if err != nil || endpoint != (ControlEndpoint{Host: "127.0.0.1", Port: 9222, Path: "/devtools/browser/session"}) {
		t.Fatalf("ControlEndpoint = %+v, %v", endpoint, err)
	}
	if err := os.Remove(endpointPath); err != nil {
		t.Fatal(err)
	}
	cached, err := manager.ControlEndpoint(context.Background(), "browser")
	if err != nil || cached != endpoint {
		t.Fatalf("cached ControlEndpoint = %+v, %v", cached, err)
	}
}

func TestManagerControlEndpointStopsWaitingWhenInstanceExits(t *testing.T) {
	entry := &runningInstance{userDataDir: t.TempDir(), controlProtocol: "cdp", controlEndpointFile: "DevToolsActivePort", exited: make(chan struct{})}
	manager := &Manager{running: map[string]*runningInstance{"browser": entry}}
	go func() {
		time.Sleep(35 * time.Millisecond)
		close(entry.exited)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := manager.ControlEndpoint(ctx, "browser"); err == nil || !strings.Contains(err.Error(), "browser exited") {
		t.Fatalf("ControlEndpoint after exit = %v", err)
	}
}

func TestParseWebDriverBiDiServerRejectsInvalidInput(t *testing.T) {
	for _, raw := range []string{
		`{"ws_host":"example.com","ws_port":4444}`,
		`{"ws_host":"","ws_port":4444}`,
		`{"ws_host":"127.0.0.1:4444","ws_port":4444}`,
		`{"ws_host":" 127.0.0.1","ws_port":4444}`,
		`{"ws_host":"localhost ","ws_port":4444}`,
		`{"ws_host":"127.0.0.1","ws_port":0}`,
		`{"ws_host":"127.0.0.1","ws_port":65536}`,
		`{"ws_host":"127.0.0.1","ws_port":"4444"}`,
		`{"ws_host":"127.0.0.1","ws_port":4444`,
		`{"ws_host":"127.0.0.1","ws_port":4444} {}`,
	} {
		if _, err := ParseWebDriverBiDiServer([]byte(raw)); err == nil {
			t.Errorf("accepted invalid WebDriverBiDiServer.json %q", raw)
		}
	}
	if endpoint, err := ParseWebDriverBiDiServer([]byte(`{"ws_host":"127.0.0.1","ws_port":4444,"version":1}`)); err != nil || endpoint.Port != 4444 {
		t.Fatalf("extra metadata field should remain forward-compatible: %+v, %v", endpoint, err)
	}
}

func TestControlEndpointDialLoopbackAndRewriteUpgrade(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, err := listener.Accept()
		if err == nil {
			accepted <- connection
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	endpoint := ControlEndpoint{Host: "localhost", Port: port, Path: "/session"}
	connection, err := endpoint.DialLoopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	select {
	case acceptedConnection := <-accepted:
		acceptedConnection.Close()
	case <-time.After(time.Second):
		t.Fatal("loopback listener did not accept the connection")
	}

	request, err := http.NewRequest("GET", "ws://client.example/old?q=secret#fragment", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.RequestURI = "/old?q=secret"
	request.URL.Opaque = "opaque"
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Origin", "https://origin.example")
	request.Header.Set("Cookie", "session=secret")
	request.Header.Set("Authorization", "Bearer secret")
	request.Header.Set("X-Forwarded-For", "192.0.2.1")
	request.Header.Set("X-Forwarded-Host", "client.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Real-IP", "192.0.2.1")
	endpoint.RewriteUpgrade(request)
	if request.URL.Scheme != "http" || request.URL.Host != endpoint.HostHeader() || request.URL.Path != "/session" ||
		request.URL.RawPath != "" || request.URL.RawQuery != "" || request.URL.Fragment != "" || request.URL.Opaque != "" ||
		request.RequestURI != "" || request.Host != endpoint.HostHeader() {
		t.Fatalf("rewritten upgrade request = %+v", request)
	}
	for _, header := range []string{"Origin", "Cookie", "Authorization", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP"} {
		if request.Header.Get(header) != "" {
			t.Errorf("rewritten request retained %s", header)
		}
	}
}

func TestNativeHeadlessClearsInheritedDisplay(t *testing.T) {
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	runtimeDir := filepath.Join(root, "runtime")
	profileDir := filepath.Join(root, "profile")
	resultPath := filepath.Join(root, "display-env")
	for _, dir := range []string{engineRoot, profileDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("DISPLAY", ":inherited-host-display")
	t.Setenv("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")
	t.Setenv("BP_TEST_DISPLAY_RESULT", resultPath)
	browser := filepath.Join(engineRoot, "browser.sh")
	if err := os.WriteFile(browser, []byte("#!/bin/sh\nprintf '%s' \"${DISPLAY+set}\" > \"$BP_TEST_DISPLAY_RESULT\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "headless-display-test", RuntimeDir: runtimeDir, ProfileDir: profileDir,
		EngineRoot: engineRoot, DisplayDriver: "headless",
		Launch: engines.LaunchSpec{ExecutableRel: "browser.sh"},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-handle.WaitExit():
	case <-time.After(2 * time.Second):
		t.Fatal("headless browser did not exit")
	}
	value, err := os.ReadFile(resultPath)
	if err != nil || string(value) != "" {
		t.Fatalf("child DISPLAY marker = %q, %v", value, err)
	}
}
