package noderuntime

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
)

type protocolTestRequest struct {
	ID        uint64          `json:"id"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId"`
}

func TestProtocolTargetCapabilitiesAndURLValidation(t *testing.T) {
	for _, protocol := range []string{"cdp", "bidi"} {
		if got := NewProtocolTarget(protocol, ControlEndpoint{Port: 1}).Capabilities(); !got.VisualInput || !got.Lifecycle {
			t.Errorf("%s capabilities = %+v", protocol, got)
		}
	}
	if got := NewProtocolTarget("unknown", ControlEndpoint{Port: 1}).Capabilities(); got.VisualInput || got.Lifecycle {
		t.Fatalf("unknown protocol capabilities = %+v", got)
	}
	if got := NewProtocolTarget("cdp", ControlEndpoint{}).Capabilities(); got.VisualInput || got.Lifecycle {
		t.Fatalf("missing endpoint capabilities = %+v", got)
	}
	target := NewProtocolTarget("cdp", ControlEndpoint{Port: 1})
	for _, rawURL := range []string{"", "file:///tmp/page", "javascript:alert(1)", "https:///path", "http://user:password@example.test/"} {
		if err := target.Navigate(context.Background(), rawURL); err == nil {
			t.Errorf("Navigate accepted %q", rawURL)
		}
	}
	if err := target.Navigate(context.Background(), "https://example.test/path?q=1"); err == nil {
		t.Fatal("valid URL reached a nonexistent endpoint without an error")
	}
}

func TestProtocolKeyMapping(t *testing.T) {
	key, err := parseProtocolKey("ctrl+l")
	if err != nil || key.key != "l" || key.code != "KeyL" || key.virtualKey != 76 || key.modifiers != 2 {
		t.Fatalf("ctrl+l key = %+v, %v", key, err)
	}
	key, err = parseProtocolKey("shift+a")
	if err != nil || key.key != "A" || key.text != "A" || key.unmodifiedText != "a" || key.modifiers != 8 || len(key.bidiModifiers) != 1 {
		t.Fatalf("shift+a key = %+v, %v", key, err)
	}
	key, err = parseProtocolKey("Enter")
	if err != nil || key.bidiKey != "\uE007" || key.virtualKey != 13 {
		t.Fatalf("Enter key = %+v, %v", key, err)
	}
}

func TestProtocolTargetCDPLargeFramesAndRequestMapping(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 100<<10)...)
	for index := 8; index < len(png); index++ {
		png[index] = byte(index)
	}
	encodedPNG := base64.StdEncoding.EncodeToString(png)
	requests := make(chan protocolTestRequest, 64)
	server := startProtocolTestWebSocket(t, func(request protocolTestRequest) json.RawMessage {
		requests <- request
		switch request.Method {
		case "Target.getTargets":
			return json.RawMessage(`{"targetInfos":[{"targetId":"page-1","type":"page","url":"https://example.test/"}]}`)
		case "Target.attachToTarget":
			return json.RawMessage(`{"sessionId":"session-1"}`)
		case "Page.captureScreenshot":
			return mustTestJSON(struct {
				Data string `json:"data"`
			}{Data: encodedPNG})
		case "Runtime.evaluate":
			return json.RawMessage(`{"result":{"type":"boolean","value":true}}`)
		default:
			return json.RawMessage(`{}`)
		}
	})
	defer server.Close()
	target := NewProtocolTarget("cdp", testControlEndpoint(t, server, "/devtools/browser/mock"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	screenshot, err := target.Screenshot(ctx)
	if err != nil || len(screenshot) != len(png) || string(screenshot[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("Screenshot length=%d error=%v", len(screenshot), err)
	}
	largeText := strings.Repeat("typed-value-", 7000)
	if err := target.TypeText(ctx, largeText); err != nil {
		t.Fatal(err)
	}
	if err := target.Navigate(ctx, "https://example.test/path?q=one"); err != nil {
		t.Fatal(err)
	}
	if err := target.PressKey(ctx, "ctrl+l"); err != nil {
		t.Fatal(err)
	}
	if err := target.Click(ctx, 12, 24, "3"); err != nil {
		t.Fatal(err)
	}
	if err := target.Scroll(ctx, 10, 20, -5, 80); err != nil {
		t.Fatal(err)
	}

	methods := make(map[string]int)
	var keyEvent, clickDown, wheel, textEvent protocolTestRequest
	for len(requests) > 0 {
		request := <-requests
		methods[request.Method]++
		var params struct {
			Text       string `json:"text"`
			Type       string `json:"type"`
			URL        string `json:"url"`
			Button     string `json:"button"`
			DeltaX     int    `json:"deltaX"`
			DeltaY     int    `json:"deltaY"`
			Key        string `json:"key"`
			Code       string `json:"code"`
			Modifiers  int    `json:"modifiers"`
			ClickCount int    `json:"clickCount"`
		}
		if err := json.Unmarshal(request.Params, &params); err != nil {
			t.Fatal(err)
		}
		if request.Method == "Input.insertText" {
			textEvent = request
			if len(params.Text) != len(largeText) {
				t.Fatalf("large text length = %d", len(params.Text))
			}
		}
		if request.Method == "Page.navigate" && params.URL != "https://example.test/path?q=one" {
			t.Errorf("Page.navigate URL = %q", params.URL)
		}
		if request.Method == "Input.dispatchKeyEvent" && params.Type == "keyDown" {
			keyEvent = request
			if params.Key != "l" || params.Code != "KeyL" || params.Modifiers != 2 {
				t.Errorf("ctrl+l mapping = %+v", params)
			}
		}
		if request.Method == "Input.dispatchMouseEvent" && params.Type == "mousePressed" {
			clickDown = request
			if params.Button != "right" || params.ClickCount != 1 {
				t.Errorf("mouse click mapping = %+v", params)
			}
		}
		if request.Method == "Input.dispatchMouseEvent" && params.Type == "mouseWheel" {
			wheel = request
			if params.DeltaX != -5 || params.DeltaY != 80 {
				t.Errorf("wheel mapping = %+v", params)
			}
		}
	}
	for _, method := range []string{"Target.getTargets", "Target.attachToTarget", "Page.captureScreenshot", "Input.insertText", "Page.enable", "Page.navigate", "Runtime.evaluate", "Input.dispatchKeyEvent", "Input.dispatchMouseEvent"} {
		if methods[method] == 0 {
			t.Errorf("request method %q was not sent", method)
		}
	}
	if len(textEvent.Method) == 0 || len(keyEvent.Method) == 0 || len(clickDown.Method) == 0 || len(wheel.Method) == 0 {
		t.Fatal("expected request mappings were not observed")
	}
}

func TestProtocolTargetBiDiRequestMapping(t *testing.T) {
	requests := make(chan protocolTestRequest, 16)
	server := startProtocolTestWebSocket(t, func(request protocolTestRequest) json.RawMessage {
		requests <- request
		switch request.Method {
		case "browsingContext.getTree":
			return json.RawMessage(`{"contexts":[{"context":"ctx-1","parent":null,"url":"https://example.test/"}]}`)
		case "script.evaluate":
			return json.RawMessage(`{"type":"success","result":{"type":"boolean","value":false}}`)
		default:
			return json.RawMessage(`{}`)
		}
	})
	defer server.Close()
	target := NewProtocolTarget("bidi", testControlEndpoint(t, server, "/session"))
	if err := target.Click(context.Background(), 30, 40, "middle"); err != nil {
		t.Fatal(err)
	}
	if err := target.Navigate(context.Background(), "https://example.test/next"); err != nil {
		t.Fatal(err)
	}
	if err := target.PressKey(context.Background(), "ctrl+l"); err != nil {
		t.Fatal(err)
	}
	if err := target.Scroll(context.Background(), 1, 2, 3, 4); err != nil {
		t.Fatal(err)
	}
	methods := make(map[string]bool)
	for len(requests) > 0 {
		request := <-requests
		methods[request.Method] = true
		var params struct {
			Context string `json:"context"`
			URL     string `json:"url"`
			Wait    string `json:"wait"`
			Actions []struct {
				Type    string `json:"type"`
				Actions []struct {
					Type   string `json:"type"`
					Button int    `json:"button"`
					Value  string `json:"value"`
					DeltaX int    `json:"deltaX"`
					DeltaY int    `json:"deltaY"`
				} `json:"actions"`
			} `json:"actions"`
		}
		if err := json.Unmarshal(request.Params, &params); err != nil {
			t.Fatal(err)
		}
		if request.Method == "input.performActions" && params.Context != "ctx-1" {
			t.Errorf("input action context = %q", params.Context)
		}
		if request.Method == "browsingContext.navigate" && (params.URL != "https://example.test/next" || params.Wait != "complete") {
			t.Errorf("BiDi navigation = %+v", params)
		}
		if request.Method == "input.performActions" && len(params.Actions) > 0 {
			for _, action := range params.Actions[0].Actions {
				if action.Type == "pointerDown" && action.Button != 1 {
					t.Errorf("middle mouse button = %+v", action)
				}
				if action.Type == "scroll" && (action.DeltaX != 3 || action.DeltaY != 4) {
					t.Errorf("wheel scroll mapping = %+v", action)
				}
			}
		}
	}
	for _, method := range []string{"session.new", "browsingContext.getTree", "input.performActions", "session.end"} {
		if !methods[method] {
			t.Errorf("BiDi method %q was not sent", method)
		}
	}
}

func TestManagerProtocolGracefulStopAndFallback(t *testing.T) {
	t.Run("protocol close", func(t *testing.T) {
		stopped := make(chan struct{})
		server := startProtocolTestWebSocket(t, func(request protocolTestRequest) json.RawMessage {
			if request.Method == "Browser.close" {
				close(stopped)
			}
			return json.RawMessage(`{}`)
		})
		defer server.Close()
		endpoint := testControlEndpoint(t, server, "/devtools/browser/mock")
		entry := &runningInstance{controlProtocol: "cdp", controlEndpoint: &endpoint, exited: make(chan struct{}), handle: &protocolStopTestHandle{}}
		manager := &Manager{running: map[string]*runningInstance{"browser": entry}}
		go func() {
			<-stopped
			close(entry.exited)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := manager.gracefulStopEntry(ctx, "browser", entry); err != nil {
			t.Fatal(err)
		}
		if entry.handle.(*protocolStopTestHandle).calls != 0 {
			t.Fatal("process fallback ran after protocol close")
		}
	})

	t.Run("fallback", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := listener.Addr().(*net.TCPAddr)
		listener.Close()
		fallback := &protocolStopTestHandle{}
		entry := &runningInstance{controlProtocol: "cdp", controlEndpoint: &ControlEndpoint{Host: "127.0.0.1", Port: address.Port, Path: "/devtools/browser/missing"}, exited: make(chan struct{}), handle: fallback}
		manager := &Manager{running: map[string]*runningInstance{"browser": entry}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := manager.gracefulStopEntry(ctx, "browser", entry); err != nil {
			t.Fatal(err)
		}
		if fallback.calls != 1 {
			t.Fatalf("fallback calls = %d", fallback.calls)
		}
	})
}

type protocolStopTestHandle struct{ calls int }

func (*protocolStopTestHandle) ID() string                   { return "browser" }
func (*protocolStopTestHandle) DisplaySocketPath() string    { return "" }
func (*protocolStopTestHandle) DisplayEnv() string           { return "" }
func (*protocolStopTestHandle) AutomationSocketPath() string { return "" }
func (handle *protocolStopTestHandle) RequestGracefulStop(context.Context) error {
	handle.calls++
	return nil
}
func (*protocolStopTestHandle) WaitExit() <-chan ExitEvent { return make(chan ExitEvent) }

func TestProtocolTargetRealDualKernel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("preinstalled browser executables are Linux builds")
	}
	for _, test := range []struct {
		engine   string
		protocol string
		root     string
		plugin   engines.AutomationPlugin
		endpoint string
	}{
		{engine: "chromix", protocol: "cdp", root: "/opt/bp-v3/engines/chromix-157.0.8103.78", plugin: engines.ChromixPlugin{}, endpoint: "DevToolsActivePort"},
		{engine: "camoufox", protocol: "bidi", root: "/opt/bp-v3/engines/camoufox-159.0-beta.43", plugin: engines.CamoufoxPlugin{}, endpoint: "WebDriverBiDiServer.json"},
	} {
		t.Run(test.engine, func(t *testing.T) {
			if _, err := os.Stat(filepath.Join(test.root, engines.EntryBinaryRelForOS(test.engine, "linux"))); err != nil {
				t.Skipf("preinstalled %s binary is unavailable: %v", test.engine, err)
			}
			testRealProtocolKernel(t, test.engine, test.protocol, test.root, test.plugin, test.endpoint)
		})
	}
}

func testRealProtocolKernel(t *testing.T, engine, protocol, installedRoot string, plugin engines.AutomationPlugin, endpointFile string) {
	t.Helper()
	pageServer := startProtocolPageServer(t)
	proxy := startProtocolSOCKSProxy(t)
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	enginePath := filepath.Join(engineRoot, engine)
	if err := os.MkdirAll(engineRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(installedRoot, enginePath); err != nil {
		t.Fatal(err)
	}
	profileDir := filepath.Join(root, "profile")
	userDataDir := filepath.Join(profileDir, "engine-data")
	runtimeDir := filepath.Join(root, "runtime")
	controlDir := filepath.Join(root, "control")
	for _, dir := range []string{profileDir, userDataDir, runtimeDir, controlDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	region := fptemplates.BuiltinRegions()[0]
	display := fptemplates.BuiltinDisplays()[0]
	launch, err := plugin.BuildLaunchSpec(engines.LaunchInput{
		Seed: 75319, Region: region, Display: display, OSPersona: "linux", TargetOS: "linux",
		ProxyAddr: proxy.Addr().String(), UserDataDir: userDataDir, Headless: true, ControlProtocol: protocol,
		StartURL: pageServer.server.URL + "/page",
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewNativeBackend(NativeBackendConfig{EngineRoot: engineRoot})
	if err != nil {
		t.Fatal(err)
	}
	process, err := backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "protocol-" + engine, RuntimeDir: runtimeDir, ProfileDir: profileDir, ControlDir: controlDir,
		EngineRoot: engineRoot, Engine: engine, DisplayDriver: "headless", Launch: launch, Ephemeral: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	handle := process.(*nativeHandle)
	closed := false
	t.Cleanup(func() {
		if !closed {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = handle.RequestGracefulStop(ctx)
			cancel()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	endpoint := waitProtocolTestEndpoint(t, ctx, filepath.Join(userDataDir, endpointFile), protocol, handle)
	target := NewProtocolTarget(protocol, endpoint)
	if err := target.Navigate(ctx, pageServer.server.URL+"/page"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	webdriver, err := protocolEvaluateBool(ctx, target, "navigator.webdriver")
	if err != nil || webdriver {
		t.Fatalf("navigator.webdriver = %t, error=%v", webdriver, err)
	}
	screenshot, err := target.Screenshot(ctx)
	if err != nil || len(screenshot) < 8 || string(screenshot[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("Screenshot PNG magic=%q length=%d error=%v", screenshot[:min(len(screenshot), 8)], len(screenshot), err)
	}
	if err := target.Click(ctx, 30, 30, "left"); err != nil {
		t.Fatalf("Click: %v", err)
	}
	clicked, err := protocolEvaluateBool(ctx, target, "document.body.dataset.clicked === 'yes'")
	if err != nil || !clicked {
		t.Fatalf("click did not update DOM: %t, %v", clicked, err)
	}
	if err := target.Move(ctx, 300, 200); err != nil {
		t.Fatalf("Move: %v", err)
	}
	if err := target.Click(ctx, 40, 130, "left"); err != nil {
		t.Fatalf("focus input: %v", err)
	}
	if err := target.TypeText(ctx, "typed-through-protocol"); err != nil {
		t.Fatalf("TypeText: %v", err)
	}
	if err := target.PressKey(ctx, "Enter"); err != nil {
		t.Fatalf("PressKey: %v", err)
	}
	textValue, err := protocolEvaluateString(ctx, target, "document.querySelector('#entry').value")
	if err != nil || textValue != "typed-through-protocol" {
		t.Fatalf("typed input = %q, %v", textValue, err)
	}
	entered, err := protocolEvaluateBool(ctx, target, "document.body.dataset.entered === 'yes'")
	if err != nil || !entered {
		t.Fatalf("Enter key DOM effect = %t, %v", entered, err)
	}
	if err := target.evaluate(ctx, `document.querySelector('#entry').setSelectionRange(0,4)`, func(json.RawMessage) error { return nil }); err != nil {
		t.Fatalf("select input text: %v", err)
	}
	selected, err := target.GetClipboard(ctx)
	if err != nil || selected != "type" {
		t.Fatalf("GetClipboard selection = %q, %v", selected, err)
	}
	if err := target.SetClipboard(ctx, "clip"); err != nil {
		t.Fatalf("SetClipboard: %v", err)
	}
	textValue, err = protocolEvaluateString(ctx, target, "document.querySelector('#entry').value")
	if err != nil || textValue != "clipd-through-protocol" {
		t.Fatalf("clipboard replacement = %q, %v", textValue, err)
	}
	if err := target.Drag(ctx, 10, 210, 120, 210, "left"); err != nil {
		t.Fatalf("Drag: %v", err)
	}
	dragged, err := protocolEvaluateBool(ctx, target, "document.body.dataset.dragged === 'yes'")
	if err != nil || !dragged {
		t.Fatalf("drag did not update DOM: %t, %v", dragged, err)
	}
	if err := target.Scroll(ctx, 100, 150, 0, 500); err != nil {
		t.Fatalf("Scroll: %v", err)
	}
	if err := target.WaitStable(ctx); err != nil {
		t.Fatalf("WaitStable: %v", err)
	}
	scrollY, err := protocolEvaluateBool(ctx, target, "scrollY > 0")
	if err != nil || !scrollY {
		t.Fatalf("scroll did not move page: %t, %v", scrollY, err)
	}
	foregroundURL, err := protocolEvaluateString(ctx, target, "location.href")
	if err != nil {
		t.Fatal(err)
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 8*time.Second)
	defer probeCancel()
	observed, err := target.ProbeURLInBackground(probeCtx, pageServer.server.URL+"/probe", func(waitCtx context.Context) (*FP5Observed, error) {
		select {
		case observation := <-pageServer.observations:
			return observation, nil
		case <-waitCtx.Done():
			return nil, waitCtx.Err()
		}
	})
	if err != nil {
		browserLog, _ := os.ReadFile(filepath.Join(runtimeDir, "browser.log"))
		t.Fatalf("background FP5 probe: %v; browser log: %s", err, browserLog)
	}
	if observed.UserAgent == "" || observed.Platform == "" || observed.Language == "" || observed.Timezone == "" || observed.Webdriver {
		t.Fatalf("incomplete FP5 observation: %+v", observed)
	}
	report := EvaluateFP5("browser", engine, "test", FingerprintConfig{Region: region, Display: display, OSPersona: "linux"}, observed, time.Now().Unix())
	if report.ObservedCount == 0 || report.Rows[0].Actual == "" {
		t.Fatalf("EvaluateFP5 did not consume observation: %+v", report)
	}
	actualURL, err := protocolEvaluateString(ctx, target, "location.href")
	if err != nil || actualURL != foregroundURL {
		t.Fatalf("foreground URL changed from %q to %q: %v", foregroundURL, actualURL, err)
	}
	if count, err := protocolPageCount(ctx, target); err != nil || count != 1 {
		t.Fatalf("background tab cleanup page count=%d error=%v", count, err)
	}
	pid := handle.ProcessPID()
	if err := target.CloseBrowser(ctx); err != nil {
		t.Fatalf("CloseBrowser: %v", err)
	}
	select {
	case <-handle.done:
		closed = true
	case <-time.After(12 * time.Second):
		t.Fatal("browser did not exit after CloseBrowser")
	}
	if processPresentOnLinux(pid) {
		t.Fatalf("browser process %d remains after CloseBrowser", pid)
	}
}

type protocolTestPageServer struct {
	server       *httptest.Server
	observations chan *FP5Observed
}

func startProtocolPageServer(t *testing.T) *protocolTestPageServer {
	t.Helper()
	result := &protocolTestPageServer{observations: make(chan *FP5Observed, 2)}
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><style>body{height:3000px;margin:0}button,input,#drag{position:absolute;left:0}button{top:0;width:180px;height:90px}input{top:110px;width:240px;height:40px}#drag{top:200px;width:180px;height:60px;background:#ddd}</style><button id="trigger" onclick="document.body.dataset.clicked='yes'">Click</button><input id="entry" onkeydown="if(event.key==='Enter')document.body.dataset.entered='yes'"><div id="drag" onmousedown="document.body.dataset.dragged='yes'">Drag</div><script>document.addEventListener('wheel',()=>{document.body.dataset.scrolled='yes'},{once:true})</script>`)
	})
	mux.HandleFunc("/probe", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><script>(()=>{const n=navigator,s=screen;const d={user_agent:n.userAgent,platform:n.platform,language:n.language,languages:Array.from(n.languages),timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,hardware_concurrency:n.hardwareConcurrency||0,device_memory:n.deviceMemory||0,screen_width:s.width,screen_height:s.height,avail_width:s.availWidth,avail_height:s.availHeight,inner_width:innerWidth,inner_height:innerHeight,device_pixel_ratio:devicePixelRatio,webdriver:n.webdriver};fetch('/observe',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)})})()</script>`)
	})
	mux.HandleFunc("/observe", func(w http.ResponseWriter, r *http.Request) {
		var observed FP5Observed
		if err := json.NewDecoder(r.Body).Decode(&observed); err != nil {
			http.Error(w, "invalid observation", http.StatusBadRequest)
			return
		}
		select {
		case result.observations <- &observed:
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	})
	result.server = httptest.NewServer(mux)
	t.Cleanup(result.server.Close)
	return result
}

func startProtocolSOCKSProxy(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go handleProtocolSOCKSConnection(connection)
		}
	}()
	return listener
}

func handleProtocolSOCKSConnection(client net.Conn) {
	defer client.Close()
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [4]byte
	if _, err := io.ReadFull(client, request[:]); err != nil {
		return
	}
	host := ""
	switch request[3] {
	case 1:
		address := make([]byte, 4)
		if _, err := io.ReadFull(client, address); err != nil {
			return
		}
		host = net.IP(address).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(client, length[:]); err != nil {
			return
		}
		address := make([]byte, int(length[0]))
		if _, err := io.ReadFull(client, address); err != nil {
			return
		}
		host = string(address)
	default:
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(client, portBytes[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	remote, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 2*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	finished := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, client); finished <- struct{}{} }()
	go func() { _, _ = io.Copy(client, remote); finished <- struct{}{} }()
	<-finished
}

func protocolEvaluateBool(ctx context.Context, target *ProtocolTarget, expression string) (bool, error) {
	var value bool
	err := target.evaluate(ctx, expression, func(raw json.RawMessage) error { return json.Unmarshal(raw, &value) })
	return value, err
}

func protocolEvaluateString(ctx context.Context, target *ProtocolTarget, expression string) (string, error) {
	var value string
	err := target.evaluate(ctx, expression, func(raw json.RawMessage) error { return json.Unmarshal(raw, &value) })
	return value, err
}

func protocolPageCount(ctx context.Context, target *ProtocolTarget) (int, error) {
	count := 0
	if target.protocol == "cdp" {
		err := target.withCDPBrowser(ctx, func(session *cdpSession) error {
			result, err := session.browserCommand(ctx, "Target.getTargets", struct{}{})
			if err != nil {
				return err
			}
			var response struct {
				TargetInfos []struct {
					Type string `json:"type"`
				} `json:"targetInfos"`
			}
			if err := json.Unmarshal(result, &response); err != nil {
				return err
			}
			for _, item := range response.TargetInfos {
				if item.Type == "page" {
					count++
				}
			}
			return nil
		})
		return count, err
	}
	err := target.withBiDi(ctx, func(session *bidiSession, _ string) error {
		result, err := session.command(ctx, "browsingContext.getTree", struct{}{})
		if err != nil {
			return err
		}
		var tree struct {
			Contexts []struct {
				Parent string `json:"parent"`
			} `json:"contexts"`
		}
		if err := json.Unmarshal(result, &tree); err != nil {
			return err
		}
		for _, item := range tree.Contexts {
			if item.Parent == "" {
				count++
			}
		}
		return nil
	})
	return count, err
}

func waitProtocolTestEndpoint(t *testing.T, ctx context.Context, endpointPath, protocol string, handle *nativeHandle) ControlEndpoint {
	t.Helper()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		encoded, err := os.ReadFile(endpointPath)
		if err == nil {
			endpoint, parseErr := ParseControlEndpoint(protocol, encoded)
			if parseErr == nil {
				return endpoint
			}
		}
		select {
		case <-handle.done:
			if event := <-handle.events; event.Err != nil {
				t.Fatalf("browser exited before endpoint ready: %v", event.Err)
			}
			t.Fatal("browser exited before endpoint became ready")
		case <-ctx.Done():
			t.Fatalf("browser control endpoint not ready: %v", ctx.Err())
		case <-ticker.C:
		}
	}
}

func testControlEndpoint(t *testing.T, server *httptest.Server, path string) ControlEndpoint {
	t.Helper()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return ControlEndpoint{Host: "127.0.0.1", Port: port, Path: path}
}

func startProtocolTestWebSocket(t *testing.T, respond func(protocolTestRequest) json.RawMessage) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "upgrade unavailable", http.StatusInternalServerError)
			return
		}
		connection, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		accept := sha1.Sum([]byte(key + webSocketGUID))
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
		if rw.Flush() != nil {
			connection.Close()
			return
		}
		reader := rw.Reader
		for {
			_, payload, frameErr := readProtocolTestClientFrame(reader)
			if frameErr != nil {
				connection.Close()
				return
			}
			var request protocolTestRequest
			if err := json.Unmarshal(payload, &request); err != nil {
				connection.Close()
				return
			}
			if request.Method == "" {
				continue
			}
			result := respond(request)
			var reply []byte
			if request.Method == "session.new" || request.Method == "session.end" || strings.HasPrefix(request.Method, "browsingContext.") || strings.HasPrefix(request.Method, "input.") || strings.HasPrefix(request.Method, "storage.") || request.Method == "script.evaluate" || request.Method == "browser.close" {
				reply, _ = json.Marshal(struct {
					Type   string          `json:"type"`
					ID     uint64          `json:"id"`
					Result json.RawMessage `json:"result"`
				}{Type: "success", ID: request.ID, Result: result})
			}
			if request.Method != "session.new" && request.Method != "session.end" && !strings.HasPrefix(request.Method, "browsingContext.") && !strings.HasPrefix(request.Method, "input.") && !strings.HasPrefix(request.Method, "storage.") && request.Method != "script.evaluate" && request.Method != "browser.close" {
				reply, _ = json.Marshal(struct {
					ID     uint64          `json:"id"`
					Result json.RawMessage `json:"result"`
				}{ID: request.ID, Result: result})
			}
			if request.Method == "Page.captureScreenshot" && len(reply) > 64<<10 {
				if err := writeProtocolTestFrame(connection, 1, reply[:17], false); err != nil {
					connection.Close()
					return
				}
				if err := writeProtocolTestFrame(connection, webSocketPing, []byte("large-frame"), true); err != nil {
					connection.Close()
					return
				}
				opcode, pong, err := readProtocolTestClientFrame(reader)
				if err != nil || opcode != webSocketPong || string(pong) != "large-frame" {
					connection.Close()
					return
				}
				if writeProtocolTestFrame(connection, webSocketContinue, reply[17:], true) != nil {
					connection.Close()
					return
				}
				continue
			}
			if writeProtocolTestFrame(connection, webSocketText, reply, true) != nil {
				connection.Close()
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func readProtocolTestClientFrame(reader *bufio.Reader) (byte, []byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	length := uint64(header[1] & 0x7f)
	if length == 126 {
		var extended [2]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(extended[:]))
	}
	if length == 127 {
		var extended [8]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(extended[:])
	}
	if header[1]&0x80 == 0 || length > maxProtocolFrame {
		return 0, nil, errors.New("invalid client websocket frame")
	}
	var mask [4]byte
	if _, err := io.ReadFull(reader, mask[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return 0, nil, err
	}
	for index := range payload {
		payload[index] ^= mask[index&3]
	}
	return header[0] & 0x0f, payload, nil
}

func writeProtocolTestFrame(writer io.Writer, opcode byte, payload []byte, final bool) error {
	header := []byte{opcode}
	if final {
		header[0] |= 0x80
	}
	switch {
	case len(payload) < 126:
		header = append(header, byte(len(payload)))
	case len(payload) <= 65535:
		header = append(header, 126, 0, 0)
		binary.BigEndian.PutUint16(header[len(header)-2:], uint16(len(payload)))
	default:
		header = append(header, 127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(header[len(header)-8:], uint64(len(payload)))
	}
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func processPresentOnLinux(pid int) bool {
	if runtime.GOOS != "linux" || pid < 1 {
		return false
	}
	path := filepath.Join("/proc", strconv.Itoa(pid), "stat")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		encoded, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		if err == nil {
			fields := strings.Fields(string(encoded)[strings.LastIndex(string(encoded), ")")+2:])
			if len(fields) > 0 && fields[0] == "Z" {
				return false
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}

func mustTestJSON(value interface{}) json.RawMessage {
	encoded, _ := json.Marshal(value)
	return encoded
}
