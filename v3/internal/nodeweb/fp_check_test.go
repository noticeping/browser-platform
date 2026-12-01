package nodeweb

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/mcpserver"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

type probeTestTarget struct {
	observed              noderuntime.FP5Observed
	probeUserAgent        string
	probeAcceptLanguage   string
	observeUserAgent      string
	observeAcceptLanguage string
	probeHTTPClient       *http.Client
	opened                bool
	closed                bool
}

func (target *probeTestTarget) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{VisualInput: true}
}

func (*probeTestTarget) Screenshot(context.Context) ([]byte, error)             { return nil, nil }
func (*probeTestTarget) Click(context.Context, int, int, string) error          { return nil }
func (*probeTestTarget) Move(context.Context, int, int) error                   { return nil }
func (*probeTestTarget) Drag(context.Context, int, int, int, int, string) error { return nil }
func (*probeTestTarget) TypeText(context.Context, string) error                 { return nil }
func (*probeTestTarget) Scroll(context.Context, int, int, int, int) error       { return nil }
func (*probeTestTarget) SetClipboard(context.Context, string) error             { return nil }
func (*probeTestTarget) GetClipboard(context.Context) (string, error)           { return "", nil }
func (*probeTestTarget) WaitStable(context.Context) error                       { return nil }

func (target *probeTestTarget) PressKey(_ context.Context, key string) error {
	if key == "ctrl+t" {
		target.opened = true
	}
	if key == "ctrl+w" {
		target.closed = true
	}
	return nil
}

func (target *probeTestTarget) Navigate(ctx context.Context, rawURL string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	if target.probeUserAgent != "" {
		request.Header.Set("User-Agent", target.probeUserAgent)
	}
	if target.probeAcceptLanguage != "" {
		request.Header.Set("Accept-Language", target.probeAcceptLanguage)
	}
	client := target.probeHTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	page, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(page), "device_pixel_ratio") {
		return io.ErrUnexpectedEOF
	}
	endpoint, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	endpoint.Path = "/observe"
	encoded, err := json.Marshal(target.observed)
	if err != nil {
		return err
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(string(encoded)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if target.observeUserAgent != "" {
		request.Header.Set("User-Agent", target.observeUserAgent)
	}
	if target.observeAcceptLanguage != "" {
		request.Header.Set("Accept-Language", target.observeAcceptLanguage)
	}
	response, err = client.Do(request)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestRunDockerFingerprintProbeUsesWorkerBridgeAndCleansProbeFiles(t *testing.T) {
	dir := shortFingerprintProbeDir(t)
	displayDir := filepath.Join(dir, "display")
	controlDir := filepath.Join(dir, "control")
	if err := os.MkdirAll(displayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(controlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	automationPath := filepath.Join(displayDir, "automation.sock")
	browser := &probeTestTarget{observed: noderuntime.FP5Observed{UserAgent: "camoufox-probe", Platform: "Linux x86_64"},
		probeUserAgent: "camoufox-probe", probeAcceptLanguage: "en-US,en;q=0.9"}
	server, err := noderuntime.NewAutomationServer(automationPath, browser, filepath.Join(displayDir, "fp5-probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	observed, err := runDockerFingerprintProbe(context.Background(), noderuntime.NewSocketTarget(automationPath), displayDir, controlDir)
	if err != nil {
		t.Fatal(err)
	}
	if observed.UserAgent != "camoufox-probe" || observed.HTTPUserAgent != "camoufox-probe" ||
		observed.HTTPAcceptLanguage != "en-US,en;q=0.9" || !browser.opened || !browser.closed {
		t.Fatalf("worker-bridge fingerprint result = %#v, opened=%v closed=%v", observed, browser.opened, browser.closed)
	}
	assertFingerprintProbeFilesRemoved(t, displayDir, controlDir)
}

func TestRunDockerFingerprintProbeRoutesChromixThroughLocalRelayUnixSocket(t *testing.T) {
	dir := shortFingerprintProbeDir(t)
	displayDir := filepath.Join(dir, "display")
	controlDir := filepath.Join(dir, "control")
	if err := os.MkdirAll(displayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(controlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	relay, err := localrelay.New(localrelay.Config{ListenAddr: "127.0.0.1:0", Mode: localrelay.ModeDirect})
	if err != nil {
		t.Fatal(err)
	}
	relay.SetRound(1, true, "fp5-probe", "")
	relay.SetLoopbackUnixBypassResolver(func(target string) string {
		address, err := os.ReadFile(filepath.Join(controlDir, "fp5-probe.addr"))
		if err != nil || strings.TrimSpace(string(address)) != target {
			return ""
		}
		socketPath := filepath.Join(controlDir, "fp5-probe.sock")
		if _, err := os.Stat(socketPath); err != nil {
			return ""
		}
		return socketPath
	})
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	browser := &probeTestTarget{observed: noderuntime.FP5Observed{UserAgent: "chromix-probe", Platform: "Linux x86_64"},
		probeUserAgent: "chromix-probe", probeAcceptLanguage: "fr-FR,fr;q=0.9",
		probeHTTPClient: socksProbeHTTPClient(relay.Addr().String())}
	automationPath := filepath.Join(displayDir, "automation.sock")
	server, err := noderuntime.NewAutomationServer(automationPath, browser, filepath.Join(displayDir, "fp5-probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	observed, err := runDockerFingerprintProbe(context.Background(), noderuntime.NewSocketTarget(automationPath), displayDir, controlDir)
	if err != nil {
		t.Fatal(err)
	}
	if observed.UserAgent != "chromix-probe" || observed.HTTPUserAgent != "chromix-probe" ||
		observed.HTTPAcceptLanguage != "fr-FR,fr;q=0.9" || !browser.opened || !browser.closed {
		t.Fatalf("localrelay fingerprint result = %#v, opened=%v closed=%v", observed, browser.opened, browser.closed)
	}
	assertFingerprintProbeFilesRemoved(t, displayDir, controlDir)
}

func shortFingerprintProbeDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func assertFingerprintProbeFilesRemoved(t *testing.T, displayDir, controlDir string) {
	t.Helper()
	for _, path := range []string{filepath.Join(displayDir, "fp5-probe.sock"), filepath.Join(controlDir, "fp5-probe.sock"), filepath.Join(controlDir, "fp5-probe.addr")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("temporary probe path remains: %s, %v", path, err)
		}
	}
}

func socksProbeHTTPClient(relayAddr string) *http.Client {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", relayAddr)
		if err != nil {
			return nil, err
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = connection.SetDeadline(deadline)
		}
		if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
			connection.Close()
			return nil, err
		}
		var greeting [2]byte
		if _, err := io.ReadFull(connection, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
			connection.Close()
			return nil, errors.New("localrelay SOCKS greeting failed")
		}
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			connection.Close()
			return nil, err
		}
		address := net.ParseIP(host).To4()
		port, err := strconv.Atoi(portText)
		if err != nil || address == nil {
			connection.Close()
			return nil, errors.New("probe bridge address must be IPv4")
		}
		request := []byte{5, 1, 0, 1}
		request = append(request, address...)
		request = binary.BigEndian.AppendUint16(request, uint16(port))
		if _, err := connection.Write(request); err != nil {
			connection.Close()
			return nil, err
		}
		var reply [10]byte
		if _, err := io.ReadFull(connection, reply[:]); err != nil || reply[1] != 0 {
			connection.Close()
			return nil, errors.New("localrelay SOCKS CONNECT failed")
		}
		_ = connection.SetDeadline(time.Time{})
		return connection, nil
	}}
	return &http.Client{Transport: transport}
}

func TestRunFingerprintProbeUsesLoopbackAndClosesProbeTab(t *testing.T) {
	target := &probeTestTarget{observed: noderuntime.FP5Observed{UserAgent: "probe-agent", Platform: "Linux x86_64"},
		probeUserAgent: "probe-agent", probeAcceptLanguage: "en-US,en;q=0.9"}
	bypassed := ""
	observed, err := runFingerprintProbe(context.Background(), target, func(addr string) {
		if addr != "" {
			bypassed = addr
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if observed.UserAgent != "probe-agent" || observed.Platform != "Linux x86_64" || observed.HTTPUserAgent != "probe-agent" ||
		observed.HTTPAcceptLanguage != "en-US,en;q=0.9" || !target.opened || !target.closed || bypassed == "" {
		t.Fatalf("probe result/tab state = %#v, opened=%v closed=%v bypassed=%q", observed, target.opened, target.closed, bypassed)
	}
}

func TestRunFingerprintProbeFallsBackToObserveHeaders(t *testing.T) {
	target := &probeTestTarget{observed: noderuntime.FP5Observed{UserAgent: "probe-agent", Platform: "Linux x86_64"},
		observeAcceptLanguage: "fr-FR,fr;q=0.9"}
	observed, err := runFingerprintProbe(context.Background(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if observed.HTTPAcceptLanguage != "fr-FR,fr;q=0.9" {
		t.Fatalf("Accept-Language fallback = %q", observed.HTTPAcceptLanguage)
	}
}

func TestFingerprintCheckEndpointCachesDeterministicReport(t *testing.T) {
	node := startTestNode(t)
	if err := node.store.CreateBrowser("browser-fp5", 1); err != nil {
		t.Fatal(err)
	}
	expected := noderuntime.FingerprintConfig{OSPersona: "linux", Persona: fptemplates.Persona{HWConcurrency: 8, DeviceMemory: 8, StorageQuotaMB: 1024}, Region: fptemplates.BuiltinRegions()[0],
		Display: fptemplates.BuiltinDisplays()[0]}
	fingerprint, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.UpdateBrowserConfig("browser-fp5", func(config *sqlstore.BrowserConfig) error {
		config.Engine, config.EngineVersion, config.FingerprintJSON = "chromix", "157.0", string(fingerprint)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	observed := noderuntime.FP5Observed{UserAgent: "probe-agent", HTTPUserAgent: "probe-agent", HTTPAcceptLanguage: "en-US,en;q=0.9",
		Platform: "Linux x86_64", Language: "en-US", Languages: []string{"en-US", "en"}, IntlLocale: "en-US",
		Timezone: "America/New_York", ScreenWidth: 1280, ScreenHeight: 720, AvailWidth: 1280, AvailHeight: 720,
		InnerWidth: 1280, InnerHeight: 720, DevicePixelRatio: 1, HardwareConcurrency: 8, DeviceMemory: 8,
		WebGLRenderer: "Test Vendor / Test Renderer", CanvasHash: "a1b2c3d4", WebRTCLeak: "none", StorageQuotaMB: 1024}
	body, _ := json.Marshal(struct {
		Observed *noderuntime.FP5Observed `json:"observed"`
	}{Observed: &observed})
	request := httptest.NewRequest(http.MethodPost, "/_center/browsers/browser-fp5/fingerprint-check", strings.NewReader(string(body)))
	recorder := httptest.NewRecorder()
	node.centerFingerprintCheck(recorder, request, "browser-fp5")
	if recorder.Code != http.StatusOK {
		t.Fatalf("fingerprint check returned %d: %s", recorder.Code, recorder.Body.String())
	}
	var report noderuntime.FP5Report
	if err := json.Unmarshal(recorder.Body.Bytes(), &report); err != nil || report.BrowserID != "browser-fp5" {
		t.Fatalf("fingerprint report = %#v, %v", report, err)
	}
	if len(report.Rows) != 22 || report.Level != "pass" || report.MatchedCount != 22 || report.PendingCount != 0 || report.MismatchCount != 0 {
		t.Fatalf("expanded fingerprint report = %#v", report)
	}
	getRecorder := httptest.NewRecorder()
	node.centerFingerprintCheck(getRecorder, httptest.NewRequest(http.MethodGet, "/_center/browsers/browser-fp5/fingerprint-check", nil), "browser-fp5")
	if getRecorder.Code != http.StatusOK || !strings.Contains(getRecorder.Body.String(), `"fingerprint_config"`) ||
		!strings.Contains(getRecorder.Body.String(), `"browser_id":"browser-fp5"`) {
		t.Fatalf("cached fingerprint GET = %d: %s", getRecorder.Code, getRecorder.Body.String())
	}
}
