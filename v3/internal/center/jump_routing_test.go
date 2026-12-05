package center

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

	"browser-platform/v3/internal/localrelay"
)

func TestProxyJumpEndToEndProbeRoutingGrantSelfHealAndRevocation(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", executable)
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")

	// Real echo server behind a real upstream HTTP CONNECT proxy.
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		for {
			conn, acceptErr := targetListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	upstreamProxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamProxyListener.Close()
	go func() {
		for {
			conn, acceptErr := upstreamProxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				reader := bufio.NewReader(client)
				req, readErr := http.ReadRequest(reader)
				if readErr != nil || req.Method != http.MethodConnect {
					return
				}
				expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("upuser:uppass"))
				if req.Header.Get("Proxy-Authorization") != expectedAuth {
					_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				targetConn, dialErr := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if dialErr != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer targetConn.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(targetConn, reader)
				}()
				_, _ = io.Copy(client, targetConn)
				_ = targetConn.Close()
				_ = client.Close()
				<-done
			}(conn)
		}
	}()

	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{
		Dir:                filepath.Join(t.TempDir(), "center"),
		PanelOrigin:        panel.URL,
		AdminPassword:      "center-test-password",
		RecoveryPassphrase: "center proxy jump e2e passphrase",
	})
	if err != nil {
		panel.Close()
		t.Fatal(err)
	}
	panel.Config.Handler = service
	tlsConfig, err := service.NodeTLSConfig()
	if err != nil {
		service.Close()
		panel.Close()
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(service)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(func() {
		mtls.Close()
		panel.Close()
		if closeErr := service.Close(); closeErr != nil {
			t.Errorf("close center: %v", closeErr)
		}
	})

	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	slowEnroll := test.enroll(t, "node-slow", "")
	jumpEnroll := test.enroll(t, "node-jump", "")
	if err := service.RenameNode(slowEnroll.NodeID, "Slow Bero"); err != nil {
		t.Fatal(err)
	}
	if err := service.RenameNode(jumpEnroll.NodeID, "Fast Hostdzire"); err != nil {
		t.Fatal(err)
	}
	_, slowStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, slowEnroll, true)
	jumpNode, _, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, jumpEnroll, true)
	if !waitForNodeTunnels(t, service, slowEnroll.NodeID, jumpEnroll.NodeID) {
		t.Fatal("both nodes did not establish mTLS tunnels")
	}

	// Serve jumpNode over real HTTPS + HTTP/2 (matching --tls-listen) and trust its test cert via JumpCAPEM.
	jumpTLS := httptest.NewUnstartedServer(jumpNode)
	jumpTLS.EnableHTTP2 = true
	jumpTLS.StartTLS()
	defer jumpTLS.Close()
	service.cfg.JumpCAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jumpTLS.Certificate().Raw}))

	// Validation: reject AllowProxyJump on non-HTTPS manual or Caddy mode.
	if err := service.SaveNodeDirectSettings(jumpEnroll.NodeID, NodeDirectSettings{
		DirectMode: DirectModeManual, DirectOrigin: "http://127.0.0.1:17980", AllowProxyJump: true,
	}); err == nil {
		t.Fatal("accepted AllowProxyJump on plaintext HTTP origin")
	}
	if err := service.SaveNodeDirectSettings(jumpEnroll.NodeID, NodeDirectSettings{
		DirectMode: DirectModeManual, DirectOrigin: jumpTLS.URL, PreferDirect: true, AllowProxyJump: true,
	}); err != nil {
		t.Fatalf("save jump node settings failed: %v", err)
	}

	// Probe real TCP RTT from slow-node to jump-node.
	probedCount, err := service.RefreshJumpProbes(context.Background(), true)
	if err != nil || probedCount != 1 {
		t.Fatalf("RefreshJumpProbes = %d, %v", probedCount, err)
	}
	probes := service.loadNodeJumpProbes()
	linkProbe := probes[slowEnroll.NodeID][jumpEnroll.NodeID]
	if !linkProbe.OK || linkProbe.DialMs < 1 {
		t.Fatalf("slow->jump TCP probe = %+v", linkProbe)
	}

	// Create global proxy pointing to our real upstream proxy and seed slow/fast latency metrics.
	upHost, upPortText, err := net.SplitHostPort(upstreamProxyListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	upPort, _ := strconv.Atoi(upPortText)
	proxyID, err := service.SaveStructuredProxy(StructuredProxyInput{
		ID: "proxy-jump-e2e", Name: "renet-tw-e2e", Protocol: "http", Auth: "username_password", Host: upHost, Port: upPort,
		Username: "upuser", Password: "uppass", ExitIPMode: "fixed", RouteMode: ProxyRouteAuto, State: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := time.Now().Unix()
	metaMap, err := service.proxyMetadataMap()
	if err != nil {
		t.Fatal(err)
	}
	meta := metaMap[proxyID]
	meta.EndpointProbes = map[string]map[string]ProxyProbeResult{
		slowEnroll.NodeID: {
			DefaultProxyEndpointID: {OK: true, DialMs: 1280, LatencyMs: 1520, NodeID: slowEnroll.NodeID, NodeName: "Slow Bero", EndpointID: DefaultProxyEndpointID, ObservedAt: nowUnix},
		},
		jumpEnroll.NodeID: {
			DefaultProxyEndpointID: {OK: true, DialMs: 120, LatencyMs: 240, NodeID: jumpEnroll.NodeID, NodeName: "Fast Hostdzire", EndpointID: DefaultProxyEndpointID, ObservedAt: nowUnix},
		},
	}
	meta.NodeProbes = map[string]ProxyProbeResult{
		slowEnroll.NodeID: meta.EndpointProbes[slowEnroll.NodeID][DefaultProxyEndpointID],
		jumpEnroll.NodeID: meta.EndpointProbes[jumpEnroll.NodeID][DefaultProxyEndpointID],
	}
	metaMap[proxyID] = meta
	if err := service.saveProxyMetadataMap(metaMap); err != nil {
		t.Fatal(err)
	}

	// Create browser on slow-node bound to this global proxy.
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "browser-jump-e2e", OwnerNodeID: slowEnroll.NodeID, Name: "Jump E2E",
		Engine: "chromix", DisplayDriver: "selkies", RegionID: "region-us", DisplayID: "auto",
		GlobalProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	browserRec, err := service.store.GetBrowser("browser-jump-e2e")
	if err != nil {
		t.Fatal(err)
	}
	decision, hasGlobal := service.browserProxyRouteDecision(browserRec, slowEnroll.NodeID)
	if !hasGlobal || decision.Reason != "auto_jump" || decision.JumpNodeID != jumpEnroll.NodeID {
		t.Fatalf("expected auto_jump decision via jump node, got %+v (hasGlobal=%v)", decision, hasGlobal)
	}

	// Verify /nodes, /proxies, /browsers/<id>, and POST /nodes/jump-probes UI rendering.
	adminClient, csrf := test.login(t)
	nodesResp, err := adminClient.Get(panel.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	nodesBody, _ := io.ReadAll(nodesResp.Body)
	nodesResp.Body.Close()
	if nodesResp.StatusCode != http.StatusOK || !strings.Contains(string(nodesBody), "跳板就绪") || !strings.Contains(string(nodesBody), `name="allow_proxy_jump"`) {
		t.Fatalf("/nodes did not render jump badge and checkbox: status=%d", nodesResp.StatusCode)
	}
	proxiesResp, err := adminClient.Get(panel.URL + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	proxiesBody, _ := io.ReadAll(proxiesResp.Body)
	proxiesResp.Body.Close()
	if proxiesResp.StatusCode != http.StatusOK || !strings.Contains(string(proxiesBody), "Slow Bero · 跳板 Fast Hostdzire") {
		t.Fatalf("/proxies did not render auto_jump badge: status=%d", proxiesResp.StatusCode)
	}
	browserPageResp, err := adminClient.Get(panel.URL + "/browsers/browser-jump-e2e")
	if err != nil {
		t.Fatal(err)
	}
	browserPageBody, _ := io.ReadAll(browserPageResp.Body)
	browserPageResp.Body.Close()
	if browserPageResp.StatusCode != http.StatusOK || !strings.Contains(string(browserPageBody), "下次启动预计走跳板") ||
		!strings.Contains(string(browserPageBody), "Fast Hostdzire") {
		t.Fatalf("/browsers/<id> did not render planned jump card before start: status=%d", browserPageResp.StatusCode)
	}
	indexBeforeResp, err := adminClient.Get(panel.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	indexBeforeBody, _ := io.ReadAll(indexBeforeResp.Body)
	indexBeforeResp.Body.Close()
	if indexBeforeResp.StatusCode != http.StatusOK || !strings.Contains(string(indexBeforeBody), "预计跳板") ||
		!strings.Contains(string(indexBeforeBody), "Fast Hostdzire") || strings.Contains(string(indexBeforeBody), "实走跳板") {
		t.Fatalf("/ did not render planned jump pill before start: status=%d", indexBeforeResp.StatusCode)
	}
	adminClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	jumpProbePost, err := adminClient.PostForm(panel.URL+"/nodes/jump-probes", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	jumpProbePost.Body.Close()
	if jumpProbePost.StatusCode != http.StatusSeeOther || jumpProbePost.Header.Get("Location") != "/nodes" {
		t.Fatalf("POST /nodes/jump-probes = %d %q", jumpProbePost.StatusCode, jumpProbePost.Header.Get("Location"))
	}

	// Starting the browser provisions a real jump grant on jumpNode and uses it via RuntimeProxyOverride
	// without mutating slowStore's persisted upstream proxy config.
	if _, err := service.StartManagedBrowser("browser-jump-e2e", ""); err != nil {
		t.Fatalf("StartManagedBrowser over jump node failed: %v", err)
	}
	service.jumpMu.Lock()
	activeGrant, hasGrant := service.activeJumpGrants["browser:browser-jump-e2e"]
	service.jumpMu.Unlock()
	if !hasGrant || activeGrant.JumpNodeID != jumpEnroll.NodeID || activeGrant.GrantID == "" || activeGrant.JumpNodeName != "Fast Hostdzire" {
		t.Fatalf("missing tracked active jump grant: %+v %v", activeGrant, hasGrant)
	}
	indexLiveResp, err := adminClient.Get(panel.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	indexLiveBody, _ := io.ReadAll(indexLiveResp.Body)
	indexLiveResp.Body.Close()
	if indexLiveResp.StatusCode != http.StatusOK || !strings.Contains(string(indexLiveBody), "实走跳板") ||
		!strings.Contains(string(indexLiveBody), "Fast Hostdzire") {
		t.Fatalf("/ did not render live jump pill while running: status=%d", indexLiveResp.StatusCode)
	}
	detailLiveResp, err := adminClient.Get(panel.URL + "/browsers/browser-jump-e2e")
	if err != nil {
		t.Fatal(err)
	}
	detailLiveBody, _ := io.ReadAll(detailLiveResp.Body)
	detailLiveResp.Body.Close()
	if detailLiveResp.StatusCode != http.StatusOK || !strings.Contains(string(detailLiveBody), "实走跳板 · HTTP/2 复用") ||
		!strings.Contains(string(detailLiveBody), "proxy-route-hops") {
		t.Fatalf("/browsers/<id> did not render live jump hop card while running: status=%d", detailLiveResp.StatusCode)
	}

	// Verify real end-to-end HTTP/2 CONNECT tunnel traffic through jumpTLS -> upstreamProxy -> target echo!
	jumpAddr := strings.TrimPrefix(jumpTLS.URL, "https://")
	verifyJumpEcho := func(msg string) error {
		dialer, dErr := localrelay.NewUpstreamDialer(localrelay.Config{
			Mode: localrelay.ModeHTTPS, UpstreamAddr: jumpAddr,
			Username: activeGrant.GrantID, Password: activeGrant.Secret,
			CAPEM: service.cfg.JumpCAPEM, DialTimeout: 5 * time.Second,
		})
		if dErr != nil {
			return dErr
		}
		defer dialer.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, cErr := dialer.Connect(ctx, targetListener.Addr().String(), "")
		if cErr != nil {
			return cErr
		}
		defer conn.Close()
		if _, wErr := io.WriteString(conn, msg); wErr != nil {
			return wErr
		}
		buf := make([]byte, len(msg))
		if _, rErr := io.ReadFull(conn, buf); rErr != nil {
			return rErr
		}
		if string(buf) != msg {
			return fmt.Errorf("echo mismatch %q != %q", string(buf), msg)
		}
		return nil
	}
	if err := verifyJumpEcho("jump-traffic-ok"); err != nil {
		t.Fatalf("real jump traffic failed: %v", err)
	}

	// Verify slow-node persisted browser config was NOT polluted with the temporary jump URL.
	slowBrowser, err := slowStore.LoadBrowser("browser-jump-e2e")
	if err != nil {
		t.Fatal(err)
	}
	if len(slowBrowser.Config.ProxyCipher) == 0 {
		t.Fatal("slow node lost persisted proxy cipher")
	}
	plainProxy, err := slowStore.OpenSecret(slowBrowser.Config.ProxyCipher)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plainProxy, activeGrant.GrantID) || strings.Contains(plainProxy, jumpAddr) {
		t.Fatalf("temporary jump grant polluted slow node persisted config: %s", plainProxy)
	}

	// Simulate jump node restart wiping in-memory grants, then verify center self-heals on resync!
	jumpTunnel := jumpNode.Close
	_ = jumpTunnel
	// Clear jump node in-memory grants via toggle off/on (simulating restart memory wipe).
	if err := service.pushNodeJumpConfig(context.Background(), jumpEnroll.NodeID, false); err != nil {
		t.Fatal(err)
	}
	if err := service.pushNodeJumpConfig(context.Background(), jumpEnroll.NodeID, true); err != nil {
		t.Fatal(err)
	}
	if err := verifyJumpEcho("should-fail-before-heal"); err == nil {
		t.Fatal("wiped jump node unexpectedly accepted revoked grant before resync")
	}
	service.resyncJumpGrantsForNode(jumpEnroll.NodeID)
	if err := verifyJumpEcho("self-healed-after-resync"); err != nil {
		t.Fatalf("jump traffic did not recover after center resync: %v", err)
	}

	// Stopping browser immediately revokes grant on jump node and clears center tracking.
	if _, err := service.StopManagedBrowser("browser-jump-e2e"); err != nil {
		t.Fatalf("StopManagedBrowser failed: %v", err)
	}
	service.jumpMu.Lock()
	_, stillTracked := service.activeJumpGrants["browser:browser-jump-e2e"]
	service.jumpMu.Unlock()
	if stillTracked {
		t.Fatal("stop browser left jump grant tracked in center")
	}
	if err := verifyJumpEcho("should-fail-after-stop"); err == nil {
		t.Fatal("jump grant remained valid after StopManagedBrowser")
	}

	// Graceful fallback: disabling jump on fast-jump makes start fall back to default upstream cleanly.
	if err := service.SaveNodeDirectSettings(jumpEnroll.NodeID, NodeDirectSettings{
		DirectMode: DirectModeManual, DirectOrigin: jumpTLS.URL, PreferDirect: true, AllowProxyJump: false,
	}); err != nil {
		t.Fatal(err)
	}
	override, fallbackDecision, ok := service.prepareBrowserRuntimeProxy(browserRec, slowEnroll.NodeID)
	if !ok || override != nil || fallbackDecision.JumpNodeID != "" || fallbackDecision.SelectedEndpointID != DefaultProxyEndpointID {
		t.Fatalf("expected fallback to default endpoint, got override=%+v decision=%+v ok=%v", override, fallbackDecision, ok)
	}
	// Verify url package import is used in assertions if needed.
	if parsed, parseErr := url.Parse(jumpTLS.URL); parseErr != nil || parsed.Scheme != "https" {
		t.Fatalf("unexpected jumpTLS URL %q: %v", jumpTLS.URL, parseErr)
	}
}

func TestPinnedNodeJumpOverridesAndFormSubmission(t *testing.T) {
	test := newCenterTest(t)
	service := test.server
	panel := test.http
	slowEnroll := test.enroll(t, "bero-slow", "")
	jumpEnroll := test.enroll(t, "hostdzire-jump", "")
	if err := service.RenameNode(slowEnroll.NodeID, "Bero Slow"); err != nil {
		t.Fatal(err)
	}
	if err := service.RenameNode(jumpEnroll.NodeID, "Hostdzire Jump"); err != nil {
		t.Fatal(err)
	}
	mtlsServer, _ := startNodeMTLSServer(t, service, []enrollResponse{slowEnroll, jumpEnroll})
	_, _, _, _ = startCenterTunnelNode(t, panel.URL, mtlsServer.URL, slowEnroll, false)
	jumpNode, _, _, _ := startCenterTunnelNode(t, panel.URL, mtlsServer.URL, jumpEnroll, false)
	if !waitForNodeTunnels(t, service, slowEnroll.NodeID, jumpEnroll.NodeID) {
		t.Fatal("nodes did not establish mTLS tunnels")
	}

	jumpTLS := httptest.NewUnstartedServer(jumpNode)
	jumpTLS.EnableHTTP2 = true
	jumpTLS.StartTLS()
	t.Cleanup(jumpTLS.Close)
	if err := service.SaveNodeDirectSettings(jumpEnroll.NodeID, NodeDirectSettings{
		DirectMode: DirectModeManual, DirectOrigin: jumpTLS.URL, PreferDirect: true, AllowProxyJump: true,
	}); err != nil {
		t.Fatal(err)
	}

	proxyID, err := service.SaveStructuredProxy(StructuredProxyInput{
		Name: "Pinned Test Proxy", Protocol: "http", Auth: "none",
		Host: "proxy.example.test", Port: 8080, ExitIPMode: "fixed", State: "active", RouteMode: ProxyRouteAuto,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed probes where direct (100ms) is faster than jump (160 + 50 = 210ms).
	metaMap, err := service.proxyMetadataMap()
	if err != nil {
		t.Fatal(err)
	}
	meta := metaMap[proxyID]
	meta.EndpointProbes = map[string]map[string]ProxyProbeResult{
		slowEnroll.NodeID: {DefaultProxyEndpointID: {OK: true, DialMs: 100, LatencyMs: 140, NodeID: slowEnroll.NodeID, ObservedAt: service.now().Unix()}},
		jumpEnroll.NodeID: {DefaultProxyEndpointID: {OK: true, DialMs: 50, LatencyMs: 80, NodeID: jumpEnroll.NodeID, ObservedAt: service.now().Unix()}},
	}
	metaMap[proxyID] = meta
	if err := service.saveProxyMetadataMap(metaMap); err != nil {
		t.Fatal(err)
	}
	jumpAddr := strings.TrimPrefix(jumpTLS.URL, "https://")
	service.saveNodeJumpProbe(slowEnroll.NodeID, jumpEnroll.NodeID, NodeJumpProbe{
		OK: true, DialMs: 160, JumpAddress: jumpAddr, ObservedAt: service.now().Unix(),
	})

	proxyRec, err := service.GetStructuredProxy(proxyID)
	if err != nil {
		t.Fatal(err)
	}
	if decision := service.resolveProxyRouteForNode(proxyRec, slowEnroll.NodeID); decision.Reason != "auto_default" || decision.JumpNodeID != "" {
		t.Fatalf("expected auto_default when direct is faster, got %+v", decision)
	}

	// Submit pinned jump override via /presets/proxies form; existing probes must be preserved.
	adminClient, csrf := test.login(t)
	adminClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := url.Values{
		"csrf":           {csrf},
		"id":             {proxyID},
		"name":           {"Pinned Test Proxy"},
		"protocol":       {"http"},
		"auth":           {"none"},
		"host":           {"proxy.example.test"},
		"port":           {"8080"},
		"exit_ip_mode":   {"fixed"},
		"state":          {"active"},
		"route_mode":     {"auto"},
		"jump_from_node": {slowEnroll.NodeID},
		"jump_to_node":   {jumpEnroll.NodeID},
	}
	saveResp, err := adminClient.PostForm(panel.URL+"/presets/proxies", form)
	if err != nil {
		t.Fatal(err)
	}
	saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /presets/proxies = %d", saveResp.StatusCode)
	}

	proxyRec, err = service.GetStructuredProxy(proxyID)
	if err != nil {
		t.Fatal(err)
	}
	if proxyRec.NodeJumpOverrides[slowEnroll.NodeID] != jumpEnroll.NodeID {
		t.Fatalf("saved NodeJumpOverrides = %+v", proxyRec.NodeJumpOverrides)
	}
	if len(proxyRec.EndpointProbes) != 2 {
		t.Fatalf("saving jump override cleared existing probes: %+v", proxyRec.EndpointProbes)
	}
	pinnedDecision := service.resolveProxyRouteForNode(proxyRec, slowEnroll.NodeID)
	if pinnedDecision.Reason != "pinned_jump" || pinnedDecision.JumpNodeID != jumpEnroll.NodeID || pinnedDecision.SelectedMs != 210 {
		t.Fatalf("expected pinned_jump via jump node at 210ms, got %+v", pinnedDecision)
	}
	// Jump node itself never loops back onto itself.
	if jumpSelf := service.resolveProxyRouteForNode(proxyRec, jumpEnroll.NodeID); jumpSelf.JumpNodeID != "" {
		t.Fatalf("jump node should stay direct, got %+v", jumpSelf)
	}

	// Verify /proxies renders clean 2-tab modal and pinned jump badge.
	proxiesResp, err := adminClient.Get(panel.URL + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	proxiesBody, _ := io.ReadAll(proxiesResp.Body)
	proxiesResp.Body.Close()
	proxiesHTML := string(proxiesBody)
	if proxiesResp.StatusCode != http.StatusOK || !strings.Contains(proxiesHTML, "连接与凭据") ||
		!strings.Contains(proxiesHTML, "路由与跳板") || !strings.Contains(proxiesHTML, "指定跳板 Hostdzire Jump") {
		t.Fatalf("/proxies missing modal tabs or pinned jump badge: status=%d", proxiesResp.StatusCode)
	}

	// Master switch direct_only overrides pinned jump.
	proxyRec.RouteMode = ProxyRouteDirectOnly
	if directDecision := service.resolveProxyRouteForNode(proxyRec, slowEnroll.NodeID); directDecision.Reason != ProxyRouteDirectOnly || directDecision.JumpNodeID != "" {
		t.Fatalf("direct_only must suppress pinned_jump, got %+v", directDecision)
	}

	// Disabling jump on target node gracefully falls back to auto_default.
	proxyRec.RouteMode = ProxyRouteAuto
	if err := service.SaveNodeDirectSettings(jumpEnroll.NodeID, NodeDirectSettings{
		DirectMode: DirectModeManual, DirectOrigin: jumpTLS.URL, PreferDirect: true, AllowProxyJump: false,
	}); err != nil {
		t.Fatal(err)
	}
	if degraded := service.resolveProxyRouteForNode(proxyRec, slowEnroll.NodeID); degraded.Reason != "auto_default" || degraded.JumpNodeID != "" {
		t.Fatalf("disabling jump node should fall back cleanly, got %+v", degraded)
	}

	// Self-loop override must be rejected.
	if _, err := service.SaveStructuredProxy(StructuredProxyInput{
		ID: proxyID, Name: "Pinned Test Proxy", Protocol: "http", Auth: "none",
		Host: "proxy.example.test", Port: 8080, ExitIPMode: "fixed", State: "active", RouteMode: ProxyRouteAuto,
		NodeJumpOverrides: map[string]string{slowEnroll.NodeID: slowEnroll.NodeID},
	}); err == nil {
		t.Fatal("expected self-loop jump override to fail validation")
	}
}

func TestUnifiedMultiNodeProxyProbeAndDraftJumpComparison(t *testing.T) {
	// Offline loopback HTTP CONNECT proxy that answers probeExitIP cleanly with a deterministic IP.
	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamListener.Close()
	go func() {
		for {
			conn, acceptErr := upstreamListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				reqLine, readErr := reader.ReadString('\n')
				if readErr != nil || !strings.HasPrefix(reqLine, "CONNECT ") {
					return
				}
				for {
					line, hErr := reader.ReadString('\n')
					if hErr != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
			}(conn)
		}
	}()
	upHost, upPortText, _ := net.SplitHostPort(upstreamListener.Addr().String())
	upPort, _ := strconv.Atoi(upPortText)

	test := newCenterTest(t)
	service := test.server
	panel := test.http
	slowEnroll := test.enroll(t, "node-slow-u", "")
	jumpEnroll := test.enroll(t, "node-jump-u", "")
	if err := service.RenameNode(slowEnroll.NodeID, "Slow Bero"); err != nil {
		t.Fatal(err)
	}
	if err := service.RenameNode(jumpEnroll.NodeID, "Fast Jump"); err != nil {
		t.Fatal(err)
	}
	mtlsServer, _ := startNodeMTLSServer(t, service, []enrollResponse{slowEnroll, jumpEnroll})
	_, _, _, _ = startCenterTunnelNode(t, panel.URL, mtlsServer.URL, slowEnroll, false)
	jumpNode, _, _, _ := startCenterTunnelNode(t, panel.URL, mtlsServer.URL, jumpEnroll, false)
	if !waitForNodeTunnels(t, service, slowEnroll.NodeID, jumpEnroll.NodeID) {
		t.Fatal("nodes did not connect over mTLS")
	}

	jumpTLS := httptest.NewUnstartedServer(jumpNode)
	jumpTLS.EnableHTTP2 = true
	jumpTLS.StartTLS()
	t.Cleanup(jumpTLS.Close)
	service.cfg.JumpCAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jumpTLS.Certificate().Raw}))
	if err := service.SaveNodeDirectSettings(jumpEnroll.NodeID, NodeDirectSettings{
		DirectMode: DirectModeManual, DirectOrigin: jumpTLS.URL, PreferDirect: true, AllowProxyJump: true,
	}); err != nil {
		t.Fatal(err)
	}

	proxyID, err := service.SaveStructuredProxy(StructuredProxyInput{
		Name: "Unified Probe Proxy", Protocol: "http", Auth: "none",
		Host: upHost, Port: upPort, ExitIPMode: "fixed", State: "active", RouteMode: ProxyRouteAuto,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Multi-node batch probe across both online nodes succeeds and populates both NodeProbes.
	batchResults, err := service.BatchTestProxiesAcrossNodes(context.Background(), []string{slowEnroll.NodeID, jumpEnroll.NodeID}, []string{proxyID})
	if err != nil || len(batchResults) != 2 || !batchResults[0].OK || !batchResults[1].OK {
		t.Fatalf("multi-node batch probe = %+v, err=%v", batchResults, err)
	}
	// Work-item guardrail rejects > MaxBatchProxyProbeTasks (25 tasks = 13 proxies x 2 nodes).
	tooManyProxies := make([]string, 13)
	for i := range tooManyProxies {
		tooManyProxies[i] = fmt.Sprintf("px-%d", i)
	}
	if _, err := service.BatchTestProxiesAcrossNodes(context.Background(), []string{slowEnroll.NodeID, jumpEnroll.NodeID}, tooManyProxies); err == nil {
		t.Fatal("expected batch probe to enforce MaxBatchProxyProbeTasks")
	}

	// 2. Inline JSON draft probe in 「路由与跳板」 tests real end-to-end jump tunnel without mutating saved proxy.
	adminClient, csrf := test.login(t)
	form := url.Values{
		"csrf":           {csrf},
		"use_draft":      {"1"},
		"route_mode":     {"auto"},
		"node_id":        {slowEnroll.NodeID, jumpEnroll.NodeID},
		"jump_from_node": {slowEnroll.NodeID},
		"jump_to_node":   {jumpEnroll.NodeID},
	}
	req, err := http.NewRequest(http.MethodPost, panel.URL+"/presets/proxies/"+proxyID+"/test", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "fetch")
	resp, err := adminClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inline JSON probe = %d %s", resp.StatusCode, string(body))
	}
	var payload struct {
		Results   []ProxyRouteProbeComparison `json:"results"`
		CheckedAt string                      `json:"checked_at"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || len(payload.Results) != 2 {
		t.Fatalf("unexpected inline JSON probe payload: %s (%v)", string(body), err)
	}
	var slowRow ProxyRouteProbeComparison
	for _, row := range payload.Results {
		if row.NodeID == slowEnroll.NodeID {
			slowRow = row
		}
	}
	if !slowRow.DirectOK || slowRow.RouteReason != "pinned_jump" || !slowRow.JumpProbed || !slowRow.JumpOK ||
		slowRow.JumpNodeName != "Fast Jump" || slowRow.JumpError != "" {
		t.Fatalf("unexpected slow node jump comparison: %+v", slowRow)
	}
	// Verify ephemeral probe grant did not pollute activeJumpGrants or saved NodeJumpOverrides.
	service.jumpMu.Lock()
	activeCount := len(service.activeJumpGrants)
	service.jumpMu.Unlock()
	if activeCount != 0 {
		t.Fatalf("ephemeral probe leaked %d activeJumpGrants", activeCount)
	}
	storedProxy, err := service.GetStructuredProxy(proxyID)
	if err != nil || len(storedProxy.NodeJumpOverrides) != 0 {
		t.Fatalf("draft probe mutated persisted NodeJumpOverrides: %+v %v", storedProxy.NodeJumpOverrides, err)
	}

	// 3. Verify merged /proxies UI: multi-node checkboxes, inline route probe button, and zero duplicate test-proxy dialog.
	pageResp, err := adminClient.Get(panel.URL + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	html := string(pageBody)
	if pageResp.StatusCode != http.StatusOK || !strings.Contains(html, "data-proxy-route-probe") ||
		!strings.Contains(html, `data-modal-open-tab="routing"`) || strings.Contains(html, `id="test-proxy-`) {
		t.Fatalf("/proxies did not render unified probe UI cleanly: status=%d", pageResp.StatusCode)
	}
}
