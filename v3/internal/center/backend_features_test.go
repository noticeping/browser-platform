package center

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func TestCustomPresetsPersistAndDispatchOverTunnel(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center custom preset recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-custom-presets", "")
	_, nodeStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node did not establish its mTLS tunnel")
	}
	region := fptemplates.RegionTemplate{ID: "region-lab", Name: "Lab Region", Timezone: "Europe/Paris", Languages: []string{"fr-FR", "fr"}}
	display := fptemplates.DisplayTemplate{ID: "display-lab", Name: "Lab 2x", Mode: "fixed", DPR: "fixed-2", Width: 1600, Height: 900}
	if err := service.SaveCustomRegion(region); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveCustomDisplay(display); err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-custom-presets", OwnerNodeID: enrollment.NodeID,
		Engine: "chromix", RegionID: region.ID, DisplayID: display.ID, Tags: []string{"lab"}})
	if err != nil || created.ID != "browser-custom-presets" {
		t.Fatalf("custom preset browser create = %#v, %v", created, err)
	}
	local, err := nodeStore.LoadBrowser("browser-custom-presets")
	if err != nil {
		t.Fatal(err)
	}
	var before noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(local.Config.FingerprintJSON), &before); err != nil {
		t.Fatal(err)
	}
	if before.Region.ID != region.ID || before.Display.ID != display.ID || before.Seed == 0 || before.Persona.Engine != "chromix" {
		t.Fatalf("custom fingerprint dispatch = %#v", before)
	}
	if _, err := service.UpdateManagedBrowserConfig("browser-custom-presets", ManagedBrowserConfig{Name: "Updated custom",
		DisplayDriver: "selkies", OSPersona: "linux", RegionID: region.ID, DisplayID: display.ID,
		ProxyMode: "keep", CacheMode: "local_cached", LeasePolicy: "offline_autonomous", Tags: []string{"lab", "updated"}}); err != nil {
		t.Fatalf("custom preset config update = %v", err)
	}
	local, err = nodeStore.LoadBrowser("browser-custom-presets")
	if err != nil {
		t.Fatal(err)
	}
	var after noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(local.Config.FingerprintJSON), &after); err != nil {
		t.Fatal(err)
	}
	if after.Region.ID != region.ID || after.Display.ID != display.ID || after.Seed != before.Seed || after.Persona != before.Persona {
		t.Fatalf("custom fingerprint update did not preserve stable identity: before=%#v after=%#v", before, after)
	}
	if got, ok := service.FindRegion(region.ID); !ok || got.Name != region.Name || len(service.AllRegions()) != len(fptemplates.BuiltinRegions())+1 {
		t.Fatalf("custom region retrieval = %#v, %v", got, ok)
	}
	if got, ok := service.FindDisplay(display.ID); !ok || got.DPR != display.DPR || len(service.AllDisplays()) != len(fptemplates.BuiltinDisplays())+1 {
		t.Fatalf("custom display retrieval = %#v, %v", got, ok)
	}
	if err := service.SaveCustomRegion(fptemplates.RegionTemplate{ID: "region-lab", Name: "Updated", Timezone: "Europe/London", Languages: []string{"en-GB"}}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveCustomDisplay(fptemplates.DisplayTemplate{ID: display.ID, Name: "Updated 3x", Mode: "fixed", DPR: "fixed-3", Width: 1600, Height: 900}); err != nil {
		t.Fatal(err)
	}
	if len(service.CustomRegions()) != 1 || service.CustomRegions()[0].Name != "Updated" || len(service.CustomDisplays()) != 1 || service.CustomDisplays()[0].DPR != "fixed-3" {
		t.Fatal("custom preset upsert did not replace the existing IDs")
	}
	if err := service.SaveCustomRegion(fptemplates.RegionTemplate{ID: "region-us", Name: "collision", Timezone: "UTC", Languages: []string{"en"}}); err == nil {
		t.Fatal("builtin region collision was accepted")
	}
	if err := service.DeleteCustomRegion(region.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteCustomDisplay(display.ID); err != nil {
		t.Fatal(err)
	}
	if len(service.CustomRegions()) != 0 || len(service.CustomDisplays()) != 0 {
		t.Fatal("custom presets remained after deletion")
	}
}

func TestStructuredProxyCRUDProbeBatchAndGeoIPFallback(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center proxy recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-proxy-probe", "")
	_, nodeStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node did not establish its mTLS tunnel")
	}
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		for {
			connection, acceptErr := proxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = bufio.NewReader(connection).ReadString('\n')
				_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection established\r\n\r\n")
			}()
		}
	}()
	host, portText, _ := net.SplitHostPort(proxyListener.Addr().String())
	port, _ := strconv.Atoi(portText)
	input := StructuredProxyInput{ID: "proxy-sticky", Name: "Resin sticky", Protocol: "http", Auth: "username_password",
		Host: host, Port: port, Username: "resin-user", Password: "proxy-secret", ExitIPMode: "dynamic",
		UsernameSuffixMode: "dot", State: "active"}
	if id, err := service.SaveStructuredProxy(input); err != nil || id != input.ID {
		t.Fatalf("structured proxy save = %q, %v", id, err)
	}
	updated := input
	updated.Password, updated.Username = "", ""
	updated.Name = "Resin sticky updated"
	if _, err := service.SaveStructuredProxy(updated); err != nil {
		t.Fatal(err)
	}
	proxy, err := service.GetStructuredProxy(input.ID)
	if err != nil || !proxy.HasPassword || proxy.Username != "resin-user" || proxy.UsernameSuffixMode != "dot" || proxy.Name != updated.Name {
		t.Fatalf("structured proxy update = %#v, %v", proxy, err)
	}
	if err := service.store.UpsertNode(enrollment.NodeID, "Probe node", enrollment.CertSerial, nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := service.store.CreateBrowser("browser-proxy-reference", enrollment.NodeID, "offline_autonomous", 0); err != nil {
		t.Fatal(err)
	}
	if err := service.store.SaveDesiredBrowserConfig("browser-proxy-reference", `{"global_proxy_id":"proxy-sticky"}`); err != nil {
		t.Fatal(err)
	}
	listed, err := service.ListStructuredProxies()
	if err != nil || len(listed) != 1 || len(listed[0].ReferencingBrowsers) != 1 {
		t.Fatalf("structured proxy listing = %#v, %v", listed, err)
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-sticky", OwnerNodeID: enrollment.NodeID,
		Engine: "chromix", RegionID: "region-us", DisplayID: "auto", GlobalProxyID: input.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateManagedBrowserConfig("browser-sticky", ManagedBrowserConfig{Name: "Sticky updated",
		DisplayDriver: "selkies", OSPersona: "linux", RegionID: "region-us", DisplayID: "auto", GlobalProxyID: input.ID,
		CacheMode: "local_cached", LeasePolicy: "offline_autonomous", Tags: []string{"sticky"}}); err != nil {
		t.Fatalf("sticky proxy update = %v", err)
	}
	local, err := nodeStore.LoadBrowser("browser-sticky")
	if err != nil {
		t.Fatal(err)
	}
	proxyPlain, err := nodeStore.OpenSecret(local.Config.ProxyCipher)
	if err != nil {
		t.Fatal(err)
	}
	var localProxy struct {
		UsernameSuffixMode string `json:"username_suffix_mode"`
		Username           string `json:"username"`
	}
	if err := json.Unmarshal([]byte(proxyPlain), &localProxy); err != nil || localProxy.UsernameSuffixMode != "dot" || localProxy.Username != "resin-user" {
		t.Fatalf("sticky proxy node config = %#v, %v", localProxy, err)
	}
	for index := 0; index < 2; index++ {
		copy := input
		copy.ID = "proxy-batch-" + strconv.Itoa(index)
		copy.Name = copy.ID
		if _, err := service.SaveStructuredProxy(copy); err != nil {
			t.Fatal(err)
		}
	}
	results, err := service.BatchTestProxiesViaNode(context.Background(), enrollment.NodeID, []string{input.ID})
	if err != nil || len(results) != 1 || !results[0].OK || results[0].NodeID != enrollment.NodeID || results[0].ObservedAt == 0 {
		t.Fatalf("mTLS proxy probe = %#v, %v", results, err)
	}
	results, err = service.BatchTestProxiesViaNode(context.Background(), enrollment.NodeID, nil)
	if err != nil || len(results) != 3 {
		t.Fatalf("batch proxy probe = %d results, %v", len(results), err)
	}
	if err := service.SetStructuredProxyState(input.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.BatchTestProxiesViaNode(context.Background(), enrollment.NodeID, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteStructuredProxy(input.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetStructuredProxy(input.ID); err == nil {
		t.Fatal("deleted proxy remained in global_proxies")
	}
	t.Setenv("BP_GEOIP_MMDB", filepath.Join(t.TempDir(), "missing.mmdb"))
	if country := service.Country("203.0.113.1"); country != "" {
		t.Fatalf("unconfigured GeoIP country = %q", country)
	}
	enabled, source, defaultPath := service.GeoIPStatus()
	if enabled || source != "" || defaultPath != filepath.Join(service.cfg.Dir, "dbip-country-lite.mmdb") {
		t.Fatalf("GeoIP status = %v, %q, %q", enabled, source, defaultPath)
	}
}

func TestProxyMultiNodeProbeMatrixConfigVersionAndGuards(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center multi probe recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	nodeA := test.enroll(t, "node-alpha", "")
	nodeB := test.enroll(t, "node-beta", "")
	startCenterTunnelNode(t, panel.URL, mtls.URL, nodeA, true)
	startCenterTunnelNode(t, panel.URL, mtls.URL, nodeB, true)
	if !waitForNodeTunnels(t, service, nodeA.NodeID) || !waitForNodeTunnels(t, service, nodeB.NodeID) {
		t.Fatal("online nodes did not establish mTLS tunnels")
	}
	if err := service.store.UpsertNode(nodeA.NodeID, "Alpha", nodeA.CertSerial, nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := service.store.UpsertNode(nodeB.NodeID, "Beta", nodeB.CertSerial, nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := service.store.UpsertNode("node-offline", "Offline", "serial-off", nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		for {
			conn, acceptErr := proxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
			}()
		}
	}()
	host, portText, _ := net.SplitHostPort(proxyListener.Addr().String())
	port, _ := strconv.Atoi(portText)
	input := StructuredProxyInput{ID: "proxy-matrix", Name: "Matrix proxy", Protocol: "http", Auth: "username_password",
		Host: host, Port: port, Username: "u1", Password: "p1", ExitIPMode: "dynamic", ExitCountry: "US", State: "active"}
	if _, err := service.SaveStructuredProxy(input); err != nil {
		t.Fatal(err)
	}

	results, err := service.TestProxyAcrossOnlineNodes(context.Background(), input.ID)
	if err != nil || len(results) != 2 {
		t.Fatalf("all-online probe = %#v, %v", results, err)
	}
	for _, item := range results {
		if !item.OK || item.DialMs < 0 || item.ObservedAt == 0 {
			t.Fatalf("unexpected online probe result: %#v", item)
		}
	}
	stored, err := service.GetStructuredProxy(input.ID)
	if err != nil || len(stored.NodeProbes) != 2 || stored.LatestProbe == nil {
		t.Fatalf("stored node probes = %#v, %v", stored, err)
	}
	if !stored.NodeProbes[nodeA.NodeID].OK || !stored.NodeProbes[nodeB.NodeID].OK {
		t.Fatalf("missing node probe entries: %#v", stored.NodeProbes)
	}

	// Non-connection edits (Name, ExitCountry, State) preserve NodeProbes and recompute CountryMismatch.
	seededMap, err := service.proxyMetadataMap()
	if err != nil {
		t.Fatal(err)
	}
	meta := seededMap[input.ID]
	entryA := meta.NodeProbes[nodeA.NodeID]
	entryA.DetectedCountry = "DE"
	meta.NodeProbes[nodeA.NodeID] = entryA
	seededMap[input.ID] = meta
	if err := service.saveProxyMetadataMap(seededMap); err != nil {
		t.Fatal(err)
	}
	sameConn := input
	sameConn.Password = ""
	sameConn.Name = "Matrix proxy renamed"
	sameConn.ExitCountry = "US"
	if _, err := service.SaveStructuredProxy(sameConn); err != nil {
		t.Fatal(err)
	}
	renamed, err := service.GetStructuredProxy(input.ID)
	if err != nil || len(renamed.NodeProbes) != 2 || !renamed.NodeProbes[nodeA.NodeID].CountryMismatch {
		t.Fatalf("country mismatch recompute failed: %#v, %v", renamed.NodeProbes, err)
	}
	if err := service.SetStructuredProxyState(input.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if err := service.SetStructuredProxyState(input.ID, "active"); err != nil {
		t.Fatal(err)
	}
	afterToggle, err := service.GetStructuredProxy(input.ID)
	if err != nil || len(afterToggle.NodeProbes) != 2 {
		t.Fatalf("state toggle lost node probes: %#v, %v", afterToggle.NodeProbes, err)
	}

	// Editing proxy credentials during an in-flight probe increments ConfigVersion and blocks stale overwrite.
	gateEntered := make(chan struct{}, 1)
	releaseGate := make(chan struct{})
	slowListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slowListener.Close()
	go func() {
		conn, acceptErr := slowListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		select {
		case gateEntered <- struct{}{}:
		default:
		}
		<-releaseGate
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	}()
	slowHost, slowPortText, _ := net.SplitHostPort(slowListener.Addr().String())
	slowPort, _ := strconv.Atoi(slowPortText)
	slowInput := input
	slowInput.Host = slowHost
	slowInput.Port = slowPort
	if _, err := service.SaveStructuredProxy(slowInput); err != nil {
		t.Fatal(err)
	}
	afterHostChange, err := service.GetStructuredProxy(input.ID)
	if err != nil || len(afterHostChange.NodeProbes) != 0 || afterHostChange.LatestProbe != nil {
		t.Fatalf("host change did not clear old probes: %#v, %v", afterHostChange, err)
	}
	probeDone := make(chan error, 1)
	go func() {
		_, probeErr := service.TestProxyViaNode(context.Background(), input.ID, nodeA.NodeID)
		probeDone <- probeErr
	}()
	select {
	case <-gateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight probe did not reach proxy listener")
	}
	pwChanged := slowInput
	pwChanged.Password = "p2-rotated"
	if _, err := service.SaveStructuredProxy(pwChanged); err != nil {
		t.Fatal(err)
	}
	close(releaseGate)
	if probeErr := <-probeDone; probeErr != nil {
		t.Fatalf("in-flight probe error: %v", probeErr)
	}
	afterStaleProbe, err := service.GetStructuredProxy(input.ID)
	if err != nil || len(afterStaleProbe.NodeProbes) != 0 || afterStaleProbe.LatestProbe != nil {
		t.Fatalf("stale probe overwrote updated proxy metadata: %#v, %v", afterStaleProbe, err)
	}

	// Legacy LatestProbe-only metadata folds cleanly into NodeProbes.
	legacyMeta := map[string]proxyMetadata{
		input.ID: {
			Protocol: "http", Auth: "username_password", Host: slowHost, Port: slowPort,
			ExitIPMode: "dynamic", State: "active",
			LatestProbe: &ProxyProbeResult{OK: true, LatencyMs: 42, NodeID: nodeB.NodeID, NodeName: "Beta", ObservedAt: 100},
		},
	}
	if err := service.saveProxyMetadataMap(legacyMeta); err != nil {
		t.Fatal(err)
	}
	folded, err := service.GetStructuredProxy(input.ID)
	if err != nil || len(folded.NodeProbes) != 1 || folded.NodeProbes[nodeB.NodeID].LatencyMs != 42 {
		t.Fatalf("legacy probe folding failed: %#v, %v", folded.NodeProbes, err)
	}

	// Batch guardrails and canceled context handling.
	if _, err := service.BatchTestProxiesViaNode(context.Background(), AllOnlineNodesID, nil); err == nil {
		t.Fatal("batch probe accepted AllOnlineNodesID")
	}
	if _, err := service.BatchTestProxiesViaNode(context.Background(), "node-offline", nil); err == nil {
		t.Fatal("batch probe accepted offline node")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledResults, err := service.TestProxyAcrossOnlineNodes(canceledCtx, input.ID)
	if err != nil || len(canceledResults) != 2 {
		t.Fatalf("canceled all-online probe = %#v, %v", canceledResults, err)
	}
	for _, item := range canceledResults {
		if item.OK || item.Error == "" {
			t.Fatalf("canceled probe unexpectedly succeeded: %#v", item)
		}
	}
}

func TestProxiesPageRendersSortedNodeMatrixAndAllOnlineAction(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center proxies ui recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	online := test.enroll(t, "node-fast", "")
	startCenterTunnelNode(t, panel.URL, mtls.URL, online, true)
	if !waitForNodeTunnels(t, service, online.NodeID) {
		t.Fatal("online node did not establish mTLS tunnel")
	}
	if err := service.store.UpsertNode(online.NodeID, "NodeFast", online.CertSerial, nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := service.store.UpsertNode("node-slow", "NodeSlow", "serial-slow", nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := service.store.UpsertNode("node-fail", "NodeFail", "serial-fail", nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		for {
			conn, acceptErr := proxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
			}()
		}
	}()
	host, portText, _ := net.SplitHostPort(proxyListener.Addr().String())
	port, _ := strconv.Atoi(portText)
	if _, err := service.SaveStructuredProxy(StructuredProxyInput{
		ID: "proxy-ui", Name: "UI Matrix Proxy", Protocol: "http", Auth: "none",
		Host: host, Port: port, ExitIPMode: "dynamic", State: "active",
	}); err != nil {
		t.Fatal(err)
	}
	metaMap, err := service.proxyMetadataMap()
	if err != nil {
		t.Fatal(err)
	}
	meta := metaMap["proxy-ui"]
	meta.NodeProbes = map[string]ProxyProbeResult{
		"node-slow":    {OK: true, DialMs: 110, LatencyMs: 280, NodeID: "node-slow", NodeName: "OldSlowName", ObservedAt: 100},
		online.NodeID:  {OK: true, DialMs: 12, LatencyMs: 35, ExitIP: "198.51.100.10", NodeID: online.NodeID, NodeName: "NodeFast", ObservedAt: 101},
		"node-fail":    {OK: false, NodeID: "node-fail", NodeName: "NodeFail", ObservedAt: 102, Error: "dial timeout"},
		"node-deleted": {OK: true, DialMs: 5, LatencyMs: 10, NodeID: "node-deleted", NodeName: "GhostNode", ObservedAt: 103},
	}
	metaMap["proxy-ui"] = meta
	if err := service.saveProxyMetadataMap(metaMap); err != nil {
		t.Fatal(err)
	}

	client, csrf := test.login(t)
	pageResponse, err := client.Get(panel.URL + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(pageResponse.Body)
	pageResponse.Body.Close()
	html := string(bodyBytes)
	if pageResponse.StatusCode != http.StatusOK {
		t.Fatalf("GET /proxies status = %d", pageResponse.StatusCode)
	}
	fastPos := strings.Index(html, "NodeFast 35 ms")
	slowPos := strings.Index(html, "NodeSlow 280 ms")
	failPos := strings.Index(html, "NodeFail 失败")
	if fastPos < 0 || slowPos < 0 || failPos < 0 || !(fastPos < slowPos && slowPos < failPos) {
		t.Fatalf("unexpected node latency badge order: fast=%d slow=%d fail=%d", fastPos, slowPos, failPos)
	}
	if strings.Contains(html, "GhostNode") {
		t.Fatal("deleted node probe leaked into /proxies HTML")
	}
	if !strings.Contains(html, "纯建连 12 ms") ||
		!strings.Contains(html, `data-modal-open-tab="routing"`) ||
		!strings.Contains(html, `data-proxy-route-probe="/presets/proxies/proxy-ui/test"`) ||
		strings.Contains(html, `id="test-proxy-proxy-ui"`) {
		t.Fatal("missing DialMs tooltip or merged routing probe controls in /proxies HTML")
	}

	actionResp := postForm(t, client, panel.URL+"/presets/proxies/proxy-ui/test", url.Values{
		"csrf": {csrf}, "node_id": {AllOnlineNodesID},
	})
	actionResp.Body.Close()
	if actionResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("all-online proxy test redirect = %d", actionResp.StatusCode)
	}
	afterResp, err := client.Get(panel.URL + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	afterBytes, _ := io.ReadAll(afterResp.Body)
	afterResp.Body.Close()
	if !strings.Contains(string(afterBytes), "多节点测通完成：共 1 台，成功 1 台") {
		t.Fatalf("missing multi-node probe flash summary in /proxies HTML")
	}
}

func TestResolveProxyRouteHysteresisFailoverAndJumpSlot(t *testing.T) {
	base := StructuredProxy{
		ID: "px-route", Name: "Route Proxy", Protocol: "https", Host: "default.example", Port: 443,
		RouteMode: ProxyRouteAuto,
		AlternateEndpoints: []ProxyEndpoint{
			{ID: "ep-hk", Name: "HK-H2", Protocol: "https", Host: "hk.example", Port: 443},
			{ID: "ep-us", Name: "US-POP", Protocol: "http", Host: "us.example", Port: 8080},
		},
	}

	// Cold start stays on default.
	cold := ResolveProxyRoute(base, "node-a", nil)
	if cold.SelectedEndpointID != DefaultProxyEndpointID || cold.Reason != "auto_default" {
		t.Fatalf("cold start decision = %#v", cold)
	}

	// Hysteresis rejects marginal savings (100ms -> 80ms: only 20ms < 40ms).
	marginal := base
	marginal.EndpointProbes = map[string]map[string]ProxyProbeResult{
		"node-a": {
			DefaultProxyEndpointID: {OK: true, DialMs: 100, LatencyMs: 220, NodeID: "node-a"},
			"ep-hk":                {OK: true, DialMs: 80, LatencyMs: 150, NodeID: "node-a"},
		},
	}
	if got := ResolveProxyRoute(marginal, "node-a", nil); got.SelectedEndpointID != DefaultProxyEndpointID {
		t.Fatalf("marginal improvement switched unexpectedly: %#v", got)
	}

	// Substantial gain (300ms -> 70ms: <=75% and >=40ms saved) selects alternate.
	fastAlt := base
	fastAlt.EndpointProbes = map[string]map[string]ProxyProbeResult{
		"node-a": {
			DefaultProxyEndpointID: {OK: true, DialMs: 300, LatencyMs: 650, NodeID: "node-a"},
			"ep-hk":                {OK: true, DialMs: 70, LatencyMs: 140, NodeID: "node-a"},
			"ep-us":                {OK: true, DialMs: 120, LatencyMs: 200, NodeID: "node-a"},
		},
	}
	chosen := ResolveProxyRoute(fastAlt, "node-a", nil)
	if chosen.SelectedEndpointID != "ep-hk" || chosen.Reason != "auto_alternate" || chosen.SavedMs != 230 || chosen.Host != "hk.example" {
		t.Fatalf("auto alternate decision = %#v", chosen)
	}

	// direct_only ignores faster alternate.
	forced := fastAlt
	forced.RouteMode = ProxyRouteDirectOnly
	if got := ResolveProxyRoute(forced, "node-a", nil); got.SelectedEndpointID != DefaultProxyEndpointID || got.Reason != ProxyRouteDirectOnly {
		t.Fatalf("direct_only decision = %#v", got)
	}

	// Failed default fails over to fastest healthy alternate.
	failover := base
	failover.EndpointProbes = map[string]map[string]ProxyProbeResult{
		"node-a": {
			DefaultProxyEndpointID: {OK: false, NodeID: "node-a", Error: "timeout"},
			"ep-hk":                {OK: true, DialMs: 95, LatencyMs: 190, NodeID: "node-a"},
			"ep-us":                {OK: true, DialMs: 60, LatencyMs: 150, NodeID: "node-a"},
		},
	}
	if got := ResolveProxyRoute(failover, "node-a", nil); got.SelectedEndpointID != "ep-us" || got.Reason != "auto_failover" {
		t.Fatalf("failover decision = %#v", got)
	}

	// Phase 3 jump candidate slot beats both default and slower alternate.
	jumpDecision := ResolveProxyRoute(fastAlt, "node-a", []JumpRouteCandidate{
		{JumpNodeID: "node-jump", JumpNodeName: "hostdzire", JumpAddress: "203.0.113.9:28444", NodeToJumpMs: 30, JumpToProxyMs: 20, OK: true},
	})
	if jumpDecision.Reason != "auto_jump" || jumpDecision.JumpNodeID != "node-jump" || jumpDecision.SelectedMs != 50 {
		t.Fatalf("jump candidate decision = %#v", jumpDecision)
	}
}

func TestAlternateEndpointsMultiProbeAndNonPollutingStartOverride(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center alt endpoint recovery passphrase"})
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
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-route", "")
	_, nodeStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node did not establish mTLS tunnel")
	}
	if err := service.store.UpsertNode(enrollment.NodeID, "RouteNode", enrollment.CertSerial, nil, "{}", test.now.Unix()); err != nil {
		t.Fatal(err)
	}

	startHTTPProxy := func(delay time.Duration) (string, int) {
		listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				go func() {
					defer conn.Close()
					_, _ = bufio.NewReader(conn).ReadString('\n')
					if delay > 0 {
						time.Sleep(delay)
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
				}()
			}
		}()
		h, pText, _ := net.SplitHostPort(listener.Addr().String())
		p, _ := strconv.Atoi(pText)
		return h, p
	}

	defHost, defPort := startHTTPProxy(0)
	altHost, altPort := startHTTPProxy(0)
	proxyInput := StructuredProxyInput{
		ID: "proxy-multi-ep", Name: "Multi-POP", Protocol: "http", Auth: "username_password",
		Host: defHost, Port: defPort, Username: "resin", Password: "secret", ExitIPMode: "dynamic",
		UsernameSuffixMode: "dot", State: "active", RouteMode: ProxyRouteAuto,
		AlternateEndpoints: []ProxyEndpoint{
			{ID: "ep-fast", Name: "Fast-POP", Protocol: "http", Host: altHost, Port: altPort},
		},
	}
	if _, err := service.SaveStructuredProxy(proxyInput); err != nil {
		t.Fatal(err)
	}

	// Probing across online nodes probes both default and alternate endpoints.
	results, err := service.TestProxyAcrossOnlineNodes(context.Background(), proxyInput.ID)
	if err != nil || len(results) != 2 {
		t.Fatalf("multi-endpoint online probe = %#v, %v", results, err)
	}
	stored, err := service.GetStructuredProxy(proxyInput.ID)
	if err != nil || len(stored.EndpointProbes[enrollment.NodeID]) != 2 {
		t.Fatalf("stored endpoint probes = %#v, %v", stored.EndpointProbes, err)
	}

	// Seed deterministic latencies so ResolveProxyRoute picks ep-fast on RouteNode.
	metaMap, err := service.proxyMetadataMap()
	if err != nil {
		t.Fatal(err)
	}
	meta := metaMap[proxyInput.ID]
	meta.EndpointProbes[enrollment.NodeID][DefaultProxyEndpointID] = ProxyProbeResult{
		OK: true, DialMs: 420, LatencyMs: 520, NodeID: enrollment.NodeID, NodeName: "RouteNode", EndpointID: DefaultProxyEndpointID, ObservedAt: 100,
	}
	meta.EndpointProbes[enrollment.NodeID]["ep-fast"] = ProxyProbeResult{
		OK: true, DialMs: 55, LatencyMs: 95, NodeID: enrollment.NodeID, NodeName: "RouteNode", EndpointID: "ep-fast", ObservedAt: 100,
	}
	meta.NodeProbes[enrollment.NodeID] = meta.EndpointProbes[enrollment.NodeID][DefaultProxyEndpointID]
	metaMap[proxyInput.ID] = meta
	if err := service.saveProxyMetadataMap(metaMap); err != nil {
		t.Fatal(err)
	}

	// Changing RouteMode alone preserves EndpointProbes; changing AlternateEndpoints clears them.
	modeOnly := proxyInput
	modeOnly.Password = ""
	modeOnly.RouteMode = ProxyRouteDirectOnly
	if _, err := service.SaveStructuredProxy(modeOnly); err != nil {
		t.Fatal(err)
	}
	afterModeOnly, err := service.GetStructuredProxy(proxyInput.ID)
	if err != nil || len(afterModeOnly.EndpointProbes[enrollment.NodeID]) != 2 {
		t.Fatalf("route mode change cleared probes: %#v, %v", afterModeOnly.EndpointProbes, err)
	}
	modeOnly.RouteMode = ProxyRouteAuto
	if _, err := service.SaveStructuredProxy(modeOnly); err != nil {
		t.Fatal(err)
	}

	// Verify runtime proxy resolution selects alternate endpoint while canonical browser proxy remains default.
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "browser-route-check", OwnerNodeID: enrollment.NodeID,
		Engine: "chromix", RegionID: "region-us", DisplayID: "auto", GlobalProxyID: proxyInput.ID,
	}); err != nil {
		t.Fatal(err)
	}
	centerBrowser, err := service.store.GetBrowser("browser-route-check")
	if err != nil {
		t.Fatal(err)
	}
	override, decision, ok := service.resolveBrowserRuntimeProxy(centerBrowser, enrollment.NodeID)
	if !ok || override == nil || decision.SelectedEndpointID != "ep-fast" ||
		!strings.Contains(override.ProxyURL, net.JoinHostPort(altHost, strconv.Itoa(altPort))) ||
		override.UsernameSuffixMode != "dot" {
		t.Fatalf("runtime proxy override = %#v, decision=%#v, ok=%v", override, decision, ok)
	}
	localBrowser, err := nodeStore.LoadBrowser("browser-route-check")
	if err != nil {
		t.Fatal(err)
	}
	canonicalPlain, err := nodeStore.OpenSecret(localBrowser.Config.ProxyCipher)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(canonicalPlain, net.JoinHostPort(defHost, strconv.Itoa(defPort))) {
		t.Fatalf("node canonical proxy polluted: %s", canonicalPlain)
	}

	// Automation node affinity prefers faster healthy node when latency gap >= 40ms.
	caps := &noderuntime.AutomationCapabilities{
		EngineProtocols: map[string][]string{"chromix": {"cdp"}},
		DisplayModes:    []string{"headless"},
	}
	candidates := []automationNodeSnapshot{
		{NodeID: "node-slow", Online: true, MaxSessions: 4, InstalledEngines: []string{"chromix"}, AutomationCaps: caps, MemTotalMiB: 4096, MemUsedMiB: 1024, DiskTotalMiB: 20480, DiskUsedMiB: 1024},
		{NodeID: "node-fast", Online: true, MaxSessions: 4, InstalledEngines: []string{"chromix"}, AutomationCaps: caps, MemTotalMiB: 4096, MemUsedMiB: 1024, DiskTotalMiB: 20480, DiskUsedMiB: 1024},
	}
	affinityProxy := StructuredProxy{
		ID: "px-aff", Protocol: "http", Host: defHost, Port: defPort, RouteMode: ProxyRouteAuto,
		NodeProbes: map[string]ProxyProbeResult{
			"node-slow": {OK: true, DialMs: 260, LatencyMs: 420, NodeID: "node-slow"},
			"node-fast": {OK: true, DialMs: 45, LatencyMs: 110, NodeID: "node-fast"},
		},
	}
	req := automationSessionRequest{Engine: "chromix", Protocol: "cdp", DisplayMode: "headless"}
	picked, selErr := selectAutomationNodeWithAffinity(candidates, req, 512, 2048, buildAutomationProxyAffinity(affinityProxy, candidates))
	if selErr != nil || picked.NodeID != "node-fast" {
		t.Fatalf("affinity node selection = %#v, %v", picked, selErr)
	}

	// Verify /proxies UI form saving alternate endpoints and rendering route summaries on /proxies & /browsers/<id>.
	client, csrf := test.login(t)
	saveFormResp := postForm(t, client, panel.URL+"/presets/proxies", url.Values{
		"csrf":         {csrf},
		"id":           {"proxy-ui-alt"},
		"name":         {"UI Alt Proxy"},
		"protocol":     {"http"},
		"auth":         {"none"},
		"host":         {defHost},
		"port":         {strconv.Itoa(defPort)},
		"exit_ip_mode": {"dynamic"},
		"state":        {"active"},
		"route_mode":   {"auto"},
		"alt_id":       {"ep-hk"},
		"alt_name":     {"HK-Fast"},
		"alt_protocol": {"http"},
		"alt_host":     {altHost},
		"alt_port":     {strconv.Itoa(altPort)},
	})
	saveFormResp.Body.Close()
	if saveFormResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /presets/proxies with alternates = %d", saveFormResp.StatusCode)
	}
	altMetaMap, err := service.proxyMetadataMap()
	if err != nil {
		t.Fatal(err)
	}
	altMeta := altMetaMap["proxy-ui-alt"]
	altMeta.EndpointProbes = map[string]map[string]ProxyProbeResult{
		enrollment.NodeID: {
			DefaultProxyEndpointID: {OK: true, DialMs: 420, LatencyMs: 520, NodeID: enrollment.NodeID, NodeName: "RouteNode", EndpointID: DefaultProxyEndpointID, ObservedAt: 100},
			"ep-hk":                {OK: true, DialMs: 55, LatencyMs: 95, NodeID: enrollment.NodeID, NodeName: "RouteNode", EndpointID: "ep-hk", EndpointName: "HK-Fast", ObservedAt: 100},
		},
	}
	altMeta.NodeProbes = map[string]ProxyProbeResult{
		enrollment.NodeID: altMeta.EndpointProbes[enrollment.NodeID][DefaultProxyEndpointID],
	}
	altMetaMap["proxy-ui-alt"] = altMeta
	if err := service.saveProxyMetadataMap(altMetaMap); err != nil {
		t.Fatal(err)
	}
	proxiesResp, err := client.Get(panel.URL + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	proxiesHTMLBytes, _ := io.ReadAll(proxiesResp.Body)
	proxiesResp.Body.Close()
	proxiesHTML := string(proxiesHTMLBytes)
	if !strings.Contains(proxiesHTML, "备用入口 1") || !strings.Contains(proxiesHTML, "RouteNode · HK-Fast 95 ms") ||
		!strings.Contains(proxiesHTML, "备用 HK-Fast：95 ms") {
		t.Fatalf("missing alternate route badges on /proxies HTML")
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "browser-ui-route", OwnerNodeID: enrollment.NodeID,
		Engine: "chromix", RegionID: "region-us", DisplayID: "auto", GlobalProxyID: "proxy-ui-alt",
	}); err != nil {
		t.Fatal(err)
	}
	detailResp, err := client.Get(panel.URL + "/browsers/browser-ui-route")
	if err != nil {
		t.Fatal(err)
	}
	detailBytes, _ := io.ReadAll(detailResp.Body)
	detailResp.Body.Close()
	if detailResp.StatusCode != http.StatusOK || !strings.Contains(string(detailBytes), "自动选路 · HK-Fast 55 ms（较默认省 365 ms）") {
		t.Fatalf("browser detail page missing route summary: status=%d", detailResp.StatusCode)
	}

	// Modifying AlternateEndpoints clears old probes.
	altChanged := proxyInput
	altChanged.Password = ""
	altChanged.AlternateEndpoints = nil
	if _, err := service.SaveStructuredProxy(altChanged); err != nil {
		t.Fatal(err)
	}
	afterAltCleared, err := service.GetStructuredProxy(proxyInput.ID)
	if err != nil || len(afterAltCleared.EndpointProbes) != 0 || len(afterAltCleared.NodeProbes) != 0 {
		t.Fatalf("alternate edit did not clear probes: %#v, %v", afterAltCleared, err)
	}
}

func TestTagScopedMCPCallAuditAndOAuthPKCEFlow(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		scope string
		id    string
		tags  []string
		allow bool
	}{
		{"single", `{"mode":"single","browser_id":"browser-a"}`, "browser-a", nil, true},
		{"browsers", `{"mode":"browsers","browser_ids":["browser-a","browser-b"]}`, "browser-b", nil, true},
		{"tags", `{"mode":"tags","tags":["team-blue"]}`, "browser-a", []string{"team-blue"}, true},
		{"all", `{"mode":"all"}`, "browser-any", nil, true},
		{"tag-denied", `{"mode":"tags","tags":["team-blue"]}`, "browser-a", []string{"team-red"}, false},
	} {
		if got := scopeAllowsBrowser(testCase.scope, testCase.id, testCase.tags); got != testCase.allow {
			t.Fatalf("scope mode %s allowed=%v want=%v", testCase.name, got, testCase.allow)
		}
	}
	test := newCenterTest(t)
	node := newNodeMCP(t, "node-tags")
	defer node.Close()
	capabilities, _ := json.Marshal(nodeCapabilities{MCPURL: node.URL + "/mcp", MCPToken: "node-token"})
	if err := test.server.store.UpsertNode("node-tags", "Tags node", "serial", nil, string(capabilities), test.now.Unix()); err != nil {
		t.Fatal(err)
	}
	for id, tags := range map[string][]string{"browser-tagged": {"team-blue"}, "browser-other": {"team-red"}} {
		if _, err := test.server.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: id, OwnerNodeID: "node-tags",
			Engine: "chromix", RegionID: "region-us", DisplayID: "auto", Tags: tags}); err != nil {
			t.Fatal(err)
		}
	}
	if err := test.server.store.SaveMCPTokenRich("bpai1.tags-token", "tag access", `{"mode":"tags","tags":["team-blue"]}`, 0, true, false); err != nil {
		t.Fatal(err)
	}
	mcpClient := test.client
	_, session := initializeCenterMCP(t, test.http.URL, "bpai1.tags-token", mcpClient)
	callMCP := func(browserID string) (*http.Response, []byte) {
		body, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]interface{}{"name": "browser_status", "arguments": map[string]string{"browser_id": browserID}}})
		request, _ := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer bpai1.tags-token")
		request.Header.Set("Mcp-Session-Id", session)
		request.Header.Set("Content-Type", "application/json")
		response, err := mcpClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		return response, data
	}
	allowed, body := callMCP("browser-tagged")
	if allowed.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("node-tags")) {
		t.Fatalf("tag-scoped MCP call = %d %s", allowed.StatusCode, body)
	}
	denied, body := callMCP("browser-other")
	if denied.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("token scope does not include")) {
		t.Fatalf("out-of-scope MCP call = %d %s", denied.StatusCode, body)
	}
	audits, err := test.server.store.ListMCPAudits(sqlstore.MCPAuditFilter{TokenID: "", Tool: "browser_status"})
	if err != nil || len(audits) != 2 || audits[0].TokenLabel != "tag access" {
		t.Fatalf("MCP audit rows = %#v, %v", audits, err)
	}
	if summary := SummarizeMCPAudits(audits); summary.Total != 2 || summary.Succeeded != 1 || summary.Failed != 1 || summary.P95Ms < summary.AvgMs {
		t.Fatalf("MCP audit summary = %#v", summary)
	}
	client, csrf := test.login(t)
	redirectURI := "http://127.0.0.1:38080/callback"
	registration, _ := json.Marshal(map[string]interface{}{"client_name": "OAuth test", "redirect_uris": []string{redirectURI}})
	registerRequest, _ := http.NewRequest(http.MethodPost, test.http.URL+"/oauth/register", bytes.NewReader(registration))
	registerRequest.Header.Set("Content-Type", "application/json")
	registeredResponse, err := client.Do(registerRequest)
	if err != nil {
		t.Fatal(err)
	}
	var registered struct {
		ClientID string `json:"client_id"`
	}
	if registeredResponse.StatusCode != http.StatusCreated || json.NewDecoder(registeredResponse.Body).Decode(&registered) != nil {
		registeredResponse.Body.Close()
		t.Fatalf("OAuth registration status = %d", registeredResponse.StatusCode)
	}
	registeredResponse.Body.Close()
	verifier := strings.Repeat("v", 48)
	challengeHash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeHash[:])
	query := url.Values{"client_id": {registered.ClientID}, "response_type": {"code"}, "redirect_uri": {redirectURI},
		"state": {"state-test"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {test.http.URL + "/mcp"}, "scope": {`{"mode":"all"}`}}
	authorizePage, err := client.Get(test.http.URL + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(authorizePage.Body)
	authorizePage.Body.Close()
	if authorizePage.StatusCode != http.StatusOK || !bytes.Contains(pageBody, []byte("OAuth test")) {
		t.Fatalf("OAuth authorize page = %d %s", authorizePage.StatusCode, pageBody)
	}
	form := url.Values{"csrf": {csrf}, "client_id": {registered.ClientID}, "response_type": {"code"}, "redirect_uri": {redirectURI},
		"state": {"state-test"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {test.http.URL + "/mcp"}, "scope": {`{"mode":"all"}`}, "decision": {"allow"}, "allow_credential_fill": {"true"}}
	authorizeResponse := postForm(t, client, test.http.URL+"/oauth/authorize", form)
	authorizeLocation, _ := url.Parse(authorizeResponse.Header.Get("Location"))
	authorizeResponse.Body.Close()
	code := authorizeLocation.Query().Get("code")
	if authorizeResponse.StatusCode != http.StatusSeeOther || code == "" || authorizeLocation.Query().Get("state") != "state-test" {
		t.Fatalf("OAuth authorization redirect = %d %q", authorizeResponse.StatusCode, authorizeResponse.Header.Get("Location"))
	}
	tokenForm := url.Values{"grant_type": {"authorization_code"}, "client_id": {registered.ClientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {test.http.URL + "/mcp"}}
	tokenResponse := postForm(t, client, test.http.URL+"/oauth/token", tokenForm)
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if tokenResponse.StatusCode != http.StatusOK || json.NewDecoder(tokenResponse.Body).Decode(&tokens) != nil {
		tokenResponse.Body.Close()
		t.Fatalf("OAuth token exchange status = %d", tokenResponse.StatusCode)
	}
	tokenResponse.Body.Close()
	_, oauthSession := initializeCenterMCP(t, test.http.URL, tokens.AccessToken, client)
	request, _ := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_list","arguments":{}}}`))
	request.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	request.Header.Set("Mcp-Session-Id", oauthSession)
	request.Header.Set("Content-Type", "application/json")
	mcpResponse, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(mcpResponse.Body)
	mcpResponse.Body.Close()
	if mcpResponse.StatusCode != http.StatusOK || !bytes.Contains(mcpBody, []byte("browser-tagged")) {
		t.Fatalf("OAuth MCP call = %d %s", mcpResponse.StatusCode, mcpBody)
	}
	refreshResponse := postForm(t, client, test.http.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"client_id": {registered.ClientID}, "refresh_token": {tokens.RefreshToken}})
	var rotated struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if refreshResponse.StatusCode != http.StatusOK || json.NewDecoder(refreshResponse.Body).Decode(&rotated) != nil {
		refreshResponse.Body.Close()
		t.Fatalf("OAuth refresh status = %d", refreshResponse.StatusCode)
	}
	refreshResponse.Body.Close()
	replay := postForm(t, client, test.http.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"client_id": {registered.ClientID}, "refresh_token": {tokens.RefreshToken}})
	replay.Body.Close()
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("OAuth refresh replay status = %d", replay.StatusCode)
	}
	unauthorized, err := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthorized.Header.Set("Authorization", "Bearer "+rotated.AccessToken)
	unauthorizedResponse, err := client.Do(unauthorized)
	if err != nil {
		t.Fatal(err)
	}
	unauthorizedResponse.Body.Close()
	if unauthorizedResponse.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthorizedResponse.Header.Get("WWW-Authenticate"), "oauth-protected-resource/mcp") {
		t.Fatalf("revoked OAuth access response = %d %q", unauthorizedResponse.StatusCode, unauthorizedResponse.Header.Get("WWW-Authenticate"))
	}
	revoke := postForm(t, client, test.http.URL+"/oauth/revoke", url.Values{"token": {rotated.RefreshToken}, "client_id": {registered.ClientID}})
	revoke.Body.Close()
	if revoke.StatusCode != http.StatusOK {
		t.Fatalf("OAuth revoke status = %d", revoke.StatusCode)
	}
}
