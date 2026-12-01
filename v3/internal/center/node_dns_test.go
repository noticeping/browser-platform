package center

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/nodedns"
)

func TestNodeDNSConfigPersistenceDisableAndStartupReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "center")
	cfg := Config{Dir: dir, PanelOrigin: "http://127.0.0.1:17990", AdminPassword: "dns-test-password"}
	service, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.store.UpsertNode("aabbccdd", "DNS node", "", nil, `{"remote_ip":"127.0.0.1"}`, 0); err != nil {
		t.Fatal(err)
	}
	dnsCfg := NodeDNSConfig{Enabled: true, Zone: "Nodes.Example.COM.", NSHost: "NS1.Nodes.Example.com", NSIPv4: "8.8.8.8",
		ACMEDirectoryURL: "https://acme.example/directory", ACMEEmail: "ops@example.com"}
	if err := service.SaveNodeDNSConfig(dnsCfg); err != nil {
		t.Fatal(err)
	}
	if got := service.GetNodeDNSConfig(); got.Zone != "nodes.example.com" || got.NSHost != "ns1.nodes.example.com" || got.NSIPv4 != "8.8.8.8" {
		t.Fatalf("normalized DNS config = %#v", got)
	}
	if err := service.SaveNodeDirectSettings("aabbccdd", NodeDirectSettings{DirectMode: DirectModeManagedCaddy, PublicIPv4: "8.8.4.4"}); err != nil {
		t.Fatal(err)
	}
	provider := service.DNSProvider().(*nodedns.MemoryStore)
	if record, ok := provider.LookupNode("n-aabbccdd"); !ok || record.IPv4.String() != "8.8.4.4" {
		t.Fatalf("activated DNS node record = %#v, %v", record, ok)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}

	service, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Errorf("close reloaded center: %v", err)
		}
	})
	provider = service.DNSProvider().(*nodedns.MemoryStore)
	if zone := provider.Zone(); zone.Zone != "nodes.example.com" || zone.NSHost != "ns1.nodes.example.com" {
		t.Fatalf("reloaded zone = %#v", zone)
	}
	if record, ok := provider.LookupNode("n-aabbccdd"); !ok || record.IPv4.String() != "8.8.4.4" {
		t.Fatalf("startup reconciliation record = %#v, %v", record, ok)
	}
	if err := service.SaveNodeDNSConfig(NodeDNSConfig{}); err != nil {
		t.Fatal(err)
	}
	if provider.Zone().Zone != "" {
		t.Fatalf("disabled DNS zone = %#v", provider.Zone())
	}
	if _, ok := provider.LookupNode("n-aabbccdd"); ok {
		t.Fatal("disabled DNS retained a node record")
	}
	if got := service.GetNodeDNSConfig(); got.Enabled || got.Zone != "" || got.NSHost != "" {
		t.Fatalf("disabled DNS config was not normalized: %#v", got)
	}
}

func TestNodeEnrollViewManagedDNS(t *testing.T) {
	test := newCenterTest(t)
	test.server.cfg.DNSListen = "127.0.0.1:5353"
	client, _ := test.login(t)

	for _, tc := range []struct {
		cfg            NodeDNSConfig
		wantEnabled    string
		wantBuiltinChk bool
	}{
		{cfg: NodeDNSConfig{}, wantEnabled: `data-managed-dns-enabled="0"`, wantBuiltinChk: false},
		{cfg: NodeDNSConfig{Enabled: true, Zone: "nodes.example.com", NSHost: "ns1.example.com"}, wantEnabled: `data-managed-dns-enabled="1"`, wantBuiltinChk: true},
	} {
		if err := test.server.SaveNodeDNSConfig(tc.cfg); err != nil {
			t.Fatal(err)
		}
		response, err := client.Get(test.http.URL + "/nodes/enroll")
		if err != nil {
			t.Fatalf("GET /nodes/enroll: %v", err)
		}
		bodyBytes, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET /nodes/enroll status = %d", response.StatusCode)
		}
		body := string(bodyBytes)
		if !strings.Contains(body, tc.wantEnabled) || !strings.Contains(body, `data-wiz-tls-port`) || !strings.Contains(body, `value="managed_builtin"`) {
			t.Fatalf("GET /nodes/enroll missing managed DNS wizard controls (want %s)", tc.wantEnabled)
		}
		hasBuiltinChk := strings.Contains(body, `data-wiz-builtin-tls`)
		if hasBuiltinChk != tc.wantBuiltinChk {
			t.Fatalf("data-wiz-builtin-tls present = %v, want %v", hasBuiltinChk, tc.wantBuiltinChk)
		}
		if tc.cfg.Zone != "" && !strings.Contains(body, `data-managed-dns-zone="nodes.example.com"`) {
			t.Fatal("GET /nodes/enroll missing managed DNS zone attribute")
		}
	}
}

func TestManagedNodeDNSSettingsAndHeartbeat(t *testing.T) {
	test := newCenterTest(t)
	if err := test.server.SaveNodeDNSConfig(NodeDNSConfig{Enabled: true, Zone: "nodes.example.com", NSHost: "ns1.example.com"}); err != nil {
		t.Fatal(err)
	}
	nodeA := test.enroll(t, "aabbccdd", "")
	nodeB := test.enroll(t, "bbccddee", "")
	heartbeatServer, heartbeatClients := startHeartbeatMTLSServer(t, test.server, []enrollResponse{nodeA, nodeB})
	if err := test.server.SaveNodeDirectSettings(nodeA.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedCaddy}); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeDirectSettings(nodeB.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedBuiltin, DNSLabel: "worker"}); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeDirectSettings(nodeB.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedBuiltin, DNSLabel: "n-aabbccdd"}); err == nil {
		t.Fatal("custom label colliding with another node's default label was accepted")
	}
	if got, want := test.server.EffectiveNodeDNSLabel(nodeA.NodeID, NodeDirectSettings{}), "n-aabbccdd"; got != want {
		t.Fatalf("default DNS label = %q, want %q", got, want)
	}
	if got, want := test.server.EffectiveNodeDNSLabel(nodeB.NodeID, NodeDirectSettings{DNSLabel: "worker"}), "worker"; got != want {
		t.Fatalf("custom DNS label = %q, want %q", got, want)
	}
	provider := test.server.DNSProvider().(*nodedns.MemoryStore)
	if _, ok := provider.LookupNode("n-aabbccdd"); ok {
		t.Fatal("private enrollment IP was published")
	}
	if _, ok := provider.LookupNode("worker"); ok {
		t.Fatal("private enrollment IP was published for custom label")
	}

	heartbeatA := sendNodeHeartbeatFrom(t, heartbeatClients[nodeA.NodeID], heartbeatServer.URL, nodeA, "8.8.8.8:1234")
	if heartbeatA.DirectOrigin == nil || *heartbeatA.DirectOrigin != "https://n-aabbccdd.nodes.example.com" ||
		heartbeatA.ManagedTLS == nil || heartbeatA.ManagedTLS.Host != "" {
		t.Fatalf("managed_caddy heartbeat settings = %#v", heartbeatA)
	}
	assertNodeDNSRecord(t, provider, "n-aabbccdd", "8.8.8.8", "")
	heartbeatA = sendNodeHeartbeatFrom(t, heartbeatClients[nodeA.NodeID], heartbeatServer.URL, nodeA, "1.1.1.1:1234")
	if heartbeatA.DirectOrigin == nil || *heartbeatA.DirectOrigin != "https://n-aabbccdd.nodes.example.com" {
		t.Fatalf("managed_caddy direct origin = %#v", heartbeatA.DirectOrigin)
	}
	assertNodeDNSRecord(t, provider, "n-aabbccdd", "1.1.1.1", "")

	heartbeatB := sendNodeHeartbeatFrom(t, heartbeatClients[nodeB.NodeID], heartbeatServer.URL, nodeB, "127.0.0.1:1234")
	if heartbeatB.DirectOrigin == nil || *heartbeatB.DirectOrigin != "https://worker.nodes.example.com:28443" ||
		heartbeatB.ManagedTLS == nil || heartbeatB.ManagedTLS.Host != "worker.nodes.example.com" {
		t.Fatalf("managed_builtin heartbeat settings = %#v", heartbeatB)
	}
	if _, ok := provider.LookupNode("worker"); ok {
		t.Fatal("loopback heartbeat address was published")
	}
	settingsB, err := test.server.NodeDirectConfig(nodeB.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if settingsB.TLSPort != DefaultManagedTLSPort {
		t.Fatalf("default managed TLS port = %d", settingsB.TLSPort)
	}
	settingsB.PublicIPv4 = "8.8.4.4"
	settingsB.PublicIPv6 = "2606:4700:4700::1111"
	if err := test.server.SaveNodeDirectSettings(nodeB.NodeID, settingsB); err != nil {
		t.Fatal(err)
	}
	assertNodeDNSRecord(t, provider, "worker", "8.8.4.4", "2606:4700:4700::1111")
	settingsB.TLSPort = 443
	if err := test.server.SaveNodeDirectSettings(nodeB.NodeID, settingsB); err != nil {
		t.Fatal(err)
	}
	if settings, err := test.server.NodeDirectConfig(nodeB.NodeID); err != nil || settings.DirectOrigin != "https://worker.nodes.example.com" {
		t.Fatalf("443 managed direct origin = %#v, %v", settings, err)
	}
	settingsB.DNSLabel = "worker-next"
	if err := test.server.SaveNodeDirectSettings(nodeB.NodeID, settingsB); err != nil {
		t.Fatal(err)
	}
	if _, ok := provider.LookupNode("worker"); ok {
		t.Fatal("old label record remained after label change")
	}
	assertNodeDNSRecord(t, provider, "worker-next", "8.8.4.4", "2606:4700:4700::1111")
	settingsB.DirectMode = DirectModeManual
	settingsB.DirectOrigin = "https://manual.example.com"
	if err := test.server.SaveNodeDirectSettings(nodeB.NodeID, settingsB); err != nil {
		t.Fatal(err)
	}
	if _, ok := provider.LookupNode("worker-next"); ok {
		t.Fatal("managed node record remained after switching to manual mode")
	}
}

func TestNodeACMEDNS01ScopedMTLSAndRealDNSLookup(t *testing.T) {
	test := newCenterTest(t)
	if err := test.server.SaveNodeDNSConfig(NodeDNSConfig{Enabled: true, Zone: "nodes.example.com", NSHost: "ns1.example.com",
		ACMEDirectoryURL: "https://acme.example/directory", ACMEEmail: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	nodeA := test.enroll(t, "aabbccdd", "")
	nodeB := test.enroll(t, "bbccddee", "")
	nodeC := test.enroll(t, "ccddee11", "")
	nodeD := test.enroll(t, "ddeeff22", "")
	for _, entry := range []struct {
		enrollment enrollResponse
		settings   NodeDirectSettings
	}{
		{nodeA, NodeDirectSettings{DirectMode: DirectModeManagedBuiltin, DNSLabel: "alpha"}},
		{nodeB, NodeDirectSettings{DirectMode: DirectModeManagedBuiltin, DNSLabel: "bravo"}},
		{nodeC, NodeDirectSettings{DirectMode: DirectModeManagedCaddy, DNSLabel: "caddy"}},
		{nodeD, NodeDirectSettings{DirectMode: DirectModeManual}},
	} {
		if err := test.server.SaveNodeDirectSettings(entry.enrollment.NodeID, entry.settings); err != nil {
			t.Fatal(err)
		}
	}
	mtlsServer, clients := startNodeMTLSServer(t, test.server, []enrollResponse{nodeA, nodeB, nodeC, nodeD})
	provider := test.server.DNSProvider().(*nodedns.MemoryStore)
	dnsAddr, stopDNS := startLoopbackDNSServer(t, provider)
	defer stopDNS()

	value := strings.Repeat("a", 43)
	if status := postACMEDNS01(t, clients[nodeA.NodeID], mtlsServer.URL, nodeA.NodeID, "present", "alpha.nodes.example.com", value); status != http.StatusNoContent {
		t.Fatalf("authorized present status = %d", status)
	}
	response := queryLoopbackDNS(t, dnsAddr, "_acme-challenge.alpha.nodes.example.com", 16)
	if binary.BigEndian.Uint16(response[6:8]) != 1 || !bytes.Contains(response, []byte(value)) {
		t.Fatalf("DNS TXT present response = %x", response)
	}
	if status := postACMEDNS01(t, clients[nodeA.NodeID], mtlsServer.URL, nodeA.NodeID, "present", "bravo.nodes.example.com", value); status != http.StatusForbidden {
		t.Fatalf("cross-node DNS-01 status = %d", status)
	}
	if status := postACMEDNS01(t, clients[nodeA.NodeID], mtlsServer.URL, nodeA.NodeID, "present", "arbitrary.example.net", value); status != http.StatusForbidden {
		t.Fatalf("arbitrary DNS-01 status = %d", status)
	}
	if values := provider.LookupACMETXT("bravo"); len(values) != 0 {
		t.Fatalf("cross-node TXT mutation changed bravo: %v", values)
	}
	if status := postACMEDNS01(t, clients[nodeC.NodeID], mtlsServer.URL, nodeC.NodeID, "present", "caddy.nodes.example.com", value); status != http.StatusForbidden {
		t.Fatalf("managed_caddy DNS-01 status = %d", status)
	}
	if status := postACMEDNS01(t, clients[nodeD.NodeID], mtlsServer.URL, nodeD.NodeID, "present", "ddeeff22.nodes.example.com", value); status != http.StatusForbidden {
		t.Fatalf("manual DNS-01 status = %d", status)
	}
	if status := postACMEDNS01(t, clients[nodeA.NodeID], mtlsServer.URL, nodeA.NodeID, "present", "alpha.nodes.example.com", "invalid"); status != http.StatusBadRequest {
		t.Fatalf("invalid DNS-01 value status = %d", status)
	}
	if status := postACMEDNS01(t, clients[nodeA.NodeID], mtlsServer.URL, nodeB.NodeID, "present", "bravo.nodes.example.com", value); status != http.StatusUnauthorized {
		t.Fatalf("mismatched certificate status = %d", status)
	}
	unauthBody := `{"action":"present","host":"alpha.nodes.example.com","value":"` + value + `"}`
	unauthResp, unauthErr := clients[""].Post(mtlsServer.URL+"/api/v3/nodes/"+nodeA.NodeID+"/acme-dns01", "application/json", strings.NewReader(unauthBody))
	if unauthErr == nil {
		unauthResp.Body.Close()
		t.Fatalf("unauthenticated mTLS DNS-01 succeeded with HTTP %d", unauthResp.StatusCode)
	}
	if status := postACMEDNS01(t, test.client, test.http.URL, nodeA.NodeID, "present", "alpha.nodes.example.com", value); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated HTTP DNS-01 status = %d", status)
	}
	if status := postACMEDNS01(t, clients[nodeA.NodeID], mtlsServer.URL, nodeA.NodeID, "cleanup", "alpha.nodes.example.com", value); status != http.StatusNoContent {
		t.Fatalf("authorized cleanup status = %d", status)
	}
	response = queryLoopbackDNS(t, dnsAddr, "_acme-challenge.alpha.nodes.example.com", 16)
	if binary.BigEndian.Uint16(response[6:8]) != 0 {
		t.Fatalf("DNS TXT cleanup response = %x", response)
	}
}

func sendNodeHeartbeatFrom(t *testing.T, client *http.Client, baseURL string, node enrollResponse, remoteAddr string) heartbeatResponse {
	t.Helper()
	body, err := json.Marshal(heartbeatRequest{CertSerial: node.CertSerial, Capabilities: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/api/v3/nodes/"+node.NodeID+"/heartbeat", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Test-Observed-Remote-Addr", remoteAddr)
	httpResponse, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer httpResponse.Body.Close()
	if httpResponse.StatusCode != http.StatusOK {
		responseBody, _ := io.ReadAll(httpResponse.Body)
		t.Fatalf("heartbeat status = %d, %s", httpResponse.StatusCode, responseBody)
	}
	var response heartbeatResponse
	if err := json.NewDecoder(httpResponse.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	return response
}

func assertNodeDNSRecord(t *testing.T, provider *nodedns.MemoryStore, label, ipv4, ipv6 string) {
	t.Helper()
	record, ok := provider.LookupNode(label)
	if !ok {
		t.Fatalf("DNS record %q is missing", label)
	}
	if got := resolvedAddressText(record.IPv4); got != ipv4 {
		t.Errorf("DNS record %q IPv4 = %q, want %q", label, got, ipv4)
	}
	if got := resolvedAddressText(record.IPv6); got != ipv6 {
		t.Errorf("DNS record %q IPv6 = %q, want %q", label, got, ipv6)
	}
}

func startNodeMTLSServer(t *testing.T, service *Server, nodes []enrollResponse) (*httptest.Server, map[string]*http.Client) {
	return startNodeMTLSServerHandler(t, service, nodes, service)
}

func startHeartbeatMTLSServer(t *testing.T, service *Server, nodes []enrollResponse) (*httptest.Server, map[string]*http.Client) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = r.Header.Get("X-Test-Observed-Remote-Addr")
		r.Header.Del("X-Test-Observed-Remote-Addr")
		service.ServeHTTP(w, r)
	})
	return startNodeMTLSServerHandler(t, service, nodes, handler)
}

func startNodeMTLSServerHandler(t *testing.T, service *Server, nodes []enrollResponse, handler http.Handler) (*httptest.Server, map[string]*http.Client) {
	t.Helper()
	serverTLS, err := service.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = serverTLS
	server.StartTLS()
	t.Cleanup(server.Close)
	clients := make(map[string]*http.Client)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(nodes[0].CACertPEM)) {
		t.Fatal("center CA certificate could not be loaded")
	}
	for _, node := range nodes {
		certificate, err := tls.X509KeyPair([]byte(node.CertPEM), []byte(node.KeyPEM))
		if err != nil {
			t.Fatal(err)
		}
		clients[node.NodeID] = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
		}}}
	}
	clients[""] = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	return server, clients
}

func postACMEDNS01(t *testing.T, client *http.Client, baseURL, nodeID, action, fqdn, value string) int {
	t.Helper()
	body, err := json.Marshal(struct {
		Action string `json:"action"`
		FQDN   string `json:"fqdn"`
		Value  string `json:"value"`
	}{Action: action, FQDN: fqdn, Value: value})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/api/v3/nodes/"+nodeID+"/acme-dns01", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

func startLoopbackDNSServer(t *testing.T, provider nodedns.Provider) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	packetConn, err := net.ListenPacket("udp", address)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := nodedns.NewServer(provider).ServeConns(ctx, packetConn, listener); err != nil {
			t.Errorf("serve test DNS: %v", err)
		}
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return address, stop
}

func queryLoopbackDNS(t *testing.T, address, name string, recordType uint16) []byte {
	t.Helper()
	connection, err := net.DialTimeout("udp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(2 * time.Second))
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, byte(recordType>>8), byte(recordType), 0, 1)
	if _, err := connection.Write(query); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 2048)
	count, err := connection.Read(response)
	if err != nil {
		t.Fatal(err)
	}
	return response[:count]
}

func TestDNSQueryUsesPublishedManagedNodeAddress(t *testing.T) {
	test := newCenterTest(t)
	if err := test.server.SaveNodeDNSConfig(NodeDNSConfig{Enabled: true, Zone: "nodes.example.com", NSHost: "ns1.example.com"}); err != nil {
		t.Fatal(err)
	}
	node := test.enroll(t, "aabbccdd", "")
	if err := test.server.SaveNodeDirectSettings(node.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedCaddy, PublicIPv4: "8.8.8.8"}); err != nil {
		t.Fatal(err)
	}
	dnsAddr, stopDNS := startLoopbackDNSServer(t, test.server.DNSProvider())
	defer stopDNS()
	response := queryLoopbackDNS(t, dnsAddr, "n-aabbccdd.nodes.example.com", 1)
	if binary.BigEndian.Uint16(response[6:8]) != 1 || !bytes.Contains(response, netip.MustParseAddr("8.8.8.8").AsSlice()) {
		t.Fatalf("managed node A lookup = %x", response)
	}
}

func TestManagedTLSDirectSettingsArePushedThroughNodeTunnel(t *testing.T) {
	test := newCenterTest(t)
	if err := test.server.SaveNodeDNSConfig(NodeDNSConfig{Enabled: true, Zone: "nodes.example.com", NSHost: "ns1.example.com",
		ACMEDirectoryURL: "https://acme.example/directory", ACMEEmail: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	node := test.enroll(t, "aabbccdd", "")
	requests := captureNodeTunnelRequests(t, test.server, node.NodeID)
	if err := test.server.SaveNodeDirectSettings(node.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedBuiltin, DNSLabel: "worker"}); err != nil {
		t.Fatal(err)
	}
	pushed := nextDirectOriginPush(t, requests)
	if pushed.DirectOrigin != "https://worker.nodes.example.com:28443" || pushed.ManagedTLS.Host != "worker.nodes.example.com" ||
		pushed.ManagedTLS.DirectoryURL != "https://acme.example/directory" || pushed.ManagedTLS.Email != "ops@example.com" {
		t.Fatalf("managed_builtin tunnel payload = %#v", pushed)
	}
	if err := test.server.SaveNodeDirectSettings(node.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedCaddy, DNSLabel: "worker"}); err != nil {
		t.Fatal(err)
	}
	pushed = nextDirectOriginPush(t, requests)
	if pushed.DirectOrigin != "https://worker.nodes.example.com" || pushed.ManagedTLS.Host != "" || pushed.ManagedTLS.DirectoryURL != "" || pushed.ManagedTLS.Email != "" {
		t.Fatalf("managed_caddy tunnel payload = %#v", pushed)
	}
}

type directOriginPush struct {
	DirectOrigin string           `json:"direct_origin"`
	ManagedTLS   ManagedTLSConfig `json:"managed_tls"`
}

func captureNodeTunnelRequests(t *testing.T, service *Server, nodeID string) <-chan capturedTunnelRequest {
	t.Helper()
	centerConn, nodeConn := net.Pipe()
	service.tunnelPool(nodeID).add(centerConn)
	requests := make(chan capturedTunnelRequest, 4)
	t.Cleanup(func() { nodeConn.Close() })
	go func() {
		marker := []byte{0}
		if _, err := io.ReadFull(nodeConn, marker); err != nil {
			return
		}
		reader := bufio.NewReader(nodeConn)
		for {
			request, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			body, err := io.ReadAll(request.Body)
			request.Body.Close()
			if err != nil {
				return
			}
			requests <- capturedTunnelRequest{Path: request.URL.Path, Body: body}
			if _, err := io.WriteString(nodeConn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"); err != nil {
				return
			}
		}
	}()
	return requests
}

type capturedTunnelRequest struct {
	Path string
	Body []byte
}

func nextDirectOriginPush(t *testing.T, requests <-chan capturedTunnelRequest) directOriginPush {
	t.Helper()
	for {
		var request capturedTunnelRequest
		select {
		case request = <-requests:
		case <-time.After(3 * time.Second):
			t.Fatal("node tunnel did not receive direct-origin settings")
		}
		if request.Path != "/_center/direct-origin" {
			continue
		}
		var pushed directOriginPush
		if err := json.Unmarshal(request.Body, &pushed); err != nil {
			t.Fatal(err)
		}
		return pushed
	}
}
