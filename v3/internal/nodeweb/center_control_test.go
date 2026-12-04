package nodeweb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
)

func TestCenterActivateCapsuleCrossOSKeepsLogicalSessionOnEphemeralReseal(t *testing.T) {
	node := startTestNode(t)
	certificates := newCenterSyncTestCertificates(t)
	bundle := logicalSessionBundle(t, node)
	center := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v3/capsules/center-session/1" {
			http.NotFound(response, request)
			return
		}
		_, _ = response.Write(bundle)
	}))
	center.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificates.serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: certificates.clientCAs}
	center.StartTLS()
	defer center.Close()
	keyCipher, err := node.store.SealSecret(string(certificates.clientKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := json.Marshal(centerEnrollment{NodeID: "test-node", MTLSURL: center.URL, CertSerial: "serial",
		CertPEM: string(certificates.clientCertificatePEM), KeyCipher: keyCipher, CACertPEM: string(certificates.rootPEM)})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.SetSetting("enrollment_json", string(enrollment)); err != nil {
		t.Fatal(err)
	}
	header, err := capsule.InspectHeader(bytes.NewReader(bundle))
	if err != nil {
		t.Fatal(err)
	}
	dek, err := capsule.UnwrapDEK(header, node.vaultKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	requestBody, _ := json.Marshal(struct {
		OwnerEpoch    uint64 `json:"owner_epoch"`
		StateSeq      uint64 `json:"state_seq"`
		ConfigRev     uint64 `json:"config_rev"`
		DEKHex        string `json:"dek_hex"`
		DisplayDriver string `json:"display_driver"`
	}{OwnerEpoch: 1, StateSeq: 1, ConfigRev: 1, DEKHex: hex.EncodeToString(dek), DisplayDriver: "direct"})
	request := httptest.NewRequest(http.MethodPost, "/_center/browsers/center-session/activate-capsule", bytes.NewReader(requestBody))
	response := httptest.NewRecorder()
	node.internalTunnelHandler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("cross-platform activation = %d %s", response.Code, response.Body.String())
	}
	localCapsule := filepath.Join(node.cfg.Dir, "capsules", "center-session", "seq-00000000000000000001.bpbundle")
	file, err := os.Open(localCapsule)
	if err != nil {
		t.Fatal(err)
	}
	localHeader, err := capsule.InspectHeader(file)
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		t.Fatal(err)
	}
	localDEK, err := capsule.UnwrapDEK(localHeader, node.vaultKey.PrivateKey)
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	defer clear(localDEK)
	openedProfile := t.TempDir()
	opened, openErr := capsule.OpenWithDEK(file, localDEK, openedProfile, capsule.Limits{})
	closeErr := file.Close()
	if openErr != nil || closeErr != nil {
		t.Fatalf("ephemeral local capsule open error=%v close error=%v", openErr, closeErr)
	}
	expected := map[string][]byte{
		"cookies.json":       []byte(`[{"name":"sid","value":"plain-session","domain":"example.test","path":"/","http_only":true,"host_only":true}]`),
		"local_storage.json": []byte(`{"https://example.test":{"token":"local-token"}}`),
	}
	if !reflect.DeepEqual(opened.SessionFiles, expected) {
		t.Fatalf("ephemeral reseal session files = %#v", opened.SessionFiles)
	}
	if _, err := os.Stat(filepath.Join(openedProfile, "engine-data", "foreign-blob")); err == nil {
		t.Fatal("cross-platform engine data was retained")
	}
	if _, err := node.store.GetSetting("pending_session:center-session"); err != nil {
		t.Fatalf("pending session was consumed before browser start: %v", err)
	}
}

func logicalSessionBundle(t *testing.T, node *Server) []byte {
	t.Helper()
	profileDir := t.TempDir()
	foreignFile := filepath.Join(profileDir, "engine-data", "foreign-blob")
	if err := os.MkdirAll(filepath.Dir(foreignFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreignFile, []byte("foreign"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, _ := json.Marshal(noderuntime.BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit"})
	manifest := capsule.Manifest{BrowserID: "center-session", Name: "Cross OS", Engine: "chromix", OriginPlatform: "darwin",
		CacheMode: "ephemeral_cache", Policy: policy, Tags: []string{}}
	files := map[string][]byte{
		"cookies.json":       []byte(`[{"name":"sid","value":"plain-session","domain":"example.test","path":"/","http_only":true,"host_only":true}]`),
		"local_storage.json": []byte(`{"https://example.test":{"token":"local-token"}}`),
	}
	var bundle bytes.Buffer
	vaultPub := capsule.VaultKeyPair{PublicKey: append([]byte(nil), node.vaultKey.PublicKey...)}
	if _, err := capsule.Seal(&bundle, profileDir, files, capsule.SealMeta{BrowserID: "center-session", OwnerEpoch: 1,
		StateSeq: 1, EncKeyID: node.encKeyID}, manifest, vaultPub, node.signer); err != nil {
		t.Fatal(err)
	}
	return bundle.Bytes()
}

func TestCenterDispatchCustomFingerprintSeedAndUpdatePreservation(t *testing.T) {
	node := startTestNode(t)
	directBackend, err := noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{EngineRoot: t.TempDir(), DirectEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	node.cfg.RuntimeBackend = directBackend
	region := fptemplates.RegionTemplate{ID: "region-test", Name: "Test Region", Timezone: "Europe/Paris", Languages: []string{"fr-FR"}}
	display := fptemplates.DisplayTemplate{ID: "display-test", Name: "Test Display", Mode: "fixed", DPR: "fixed-2", Width: 1600, Height: 900}
	fingerprintJSON, _ := json.Marshal(noderuntime.FingerprintConfig{Region: region, Display: display, OSPersona: "linux"})
	request := dispatchedBrowser{BrowserID: "browser-custom", OwnerEpoch: 1, Name: "Custom", Engine: "chromix",
		OSPersona: "linux", DisplayDriver: "direct", RegionID: region.ID, DisplayID: display.ID,
		FingerprintJSON: string(fingerprintJSON), ProxyURL: "http://user:pass@127.0.0.1:3128", ProxySuffixMode: "dot"}
	config, err := node.dispatchedConfig(request)
	if err != nil {
		t.Fatal(err)
	}
	if config.DisplayDriver != "direct" {
		t.Fatalf("dispatched display driver = %q", config.DisplayDriver)
	}
	request.DisplayDriver = ""
	defaultConfig, err := node.dispatchedConfig(request)
	if err != nil || defaultConfig.DisplayDriver != "direct" {
		t.Fatalf("empty display driver default = %q, %v", defaultConfig.DisplayDriver, err)
	}
	request.DisplayDriver = "direct"
	if got := node.activationDisplayDriver("direct", "selkies"); got != "direct" {
		t.Fatalf("direct driver activation selection = %q", got)
	}
	if got := node.activationDisplayDriver("", "selkies"); got != "direct" {
		t.Fatalf("empty activation driver default = %q", got)
	}
	if got := (&Server{}).activationDisplayDriver("", "direct"); got != "selkies" {
		t.Fatalf("empty activation driver without available list = %q", got)
	}
	var first noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(config.FingerprintJSON), &first); err != nil {
		t.Fatal(err)
	}
	if first.Seed == 0 || first.Seed != deterministicSeed(request.BrowserID) || first.Persona.Engine != "chromix" || first.Persona.FingerprintSeed != first.Seed {
		t.Fatalf("dispatched fingerprint defaults = %#v", first)
	}
	if _, err := node.createDispatchedBrowser(request); err != nil {
		t.Fatal(err)
	}
	updatedRegion := fptemplates.RegionTemplate{ID: "region-updated", Name: "Updated Region", Timezone: "Asia/Tokyo", Languages: []string{"ja-JP"}}
	updatedDisplay := fptemplates.DisplayTemplate{ID: "display-updated", Name: "Updated Display", Mode: "fixed", DPR: "fixed-3", Width: 1920, Height: 1080}
	updatedJSON, _ := json.Marshal(noderuntime.FingerprintConfig{Seed: 99, Persona: fptemplates.DeriveRoundPersona("other", "camoufox", "round-2", ""),
		Region: updatedRegion, Display: updatedDisplay, OSPersona: "windows"})
	payload, _ := json.Marshal(map[string]string{"name": "Updated", "display_driver": "direct", "os_persona": "windows",
		"region_id": updatedRegion.ID, "display_id": updatedDisplay.ID, "proxy_mode": "keep", "fingerprint_json": string(updatedJSON),
		"proxy_suffix_mode": "dot", "proxy_ca_pem": "", "cache_mode": "local_cached", "lease_policy": "offline_autonomous"})
	recorder := httptest.NewRecorder()
	requestHTTP := httptest.NewRequest(http.MethodPost, "/_center/browsers/browser-custom/config", strings.NewReader(string(payload)))
	node.internalTunnelHandler().ServeHTTP(recorder, requestHTTP)
	if recorder.Code != http.StatusOK {
		t.Fatalf("custom fingerprint update returned %d: %s", recorder.Code, recorder.Body.String())
	}
	stored, err := node.store.LoadBrowser("browser-custom")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Config.DisplayDriver != "direct" {
		t.Fatalf("updated display driver = %q", stored.Config.DisplayDriver)
	}
	emptyDriverPayload := strings.Replace(string(payload), `"display_driver":"direct"`, `"display_driver":""`, 1)
	emptyDriverResponse := httptest.NewRecorder()
	node.internalTunnelHandler().ServeHTTP(emptyDriverResponse, httptest.NewRequest(http.MethodPost,
		"/_center/browsers/browser-custom/config", strings.NewReader(emptyDriverPayload)))
	if emptyDriverResponse.Code != http.StatusOK {
		t.Fatalf("empty display driver update returned %d: %s", emptyDriverResponse.Code, emptyDriverResponse.Body.String())
	}
	stored, err = node.store.LoadBrowser("browser-custom")
	if err != nil || stored.Config.DisplayDriver != "direct" {
		t.Fatalf("empty display driver update = %q, %v", stored.Config.DisplayDriver, err)
	}
	var after noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(stored.Config.FingerprintJSON), &after); err != nil {
		t.Fatal(err)
	}
	if after.Region.ID != updatedRegion.ID || after.Display.ID != updatedDisplay.ID || after.OSPersona != "windows" ||
		after.Seed != first.Seed || after.Persona != first.Persona {
		t.Fatalf("updated fingerprint = %#v, original %#v", after, first)
	}
	proxyPlain, err := node.store.OpenSecret(stored.Config.ProxyCipher)
	if err != nil {
		t.Fatal(err)
	}
	var proxy proxyConfig
	if err := json.Unmarshal([]byte(proxyPlain), &proxy); err != nil || proxy.UsernameSuffixMode != "dot" {
		t.Fatalf("updated proxy config = %#v, %v", proxy, err)
	}
}

func TestCenterActivateCapsuleRejectsRunningBrowser(t *testing.T) {
	node := startTestNode(t)
	if err := node.store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: "running-restore", OwnerEpoch: 1, StateSeq: 6,
		RunState: "stopped", Config: sqlstore.BrowserConfig{Name: "Existing"}}); err != nil {
		t.Fatal(err)
	}
	if err := node.store.MarkStart("running-restore"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/_center/browsers/running-restore/activate-capsule",
		strings.NewReader(`{"owner_epoch":2,"state_seq":1,"resume_seq":6,"dek_hex":"00"}`))
	response := httptest.NewRecorder()
	node.internalTunnelHandler().ServeHTTP(response, request)
	if response.Code != http.StatusConflict || strings.TrimSpace(response.Body.String()) != "browser is currently running; stop before restore" {
		t.Fatalf("running capsule activation response = %d %q", response.Code, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(node.cfg.Dir, "profiles", "running-restore")); !os.IsNotExist(err) {
		t.Fatalf("running capsule activation touched profile, stat error %v", err)
	}
}

func TestCenterSealForMoveUnstartedBrowser(t *testing.T) {
	node := startTestNode(t)
	if err := node.store.CreateBrowser("unstarted-move", 1); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/_center/browsers/unstarted-move/seal-for-move", strings.NewReader(`{"next_epoch":2}`))
	response := httptest.NewRecorder()
	node.internalTunnelHandler().ServeHTTP(response, request)
	var result struct {
		StateSeq      uint64 `json:"state_seq"`
		CapsuleSHA256 string `json:"capsule_sha256"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.StateSeq != 0 || result.CapsuleSHA256 != "" {
		t.Fatalf("unstarted seal response = %d %s", response.Code, response.Body.String())
	}
	browser, err := node.store.LoadBrowser("unstarted-move")
	if err != nil || !browser.Fenced {
		t.Fatalf("unstarted browser was not fenced = %#v, %v", browser, err)
	}
}

func TestCenterSealForMoveMissingCapsuleDoesNotFence(t *testing.T) {
	node := startTestNode(t)
	if err := node.store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: "missing-capsule-move", OwnerEpoch: 1, StateSeq: 3,
		RunState: "stopped", Config: sqlstore.BrowserConfig{Name: "Missing capsule"}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/_center/browsers/missing-capsule-move/seal-for-move", strings.NewReader(`{"next_epoch":2}`))
	response := httptest.NewRecorder()
	node.internalTunnelHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing capsule response = %d %s", response.Code, response.Body.String())
	}
	browser, err := node.store.LoadBrowser("missing-capsule-move")
	if err != nil || browser.Fenced || browser.OwnerEpoch != 1 {
		t.Fatalf("missing capsule fenced source browser = %#v, %v", browser, err)
	}
}

func TestCenterProxyConnectivityTestLoopback(t *testing.T) {
	node := startTestNode(t)
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	go func() {
		connection, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = bufio.NewReader(connection).ReadString('\n')
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection established\r\n\r\n")
	}()
	host, portText, _ := net.SplitHostPort(proxyListener.Addr().String())
	port, _ := strconv.Atoi(portText)
	body := fmt.Sprintf(`{"protocol":"http","host":%q,"port":%d,"username":"user","password":"pass","username_suffix_mode":"dot"}`, host, port)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/_center/proxies/test", strings.NewReader(body))
	node.internalTunnelHandler().ServeHTTP(recorder, request)
	var result struct {
		OK        bool  `json:"ok"`
		LatencyMs int64 `json:"latency_ms"`
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || !result.OK || result.LatencyMs < 0 {
		t.Fatalf("loopback proxy probe = %d %s", recorder.Code, recorder.Body.String())
	}
	if result.LatencyMs == 0 {
		t.Log("loopback proxy handshake completed within the current timer tick")
	}
}

func TestProxyModeSelectsHTTPS(t *testing.T) {
	if got := proxyMode("https://proxy.example:443"); got != localrelay.ModeHTTPS {
		t.Fatalf("HTTPS proxy mode = %q", got)
	}
}

func TestCenterProxyHTTPSExitIPAndResinSuffix(t *testing.T) {
	node := startTestNode(t)
	exitRequests := make(chan string, 1)
	exitServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		exitRequests <- request.URL.Path
		io.WriteString(response, "203.0.113.7\n")
	}))
	defer exitServer.Close()
	exitRoots := x509.NewCertPool()
	exitCertificate, err := x509.ParseCertificate(exitServer.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	exitRoots.AddCert(exitCertificate)
	previousServerName, previousRoots := probeExitServerName, probeExitRoots
	probeExitServerName, probeExitRoots = "example.com", exitRoots
	t.Cleanup(func() {
		probeExitServerName, probeExitRoots = previousServerName, previousRoots
	})

	proxyCertificateSource := httptest.NewTLSServer(http.NotFoundHandler())
	proxyCertificate := proxyCertificateSource.TLS.Certificates[0]
	proxyCAPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxyCertificate.Certificate[0]}))
	proxyCertificateSource.Close()
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsProxyListener := tls.NewListener(proxyListener, &tls.Config{Certificates: []tls.Certificate{proxyCertificate}})
	defer tlsProxyListener.Close()
	targets := make(chan string, 1)
	authorizations := make(chan string, 1)
	proxyErrors := make(chan error, 1)
	go func() {
		connection, err := tlsProxyListener.Accept()
		if err != nil {
			proxyErrors <- err
			return
		}
		defer connection.Close()
		tlsConnection := connection.(*tls.Conn)
		if err := tlsConnection.Handshake(); err != nil {
			proxyErrors <- err
			return
		}
		reader := bufio.NewReader(tlsConnection)
		requestLine, err := reader.ReadString('\n')
		if err != nil {
			proxyErrors <- err
			return
		}
		requestFields := strings.Fields(requestLine)
		target := ""
		if len(requestFields) >= 2 {
			target = requestFields[1]
		}
		authorization := ""
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				proxyErrors <- err
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
			name, value, found := strings.Cut(line, ":")
			if found && strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
				authorization = strings.TrimSpace(value)
			}
		}
		targets <- target
		authorizations <- authorization
		upstream, err := net.Dial("tcp", exitServer.Listener.Addr().String())
		if err != nil {
			proxyErrors <- err
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(tlsConnection, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			proxyErrors <- err
			return
		}
		finished := make(chan struct{}, 1)
		go func() {
			io.Copy(upstream, reader)
			finished <- struct{}{}
		}()
		io.Copy(tlsConnection, upstream)
		<-finished
	}()
	proxyHost, portText, err := net.SplitHostPort(proxyListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, _ := strconv.Atoi(portText)
	body := fmt.Sprintf(`{"protocol":"https","host":%q,"port":%d,"username":"user","password":"pass","username_suffix_mode":"dot","ca_pem":%q}`,
		proxyHost, proxyPort, proxyCAPEM)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/_center/proxies/test", strings.NewReader(body))
	node.internalTunnelHandler().ServeHTTP(recorder, request)
	var result proxyTestResponse
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || !result.OK || result.ExitIP != "203.0.113.7" {
		t.Fatalf("HTTPS proxy exit probe = %d %s", recorder.Code, recorder.Body.String())
	}
	select {
	case err := <-proxyErrors:
		t.Fatalf("HTTPS proxy test server: %v", err)
	default:
	}
	if path := <-exitRequests; path != "/" {
		t.Fatalf("exit IP request path = %q", path)
	}
	if target := <-targets; target != "api.ipify.org:443" {
		t.Fatalf("HTTPS proxy CONNECT target = %q", target)
	}
	expectedAuthorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("user.probe:pass"))
	if authorization := <-authorizations; authorization != expectedAuthorization {
		t.Fatalf("HTTPS proxy authorization = %q", authorization)
	}
}

func TestCenterProxySOCKS5ExitIPReportsDialAndLatency(t *testing.T) {
	node := startTestNode(t)
	exitServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		io.WriteString(response, "203.0.113.8\n")
	}))
	defer exitServer.Close()
	exitCertificate, err := x509.ParseCertificate(exitServer.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	exitRoots := x509.NewCertPool()
	exitRoots.AddCert(exitCertificate)
	previousServerName, previousRoots := probeExitServerName, probeExitRoots
	probeExitServerName, probeExitRoots = "example.com", exitRoots
	t.Cleanup(func() {
		probeExitServerName, probeExitRoots = previousServerName, previousRoots
	})
	proxyAddress := startSOCKS5ProxyForProbe(t, exitServer.Listener.Addr().String(), false, 60*time.Millisecond)
	proxyHost, portText, err := net.SplitHostPort(proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, _ := strconv.Atoi(portText)
	body := fmt.Sprintf(`{"protocol":"socks5","host":%q,"port":%d}`, proxyHost, proxyPort)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/_center/proxies/test", strings.NewReader(body))
	node.internalTunnelHandler().ServeHTTP(recorder, request)
	var result proxyTestResponse
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || !result.OK || result.ExitIP != "203.0.113.8" {
		t.Fatalf("SOCKS5 proxy exit probe = %d %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"dial_ms":`) {
		t.Fatalf("SOCKS5 probe omitted dial_ms: %s", recorder.Body.String())
	}
	if result.DialMs < 0 || result.LatencyMs < 50 || result.DialMs >= result.LatencyMs {
		t.Fatalf("SOCKS5 probe timing dial=%dms total=%dms", result.DialMs, result.LatencyMs)
	}
}

func TestCenterProxySOCKS5ConnectRejectionIsFailure(t *testing.T) {
	node := startTestNode(t)
	proxyAddress := startSOCKS5ProxyForProbe(t, "", true, 0)
	proxyHost, portText, err := net.SplitHostPort(proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, _ := strconv.Atoi(portText)
	body := fmt.Sprintf(`{"protocol":"socks5","host":%q,"port":%d}`, proxyHost, proxyPort)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/_center/proxies/test", strings.NewReader(body))
	node.internalTunnelHandler().ServeHTTP(recorder, request)
	var result proxyTestResponse
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || result.OK || result.Error == "" || result.DialMs < 0 {
		t.Fatalf("rejected SOCKS5 proxy probe = %d %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"dial_ms":`) {
		t.Fatalf("rejected SOCKS5 probe omitted dial_ms: %s", recorder.Body.String())
	}
}

func startSOCKS5ProxyForProbe(t *testing.T, exitAddress string, reject bool, delay time.Duration) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		var greeting [2]byte
		if _, err := io.ReadFull(connection, greeting[:]); err != nil {
			return
		}
		methods := make([]byte, greeting[1])
		if _, err := io.ReadFull(connection, methods); err != nil {
			return
		}
		time.Sleep(delay)
		if _, err := connection.Write([]byte{5, 0}); err != nil {
			return
		}
		var requestHeader [4]byte
		if _, err := io.ReadFull(connection, requestHeader[:]); err != nil {
			return
		}
		if requestHeader[3] == 3 {
			var length [1]byte
			if _, err := io.ReadFull(connection, length[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, connection, int64(length[0])+2); err != nil {
				return
			}
		}
		if reject {
			_, _ = connection.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		upstream, err := net.Dial("tcp", exitAddress)
		if err != nil {
			return
		}
		defer upstream.Close()
		if _, err := connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, connection)
			close(done)
		}()
		_, _ = io.Copy(connection, upstream)
		_ = connection.Close()
		_ = upstream.Close()
		<-done
	}()
	return listener.Addr().String()
}

func TestCenterProxyConnectRejectionIncludesResinError(t *testing.T) {
	node := startTestNode(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		client, buffered, err := response.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		io.WriteString(buffered, "HTTP/1.1 403 Forbidden\r\nX-Resin-Error: AUTH_FAILED\r\n\r\n")
		buffered.Flush()
	}))
	defer proxy.Close()
	proxyHost, portText, err := net.SplitHostPort(strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, _ := strconv.Atoi(portText)
	body := fmt.Sprintf(`{"protocol":"http","host":%q,"port":%d}`, proxyHost, proxyPort)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/_center/proxies/test", strings.NewReader(body))
	node.internalTunnelHandler().ServeHTTP(recorder, request)
	var result proxyTestResponse
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || result.OK ||
		!strings.Contains(result.Error, "403 Forbidden") || !strings.Contains(result.Error, "X-Resin-Error: AUTH_FAILED") {
		t.Fatalf("rejected proxy probe = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestCenterDirectOriginControlUpdatesAndClears(t *testing.T) {
	node := startTestNode(t)
	handler := node.internalTunnelHandler()

	request := httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(`{"direct_origin":" https://direct.example/// "}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent || node.display.AllowedOrigin() != "https://direct.example" {
		t.Fatalf("direct origin update = %d, %q, %s", recorder.Code, node.display.AllowedOrigin(), recorder.Body.String())
	}
	stored, err := node.store.GetSetting("direct_origin")
	if err != nil || stored != "https://direct.example" {
		t.Fatalf("stored direct origin = %q, %v", stored, err)
	}
	if err := node.store.CreateBrowser("direct-origin-browser", 1); err != nil {
		t.Fatal(err)
	}
	code := node.display.IssueHandoff("direct-origin-browser", "viewer", time.Minute)
	viewer, err := node.display.ExchangeHandoff(code)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/view/direct-origin-browser/_bp/collab", strings.NewReader(`{"action":"end_operation"}`))
	request.Header.Set("Origin", "https://direct.example")
	request.AddCookie(viewer.Cookie)
	recorder = httptest.NewRecorder()
	node.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("direct _bp request returned %d: %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(`{"direct_origin":"https://direct.example/path"}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || node.display.AllowedOrigin() != "https://direct.example" {
		t.Fatalf("invalid direct origin update = %d, %q", recorder.Code, node.display.AllowedOrigin())
	}

	request = httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(`{"direct_origin":""}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent || node.display.AllowedOrigin() != node.defaultOrigin {
		t.Fatalf("direct origin clear = %d, %q", recorder.Code, node.display.AllowedOrigin())
	}
	stored, err = node.store.GetSetting("direct_origin")
	if err != nil || stored != "" {
		t.Fatalf("cleared direct origin = %q, %v", stored, err)
	}
}

type imagePullRuntimeBackend struct {
	noderuntime.RuntimeBackend
	pulled []string
	err    error
}

func (b *imagePullRuntimeBackend) PullConfiguredImages(context.Context) ([]string, error) {
	return b.pulled, b.err
}

func TestCenterUpgradeAndDockerImageTunnelEndpoints(t *testing.T) {
	node := startTestNode(t)
	handler := node.internalTunnelHandler()
	containerized := true
	node.updater = selfupdate.NewUpdater(selfupdate.UpdaterConfig{Component: "node", Containerized: &containerized})
	request := httptest.NewRequest(http.MethodGet, "/_center/upgrade", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	var status struct {
		Capabilities selfupdate.Capabilities  `json:"capabilities"`
		Status       selfupdate.UpgradeStatus `json:"status"`
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &status) != nil || status.Capabilities.Supported || status.Status.Stage != "" {
		t.Fatalf("GET upgrade = %d %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/_center/upgrade", strings.NewReader(`{"url":"https://example.invalid/release.tar.gz"}`))
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), status.Capabilities.Reason) {
		t.Fatalf("POST unsupported upgrade = %d %s", recorder.Code, recorder.Body.String())
	}

	backend := &imagePullRuntimeBackend{pulled: []string{"team/relay:latest", "team/browser:latest"}}
	node.cfg.RuntimeBackend = backend
	request = httptest.NewRequest(http.MethodPost, "/_center/docker/pull-images", nil)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	var result struct {
		Pulled []string `json:"pulled"`
	}
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &result) != nil || !reflect.DeepEqual(result.Pulled, backend.pulled) {
		t.Fatalf("image pull = %d %s", recorder.Code, recorder.Body.String())
	}
	backend.err = errors.New("registry unavailable")
	request = httptest.NewRequest(http.MethodPost, "/_center/docker/pull-images", nil)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway || !strings.Contains(recorder.Body.String(), backend.err.Error()) {
		t.Fatalf("failed image pull = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestStartupUsesOnlyValidStoredDirectOrigin(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		stored   string
		expected string
	}{
		{name: "valid stored origin", stored: "https://stored.example", expected: "https://stored.example"},
		{name: "invalid stored origin", stored: "ftp://stored.example", expected: "http://127.0.0.1"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := sqlstore.OpenNodeStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting("direct_origin", testCase.stored); err != nil {
				store.Close()
				t.Fatal(err)
			}
			server, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1", Backend: "native", Store: store,
				RecoveryPassphrase: "startup origin recovery passphrase"})
			if err != nil {
				store.Close()
				t.Fatal(err)
			}
			defer server.Close()
			if server.display.AllowedOrigin() != testCase.expected {
				t.Fatalf("startup allowed origin = %q, want %q", server.display.AllowedOrigin(), testCase.expected)
			}
		})
	}
}
