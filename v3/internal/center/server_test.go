package center

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/nodeweb"
	"browser-platform/v3/internal/sqlstore"
)

type centerTest struct {
	server *Server
	http   *httptest.Server
	client *http.Client
	now    time.Time
}

func newCenterTest(t *testing.T) *centerTest {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	httpServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: httpServer.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "recovery test passphrase 123", AllowLoopbackCertHeader: true, Now: func() time.Time { return now }})
	if err != nil {
		httpServer.Close()
		t.Fatal(err)
	}
	httpServer.Config.Handler = service
	t.Cleanup(func() {
		httpServer.Close()
		if err := service.Close(); err != nil {
			t.Errorf("close center: %v", err)
		}
	})
	return &centerTest{server: service, http: httpServer, client: httpServer.Client(), now: now}
}

func (test *centerTest) setNow(now time.Time) {
	test.now = now
	test.server.cfg.Now = func() time.Time { return test.now }
}

func (test *centerTest) enroll(t *testing.T, nodeID, mcpURL string) enrollResponse {
	t.Helper()
	if mcpURL != "" {
		mcpURL += "/mcp"
	}
	token := "bpenroll1." + nodeID + "-one-time"
	if err := test.server.store.SaveEnrollToken(token, test.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{byte(len(nodeID))}, 32)
	capabilities, _ := json.Marshal(map[string]string{"mcp_url": mcpURL, "mcp_token": "node-token-" + nodeID, "tier": "docker"})
	body, _ := json.Marshal(enrollRequest{NodeID: nodeID, Name: nodeID, SigPubkey: hex.EncodeToString(key), CapabilitiesJSON: capabilities})
	request, _ := http.NewRequest(http.MethodPost, test.http.URL+"/api/v3/enroll", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := test.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result enrollResponse
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusCreated || result.NodeID != nodeID || result.CertSerial == "" || result.CACertPEM == "" {
		t.Fatalf("enroll response status/body = %d, %#v", response.StatusCode, result)
	}
	return result
}

func (test *centerTest) nodeRequest(t *testing.T, method, path, serial string, body []byte) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, test.http.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Node-Cert-Serial", serial)
	request.Header.Set("Content-Type", "application/json")
	response, err := test.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestEnrollmentReplayAndTwoPhaseCertificateRenewal(t *testing.T) {
	test := newCenterTest(t)
	issued := test.enroll(t, "node-a", "")
	replay, _ := json.Marshal(enrollRequest{NodeID: "node-a", Name: "node-a", SigPubkey: hex.EncodeToString(bytes.Repeat([]byte{7}, 32))})
	replayRequest, _ := http.NewRequest(http.MethodPost, test.http.URL+"/api/v3/enroll", bytes.NewReader(replay))
	replayRequest.Header.Set("Authorization", "Bearer bpenroll1.node-a-one-time")
	replayResponse, err := test.client.Do(replayRequest)
	if err != nil {
		t.Fatal(err)
	}
	if replayResponse.StatusCode != http.StatusUnauthorized {
		body, _ := io.ReadAll(replayResponse.Body)
		replayResponse.Body.Close()
		t.Fatalf("enrollment replay status = %d, body %s", replayResponse.StatusCode, body)
	}
	replayResponse.Body.Close()
	pending, err := test.server.renewNodeCertificate("node-a")
	if err != nil {
		t.Fatal(err)
	}
	oldHeartbeat := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/node-a/heartbeat", issued.CertSerial,
		[]byte(`{"cert_serial":"`+issued.CertSerial+`","capabilities":{},"browsers":[]}`))
	var heartbeat heartbeatResponse
	if err := json.NewDecoder(oldHeartbeat.Body).Decode(&heartbeat); err != nil {
		t.Fatal(err)
	}
	oldHeartbeat.Body.Close()
	if oldHeartbeat.StatusCode != http.StatusOK || heartbeat.PendingCert == nil || heartbeat.PendingCert.Serial != pending.Serial {
		t.Fatalf("old certificate heartbeat status/body = %d, %#v", oldHeartbeat.StatusCode, heartbeat)
	}
	newHeartbeat := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/node-a/heartbeat", pending.Serial,
		[]byte(`{"cert_serial":"`+pending.Serial+`","capabilities":{},"browsers":[]}`))
	newHeartbeat.Body.Close()
	if newHeartbeat.StatusCode != http.StatusOK {
		t.Fatalf("new certificate before ack status = %d", newHeartbeat.StatusCode)
	}
	ack := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/node-a/cert-ack", pending.Serial,
		[]byte(`{"cert_serial":"`+pending.Serial+`"}`))
	ack.Body.Close()
	if ack.StatusCode != http.StatusNoContent {
		t.Fatalf("certificate acknowledgement status = %d", ack.StatusCode)
	}
	oldHeartbeat = test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/node-a/heartbeat", issued.CertSerial,
		[]byte(`{"cert_serial":"`+issued.CertSerial+`","capabilities":{},"browsers":[]}`))
	oldHeartbeat.Body.Close()
	if oldHeartbeat.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old certificate after ack status = %d", oldHeartbeat.StatusCode)
	}
	newHeartbeat = test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/node-a/heartbeat", pending.Serial,
		[]byte(`{"cert_serial":"`+pending.Serial+`","capabilities":{},"browsers":[]}`))
	newHeartbeat.Body.Close()
	if newHeartbeat.StatusCode != http.StatusOK {
		t.Fatalf("new certificate after ack status = %d", newHeartbeat.StatusCode)
	}
}

func TestNodeMTLSHeartbeatAndCapsuleSync(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer httpServer.Close()
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: httpServer.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "recovery test passphrase 123", AllowLoopbackCertHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	httpServer.Config.Handler = service
	test := &centerTest{server: service, http: httpServer, client: httpServer.Client(), now: time.Now()}
	enrolled := test.enroll(t, "node-sync", "")
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtlsServer := httptest.NewUnstartedServer(test.server)
	mtlsServer.TLS = tlsConfig
	mtlsServer.StartTLS()
	defer mtlsServer.Close()

	nodeDir := filepath.Join(t.TempDir(), "node")
	store, err := sqlstore.OpenNodeStore(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	browserID := "browser-sync"
	if err := store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: browserID, OwnerEpoch: 1,
		Config: sqlstore.BrowserConfig{Name: "Sync browser", Engine: "chromix", DisplayDriver: "xvnc",
			LeasePolicy: "strict_lease", TagsJSON: `["integration","sync"]`}}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.MarkStart(browserID); err != nil {
		store.Close()
		t.Fatal(err)
	}
	stateSeq, err := store.BeginLocalSeal(browserID)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	profileDir := filepath.Join(nodeDir, "test-profile")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Cookies"), []byte("capsule-sync"), 0o600); err != nil {
		store.Close()
		t.Fatal(err)
	}
	vaultPublic, err := hex.DecodeString(enrolled.CenterVaultPub)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	capsulePath := filepath.Join(nodeDir, "pending.bpbundle")
	capsuleFile, err := os.Create(capsulePath)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	_, err = capsule.Seal(capsuleFile, profileDir, nil,
		capsule.SealMeta{BrowserID: browserID, OwnerEpoch: 1, StateSeq: stateSeq, EncKeyID: enrolled.CenterEncKeyID},
		capsule.Manifest{BrowserID: browserID, Name: "Sync browser", Engine: "chromix"},
		capsule.VaultKeyPair{PublicKey: vaultPublic, CenterPublicKey: vaultPublic}, capsule.Signer{SigKeyID: "node-sync-key", PrivateKey: signerKey})
	if err != nil {
		capsuleFile.Close()
		store.Close()
		t.Fatal(err)
	}
	if err := capsuleFile.Close(); err != nil {
		store.Close()
		t.Fatal(err)
	}
	capsuleBytes, err := os.ReadFile(capsulePath)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	digest := sha256.Sum256(capsuleBytes)
	if err := store.CompleteLocalSeal(browserID, stateSeq, capsulePath, hex.EncodeToString(digest[:])); err != nil {
		store.Close()
		t.Fatal(err)
	}
	keyCipher, err := store.SealSecret(enrolled.KeyPEM)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	enrollmentJSON, err := json.Marshal(struct {
		CenterURL      string `json:"center_url"`
		NodeID         string `json:"node_id"`
		SigPubKey      string `json:"sig_public_key"`
		Enrolled       int64  `json:"enrolled_at"`
		MTLSURL        string `json:"mtls_url"`
		CertSerial     string `json:"cert_serial"`
		CertPEM        string `json:"cert_pem"`
		KeyCipher      []byte `json:"key_cipher"`
		CACertPEM      string `json:"ca_cert_pem"`
		CenterVaultPub string `json:"center_vault_pub_hex"`
	}{CenterURL: test.http.URL, NodeID: enrolled.NodeID, SigPubKey: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		Enrolled: time.Now().Unix(), MTLSURL: mtlsServer.URL, CertSerial: enrolled.CertSerial, CertPEM: enrolled.CertPEM,
		KeyCipher: keyCipher, CACertPEM: enrolled.CACertPEM, CenterVaultPub: enrolled.CenterVaultPub})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.SetSetting("enrollment_json", string(enrollmentJSON)); err != nil {
		store.Close()
		t.Fatal(err)
	}
	node, err := nodeweb.New(nodeweb.Config{Dir: nodeDir, PanelOrigin: "http://127.0.0.1:17980", Backend: "native",
		Store: store, RecoveryPassphrase: "node test recovery passphrase"})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	defer func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node server: %v", err)
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		browser, err := test.server.store.GetBrowser(browserID)
		if err == nil && browser.LatestStateSeq == stateSeq && browser.SnapshotJSON != "" {
			capsules, err := store.ListCapsules(browserID)
			if err == nil && capsules[0].CenterSynced {
				if browser.OwnerNodeID != enrolled.NodeID || browser.LeaseDeadlineUnix != 0 || !strings.Contains(browser.SnapshotJSON, "Sync browser") {
					t.Fatalf("synced center browser = %#v", browser)
				}
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	browser, err := test.server.store.GetBrowser(browserID)
	t.Fatalf("mTLS sync did not register browser and upload capsule: %#v, %v", browser, err)
}

func TestManagedNodeActionsReturnReadableTunnelErrors(t *testing.T) {
	test := newCenterTest(t)
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtlsServer := httptest.NewUnstartedServer(test.server)
	mtlsServer.TLS = tlsConfig
	mtlsServer.StartTLS()
	t.Cleanup(func() { mtlsServer.Close() })
	enrollment := test.enroll(t, "readable-error-node", "")
	_, nodeStore, _, _ := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollment, true)
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node did not establish its mTLS tunnel")
	}
	if err := test.server.store.RecordNodeHeartbeat(enrollment.NodeID, time.Now().Unix(),
		`{"display_drivers":["xvnc","selkies"],"installed_engines":[{"engine":"chromix","version":"test"}]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := test.server.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "readable-error-browser", OwnerNodeID: enrollment.NodeID,
		Name: "Readable error browser", Engine: "chromix", DisplayDriver: "xvnc"}); err != nil {
		t.Fatal(err)
	}
	_, err = test.server.RunFingerprintCheck(context.Background(), "readable-error-browser")
	if err == nil || !strings.Contains(err.Error(), "node fingerprint check returned HTTP 502: fingerprint probe failed: browser is not running") {
		t.Fatalf("fingerprint check tunnel error = %v", err)
	}
	if err := nodeStore.MarkStart("readable-error-browser"); err != nil {
		t.Fatal(err)
	}
	if err := test.server.DeleteManagedBrowser("readable-error-browser"); err == nil ||
		!strings.Contains(err.Error(), "node browser delete returned HTTP 409: browser must be stopped") {
		t.Fatalf("browser delete tunnel error = %v", err)
	}
}

func TestLiveMoveAndGlobalMCPFollowsOwner(t *testing.T) {
	nodeA := newNodeMCP(t, "node-a")
	nodeB := newNodeMCP(t, "node-b")
	test := newCenterTest(t)
	a := test.enroll(t, "node-a", nodeA.URL)
	b := test.enroll(t, "node-b", nodeB.URL)
	if err := test.server.store.CreateBrowser("browser-move", "node-a", "strict_lease", test.now.Unix()+180); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.UpdateBrowserSnapshot("browser-move", test.now.Unix()+180, 0, "", "", `{"name":"Move test","engine":"chromix"}`); err != nil {
		t.Fatal(err)
	}
	client, csrf := test.login(t)
	move := url.Values{"csrf": {csrf}, "target_node_id": {"node-b"}}
	response := postForm(t, client, test.http.URL+"/browsers/browser-move/move", move)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("move status = %d", response.StatusCode)
	}
	browser, err := test.server.store.GetBrowser("browser-move")
	if err != nil || browser.OwnerNodeID != "node-b" || browser.OwnerEpoch != 2 {
		t.Fatalf("moved browser = %#v, %v", browser, err)
	}
	if err := test.server.store.SaveMCPToken("bpai1.test-center-token", `{"browser_id":"*"}`); err != nil {
		t.Fatal(err)
	}
	mcpClient, session := initializeCenterMCP(t, test.http.URL, "bpai1.test-center-token", client)
	requestBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_status","arguments":{"browser_id":"browser-move"}}}`
	mcpRequest, _ := http.NewRequest(http.MethodPost, test.http.URL+"/mcp", strings.NewReader(requestBody))
	mcpRequest.Header.Set("Authorization", "Bearer bpai1.test-center-token")
	mcpRequest.Header.Set("Mcp-Session-Id", session)
	mcpRequest.Header.Set("Content-Type", "application/json")
	mcpResponse, err := mcpClient.Do(mcpRequest)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(mcpResponse.Body)
	mcpResponse.Body.Close()
	if mcpResponse.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), "node-b") || strings.Contains(string(mcpBody), "node-a") {
		t.Fatalf("routed MCP response = %d %s (source serials %q/%q)", mcpResponse.StatusCode, mcpBody, a.CertSerial, b.CertSerial)
	}
}

func TestStrictFailoverRecoveryAndStaleHeartbeatFence(t *testing.T) {
	test := newCenterTest(t)
	test.enroll(t, "node-a", "")
	b := test.enroll(t, "node-b", "")
	c := test.enroll(t, "node-c", "")
	deadline := test.now.Unix() + 180
	if err := test.server.store.CreateBrowser("browser-recovery", "node-a", "strict_lease", deadline); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.StartMigration("seed-move", "browser-recovery", "node-b"); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.MarkMigrationSourceSealed("seed-move", 1, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.MarkMigrationSourceFenced("seed-move"); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.ActivateMigrationTarget("seed-move"); err != nil {
		t.Fatal(err)
	}
	profile := t.TempDir()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	capsulePath := filepath.Join(test.server.cfg.Dir, "capsules", "browser-recovery", "1.bpbundle")
	if err := os.MkdirAll(filepath.Dir(capsulePath), 0o700); err != nil {
		t.Fatal(err)
	}
	bundle, err := os.Create(capsulePath)
	if err != nil {
		t.Fatal(err)
	}
	vaultPublic := capsule.VaultKeyPair{PublicKey: append([]byte(nil), test.server.vaultKey.PublicKey...), CenterPublicKey: append([]byte(nil), test.server.vaultKey.PublicKey...), PassSlot: test.server.vaultKey.PassSlot}
	_, err = capsule.Seal(bundle, profile, nil, capsule.SealMeta{BrowserID: "browser-recovery", OwnerEpoch: 1, StateSeq: 1, EncKeyID: test.server.encKeyID},
		capsule.Manifest{BrowserID: "browser-recovery", Name: "Recovery", Engine: "chromix"}, vaultPublic, capsule.Signer{SigKeyID: "test-signer", PrivateKey: private})
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.UpdateBrowserSnapshot("browser-recovery", deadline, 1, capsulePath, "sha256", `{}`); err != nil {
		t.Fatal(err)
	}
	client, csrf := test.login(t)
	failover := url.Values{"csrf": {csrf}, "target_node_id": {"node-c"}}
	response := postForm(t, client, test.http.URL+"/browsers/browser-recovery/failover", failover)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("early failover status = %d", response.StatusCode)
	}
	test.setNow(time.Unix(deadline+29, 0))
	response = postForm(t, client, test.http.URL+"/browsers/browser-recovery/failover", failover)
	response.Body.Close()
	browser, _ := test.server.store.GetBrowser("browser-recovery")
	if browser.OwnerNodeID != "node-b" || browser.OwnerEpoch != 2 {
		t.Fatalf("browser moved before lease grace elapsed = %s/%d", browser.OwnerNodeID, browser.OwnerEpoch)
	}
	if _, err := test.server.store.FailoverBrowser("browser-recovery", "node-c", test.now.Unix(), false); err == nil {
		t.Fatal("strict lease failover succeeded before deadline plus grace")
	}
	test.setNow(time.Unix(deadline+30, 0))
	if epoch, err := test.server.store.FailoverBrowser("browser-recovery", "node-c", test.now.Unix(), false); err != nil || epoch != 3 {
		t.Fatalf("strict failover epoch = %d, %v", epoch, err)
	}
	recovery := test.nodeRequest(t, http.MethodPost, "/api/v3/recovery-dek", c.CertSerial,
		[]byte(`{"browser_id":"browser-recovery","node_id":"node-c","owner_epoch":3}`))
	var recovered struct {
		DEKHex string `json:"dek_hex"`
	}
	recoveryBody, _ := io.ReadAll(recovery.Body)
	if err := json.Unmarshal(recoveryBody, &recovered); err != nil {
		t.Fatalf("recovery JSON decode: %v body=%s status=%d", err, recoveryBody, recovery.StatusCode)
	}
	recovery.Body.Close()
	dek, err := hex.DecodeString(recovered.DEKHex)
	if recovery.StatusCode != http.StatusOK || err != nil || len(dek) != 32 {
		t.Fatalf("recovery DEK response = %d, %q, %v", recovery.StatusCode, recovered.DEKHex, err)
	}
	stale := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/node-b/heartbeat", b.CertSerial,
		[]byte(`{"cert_serial":"`+b.CertSerial+`","capabilities":{},"browsers":[{"browser_id":"browser-recovery","owner_epoch":2,"max_seen_epoch":2}]}`))
	var heartbeat heartbeatResponse
	if err := json.NewDecoder(stale.Body).Decode(&heartbeat); err != nil {
		t.Fatal(err)
	}
	stale.Body.Close()
	if stale.StatusCode != http.StatusOK || len(heartbeat.FencedBrowsers) != 1 || heartbeat.FencedBrowsers[0] != "browser-recovery" {
		t.Fatalf("stale heartbeat response = %d, %#v", stale.StatusCode, heartbeat)
	}
}

func TestConfigConflictShownAndResolved(t *testing.T) {
	test := newCenterTest(t)
	node := test.enroll(t, "node-a", "")
	if err := test.server.store.CreateBrowser("browser-conflict", "node-a", "strict_lease", test.now.Unix()+180); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SyncBrowserConfig("browser-conflict", 1, 0, 1, "op-center", `{"name":"center"}`); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SyncBrowserConfig("browser-conflict", 1, 0, 1, "op-node", `{"name":"node"}`); err != sqlstore.ErrConfigConflict {
		t.Fatalf("offline config conflict = %v", err)
	}
	client, csrf := test.login(t)
	page, err := client.Get(test.http.URL + "/browsers/browser-conflict")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if page.StatusCode != http.StatusOK || !bytes.Contains(pageBody, []byte("config_conflict")) || !bytes.Contains(pageBody, []byte("node")) {
		t.Fatalf("conflict detail page status/body = %d, %s", page.StatusCode, pageBody)
	}
	resolution := url.Values{"csrf": {csrf}, "op_id": {"op-node"}, "resolution": {"accept_node"}}
	response := postForm(t, client, test.http.URL+"/browsers/browser-conflict/resolve-conflict", resolution)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("conflict resolution status = %d", response.StatusCode)
	}
	browser, err := test.server.store.GetBrowser("browser-conflict")
	if err != nil || browser.ConfigRev != 2 || !strings.Contains(browser.SnapshotJSON, "node") {
		t.Fatalf("resolved conflict state = %#v, %v (node %s)", browser, err, node.CertSerial)
	}
}

func newNodeMCP(t *testing.T, nodeID string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request centerRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad JSON", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if request.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "node-session-"+nodeID)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"%s"}],"isError":false}}`, nodeID)
	}))
}

func (test *centerTest) login(t *testing.T) (*http.Client, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: test.http.Client().Transport, Jar: jar}
	form := url.Values{"password": {"center-test-password"}}
	response, err := client.PostForm(test.http.URL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	page, err := client.Get(test.http.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(page.Body)
	page.Body.Close()
	csrf := csrfFromHTML(string(body))
	if page.StatusCode != http.StatusOK || csrf == "" {
		t.Fatalf("authenticated nodes page status/csrf = %d/%q", page.StatusCode, csrf)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, csrf
}

func csrfFromHTML(body string) string {
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	return match[1]
}

func postForm(t *testing.T, client *http.Client, endpoint string, form url.Values) *http.Response {
	t.Helper()
	response, err := client.PostForm(endpoint, form)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func initializeCenterMCP(t *testing.T, endpoint, token string, client *http.Client) (*http.Client, string) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, endpoint+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	session := response.Header.Get("Mcp-Session-Id")
	response.Body.Close()
	if response.StatusCode != http.StatusOK || session == "" {
		t.Fatalf("center MCP initialize = %d %q", response.StatusCode, session)
	}
	return client, session
}

func TestCenterTunnelDisplayChildProcess(t *testing.T) {
	if os.Getenv("BP_CENTER_TEST_DISPLAY_CHILD") != "1" {
		return
	}
	socketPath := os.Getenv("SELKIES_VIEW_SOCKET")
	if socketPath == "" {
		socketPath = os.Getenv("DISPLAY_SOCKET")
	}
	_ = os.Remove(socketPath)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serveCenterTunnelView(conn)
			}()
		}
	}()
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	<-interrupt
	signal.Stop(interrupt)
	listener.Close()
}

func TestCenterTunnelBrowserChildProcess(t *testing.T) {
	if os.Getenv("BP_CENTER_TEST_BROWSER_CHILD") != "1" {
		return
	}
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	<-interrupt
	signal.Stop(interrupt)
}

func centerTunnelNativeBackend(t *testing.T, dir string, selkiesAvailable bool) (*noderuntime.NativeBackend, string) {
	t.Helper()
	engineRoot := filepath.Join(dir, "engines")
	engineDir := filepath.Join(engineRoot, "chromix")
	if err := os.MkdirAll(engineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	childBinary := os.Getenv("BP_CENTER_TEST_CHILD_BINARY")
	if childBinary == "" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		childBinary = executable
	}
	displayCommand := filepath.Join(dir, "display-child")
	displayScript := fmt.Sprintf("#!/bin/sh\nexec env BP_CENTER_TEST_DISPLAY_CHILD=1 %q -test.run=TestCenterTunnelDisplayChildProcess\n", childBinary)
	if err := os.WriteFile(displayCommand, []byte(displayScript), 0o700); err != nil {
		t.Fatal(err)
	}
	xvncDisplayCommand := filepath.Join(dir, "xvnc-display-child")
	xvncDisplayScript := fmt.Sprintf("#!/bin/sh\nexec env BP_CENTER_TEST_DISPLAY_CHILD=1 %q -test.run=TestCenterTunnelDisplayChildProcess\n", childBinary)
	if err := os.WriteFile(xvncDisplayCommand, []byte(xvncDisplayScript), 0o700); err != nil {
		t.Fatal(err)
	}
	browserScript := fmt.Sprintf("#!/bin/sh\nif [ ! -f \"$BP_PROFILE_DIR/Cookies\" ]; then printf 'e2e-profile-cookie' > \"$BP_PROFILE_DIR/Cookies\"; fi\nexec env BP_CENTER_TEST_BROWSER_CHILD=1 %q -test.run=TestCenterTunnelBrowserChildProcess\n", childBinary)
	if err := os.WriteFile(filepath.Join(engineDir, "chrome"), []byte(browserScript), 0o700); err != nil {
		t.Fatal(err)
	}
	var selkiesCommand noderuntime.CommandConfig
	if selkiesAvailable {
		selkiesCommand = noderuntime.CommandConfig{Executable: displayCommand}
	}
	backend, err := noderuntime.NewNativeBackend(noderuntime.NativeBackendConfig{
		EngineRoot: engineRoot, SelkiesCommand: selkiesCommand,
		XvncCommand: noderuntime.CommandConfig{Executable: xvncDisplayCommand},
	})
	if err != nil {
		t.Fatal(err)
	}
	return backend, engineRoot
}

func serveCenterTunnelView(conn net.Conn) {
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	if request.Header.Get("master-token") == "" && os.Getenv("BP_CENTER_TEST_ALLOW_SESSION_VIEW") != "1" {
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if strings.EqualFold(request.Header.Get("Upgrade"), "websocket") {
		key := request.Header.Get("Sec-WebSocket-Key")
		acceptHash := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(acceptHash[:]))
		var header [2]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil || header[1]&0x80 == 0 || header[1]&0x7f > 125 {
			return
		}
		mask := make([]byte, 4)
		payload := make([]byte, int(header[1]&0x7f))
		if _, err := io.ReadFull(reader, mask); err != nil {
			return
		}
		if _, err := io.ReadFull(reader, payload); err != nil {
			return
		}
		for index := range payload {
			payload[index] ^= mask[index%4]
		}
		_, _ = conn.Write([]byte{0x81, byte(len(payload))})
		_, _ = conn.Write(payload)
		return
	}
	if request.URL.Path == "/" {
		if request.Header.Get("If-None-Match") != "" || request.Header.Get("If-Modified-Since") != "" {
			_, _ = io.WriteString(conn, "HTTP/1.1 304 Not Modified\r\nETag: \"view-root\"\r\nCache-Control: max-age=3600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		body := "<!doctype html><html><body><main>view</main></body></html>"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nETag: \"view-root\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nCache-Control: max-age=3600\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	body := "view:" + request.URL.Path
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

type centerTunnelNodeOptions struct {
	PullImages              func(context.Context) ([]string, error)
	SelfUpdateExecutable    string
	SelfUpdateContainerized *bool
}

type centerTunnelPullBackend struct {
	noderuntime.RuntimeBackend
	pullImages func(context.Context) ([]string, error)
}

func (b *centerTunnelPullBackend) PullConfiguredImages(ctx context.Context) ([]string, error) {
	return b.pullImages(ctx)
}

func startCenterTunnelNode(t *testing.T, panelURL, mtlsURL string, enrollment enrollResponse, selkiesAvailable bool, options ...centerTunnelNodeOptions) (*nodeweb.Server, *sqlstore.NodeStore, *httptest.Server, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bpe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	nativeBackend, engineRoot := centerTunnelNativeBackend(t, dir, selkiesAvailable)
	var backend noderuntime.RuntimeBackend = nativeBackend
	nodeOptions := centerTunnelNodeOptions{}
	if len(options) > 0 {
		nodeOptions = options[0]
	}
	if nodeOptions.PullImages != nil {
		backend = &centerTunnelPullBackend{RuntimeBackend: backend, pullImages: nodeOptions.PullImages}
	}
	store, err := sqlstore.OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	initializer, err := nodeweb.New(nodeweb.Config{Dir: dir, PanelOrigin: "http://127.0.0.1:17980", Backend: "native", EngineRoot: engineRoot, Store: store,
		RecoveryPassphrase: "node e2e recovery passphrase", RuntimeBackend: backend,
		SelfUpdateExecutable: nodeOptions.SelfUpdateExecutable, SelfUpdateContainerized: nodeOptions.SelfUpdateContainerized})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := initializer.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = sqlstore.OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	keyCipher, err := store.SealSecret(enrollment.KeyPEM)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	encoded, err := json.Marshal(struct {
		CenterURL      string `json:"center_url"`
		NodeID         string `json:"node_id"`
		MTLSURL        string `json:"mtls_url"`
		CertSerial     string `json:"cert_serial"`
		CertPEM        string `json:"cert_pem"`
		KeyCipher      []byte `json:"key_cipher"`
		CACertPEM      string `json:"ca_cert_pem"`
		CenterVaultPub string `json:"center_vault_pub_hex"`
	}{CenterURL: panelURL, NodeID: enrollment.NodeID, MTLSURL: mtlsURL, CertSerial: enrollment.CertSerial,
		CertPEM: enrollment.CertPEM, KeyCipher: keyCipher, CACertPEM: enrollment.CACertPEM, CenterVaultPub: enrollment.CenterVaultPub})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.SetSetting("enrollment_json", string(encoded)); err != nil {
		store.Close()
		t.Fatal(err)
	}
	node, err := nodeweb.New(nodeweb.Config{Dir: dir, PanelOrigin: "http://127.0.0.1:17980", Backend: "native", EngineRoot: engineRoot, Store: store,
		RecoveryPassphrase: "node e2e recovery passphrase", RuntimeBackend: backend,
		SelfUpdateExecutable: nodeOptions.SelfUpdateExecutable, SelfUpdateContainerized: nodeOptions.SelfUpdateContainerized})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(node)
	t.Cleanup(func() {
		httpServer.Close()
		if err := node.Close(); err != nil {
			t.Errorf("close tunnel node %s: %v", enrollment.NodeID, err)
		}
	})
	return node, store, httpServer, dir
}

func openCenterTunnelWebSocket(t *testing.T, address, origin, cookie string) (net.Conn, *bufio.Reader, *http.Response) {
	return openCenterTunnelWebSocketWithTimeout(t, address, origin, cookie, 10*time.Second)
}

func openCenterTunnelWebSocketWithTimeout(t *testing.T, address, origin, cookie string, timeout time.Duration) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, reader, response, err := dialCenterTunnelWebSocket(address, origin, cookie, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return conn, reader, response
}

func dialCenterTunnelWebSocket(address, origin, cookie string, timeout time.Duration) (net.Conn, *bufio.Reader, *http.Response, error) {
	return dialCenterTunnelWebSocketPath(address, origin, cookie, "/view/browser-managed/stream", timeout)
}

func dialCenterTunnelWebSocketPath(address, origin, cookie, path string, timeout time.Duration) (net.Conn, *bufio.Reader, *http.Response, error) {
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString([]byte("center-tunnel-test-key"))
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: %s\r\nCookie: %s\r\n\r\n", path, address, key, origin, cookie)
	if err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	return conn, reader, response, nil
}

func sendAndReadCenterTunnelFrame(t *testing.T, conn net.Conn, reader *bufio.Reader) {
	t.Helper()
	mask := [4]byte{1, 2, 3, 4}
	_, err := conn.Write([]byte{0x81, 0x81, mask[0], mask[1], mask[2], mask[3], 'x' ^ mask[0]})
	if err != nil {
		t.Fatal(err)
	}
	var frame [3]byte
	if _, err := io.ReadFull(reader, frame[:]); err != nil {
		t.Fatal(err)
	}
	if frame != [3]byte{0x81, 1, 'x'} {
		t.Fatalf("websocket echo frame = %v", frame)
	}
}

func TestManagedTunnelViewMoveAndPendingDispatchEndToEnd(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", executable)
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center e2e recovery passphrase"})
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
	enrollmentA := test.enroll(t, "node-a", "")
	enrollmentB := test.enroll(t, "node-b", "")
	enrollmentC := test.enroll(t, "node-c", "")
	nodeA, storeA, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollmentA, true)
	if !waitForNodeTunnels(t, service, "node-a") {
		t.Fatal("source node did not establish its mTLS tunnel")
	}
	pending, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-pending", OwnerNodeID: "node-b", Name: "Pending browser", Engine: "chromix"})
	if err != nil || pending.LatestStateSeq != 0 {
		t.Fatalf("offline browser registration = %#v, %v", pending, err)
	}
	nodeB, storeB, httpB, nodeBDir := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollmentB, true)
	nodeC, storeC, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollmentC, false)
	if !waitForNodeTunnels(t, service, "node-a", "node-b", "node-c") {
		t.Fatal("all nodes did not establish mTLS tunnels")
	}
	waitForNodeBrowser(t, storeB, "browser-pending")
	if err := service.SaveNodeEngine(context.Background(), "node-b", "chromix", "test", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.store.RecordNodeHeartbeat("node-b", time.Now().Unix(), `{"display_drivers":["xvnc"],"installed_engines":[{"engine":"chromix","version":"test"}]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-never-started", OwnerNodeID: "node-a",
		Name: "Never started", Engine: "chromix", DisplayDriver: "selkies", RegionID: "region-us", DisplayID: "auto"}); err != nil {
		t.Fatal(err)
	}
	if err := service.LiveMoveManagedBrowser("browser-never-started", "node-b"); err != nil {
		t.Fatalf("move unstarted browser over mTLS: %v", err)
	}
	unstartedCenter, err := service.store.GetBrowser("browser-never-started")
	if err != nil || unstartedCenter.OwnerNodeID != "node-b" || unstartedCenter.LatestStateSeq != 0 {
		t.Fatalf("unstarted moved center browser = %#v, %v", unstartedCenter, err)
	}
	unstartedSource, err := storeA.LoadBrowser("browser-never-started")
	if err != nil || !unstartedSource.Fenced {
		t.Fatalf("unstarted source was not fenced = %#v, %v", unstartedSource, err)
	}
	unstartedTarget, err := storeB.LoadBrowser("browser-never-started")
	if err != nil || unstartedTarget.StateSeq != 0 || unstartedTarget.Config.Name != "Never started" {
		t.Fatalf("unstarted target did not receive configuration = %#v, %v", unstartedTarget, err)
	}

	_, err = service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-managed", OwnerNodeID: "node-a",
		Name: "Managed browser", Engine: "chromix", RegionID: "region-us", DisplayID: "auto", Tags: []string{"e2e"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartManagedBrowser("browser-managed", ""); err != nil {
		t.Fatalf("remote start failed: %v", err)
	}
	client, csrf := test.login(t)
	pageURL, _ := url.Parse(panel.URL)
	centerCookie := ""
	for _, cookie := range client.Jar.Cookies(pageURL) {
		if cookie.Name == "bp_center_session" {
			centerCookie = cookie.Name + "=" + cookie.Value
		}
	}
	if centerCookie == "" {
		t.Fatal("center login did not set its session cookie")
	}
	viewResponse, err := client.Get(panel.URL + "/view/browser-managed/resource")
	if err != nil {
		t.Fatal(err)
	}
	viewBody, err := io.ReadAll(viewResponse.Body)
	viewResponse.Body.Close()
	if err != nil || viewResponse.StatusCode != http.StatusOK || string(viewBody) != "view:/resource" {
		t.Fatalf("center HTTP view = %d %q, %v", viewResponse.StatusCode, viewBody, err)
	}
	rootRequest, err := http.NewRequest(http.MethodGet, panel.URL+"/view/browser-managed/", nil)
	if err != nil {
		t.Fatal(err)
	}
	rootRequest.Header.Set("If-None-Match", `"view-root"`)
	rootRequest.Header.Set("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT")
	rootResponse, err := client.Do(rootRequest)
	if err != nil {
		t.Fatal(err)
	}
	rootBody, err := io.ReadAll(rootResponse.Body)
	rootResponse.Body.Close()
	if err != nil || rootResponse.StatusCode != http.StatusOK || rootResponse.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(string(rootBody), `./_bp/collab.js`) || !strings.Contains(string(rootBody), `./_bp/cred_widget.js`) {
		t.Fatalf("center root view = %d, cache %q, body %q, %v", rootResponse.StatusCode, rootResponse.Header.Get("Cache-Control"), rootBody, err)
	}
	address := pageURL.Host
	forbidden, _, forbiddenResponse := openCenterTunnelWebSocket(t, address, "https://evil.example", centerCookie)
	if forbiddenResponse.StatusCode != http.StatusForbidden {
		forbidden.Close()
		t.Fatalf("untrusted websocket origin returned %d", forbiddenResponse.StatusCode)
	}
	forbiddenResponse.Body.Close()
	forbidden.Close()
	websocket, reader, websocketResponse := openCenterTunnelWebSocket(t, address, panel.URL, centerCookie)
	if websocketResponse.StatusCode != http.StatusSwitchingProtocols {
		websocket.Close()
		t.Fatalf("center websocket status = %d", websocketResponse.StatusCode)
	}
	sendAndReadCenterTunnelFrame(t, websocket, reader)
	logout, err := client.PostForm(panel.URL+"/logout", url.Values{"csrf": {csrf}})
	if err != nil {
		websocket.Close()
		t.Fatal(err)
	}
	logout.Body.Close()
	if logout.StatusCode != http.StatusSeeOther {
		websocket.Close()
		t.Fatalf("logout status = %d", logout.StatusCode)
	}
	_ = websocket.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := reader.ReadByte(); err == nil {
		websocket.Close()
		t.Fatal("logout left its center WebSocket open")
	}
	websocket.Close()

	settings := NodeDirectSettings{DirectOrigin: "https://direct.example", PreferDirect: true}
	if err := service.SaveNodeSettings("node-a", settings.DirectOrigin, settings.PreferDirect, 0); err != nil {
		t.Fatal(err)
	}
	if actual, err := service.NodeDirectConfig("node-a"); err != nil || actual != settings {
		t.Fatalf("node direct settings = %#v, %v", actual, err)
	}
	ticket, err := service.IssueDirectViewTicket("node-a", "browser-managed", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	directJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	directHTTPS := httptest.NewTLSServer(nodeA)
	defer directHTTPS.Close()
	directClient := directHTTPS.Client()
	directClient.Jar = directJar
	directClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := url.Values{"ticket": {ticket}}
	directHandoff, err := directClient.PostForm(directHTTPS.URL+"/view/center-handoff", form)
	if err != nil {
		t.Fatal(err)
	}
	handoffCookies := directHandoff.Cookies()
	if len(handoffCookies) != 1 || !handoffCookies[0].Secure {
		directHandoff.Body.Close()
		t.Fatalf("direct viewer cookie = %#v", handoffCookies)
	}
	directHandoff.Body.Close()
	if directHandoff.StatusCode != http.StatusSeeOther || directHandoff.Header.Get("Location") != "/view/browser-managed/" {
		t.Fatalf("direct handoff returned %d %q", directHandoff.StatusCode, directHandoff.Header.Get("Location"))
	}
	replayed, err := directClient.PostForm(directHTTPS.URL+"/view/center-handoff", form)
	if err != nil {
		t.Fatal(err)
	}
	replayed.Body.Close()
	if replayed.StatusCode != http.StatusUnauthorized {
		t.Fatalf("direct ticket replay returned %d", replayed.StatusCode)
	}
	directRootRequest, err := http.NewRequest(http.MethodGet, directHTTPS.URL+"/view/browser-managed/", nil)
	if err != nil {
		t.Fatal(err)
	}
	directRootRequest.Header.Set("If-None-Match", `"view-root"`)
	directRootRequest.Header.Set("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT")
	directRootRequest.Header.Set("Origin", settings.DirectOrigin)
	directRoot, err := directClient.Do(directRootRequest)
	if err != nil {
		t.Fatal(err)
	}
	directRootBody, err := io.ReadAll(directRoot.Body)
	directRoot.Body.Close()
	if err != nil || directRoot.StatusCode != http.StatusOK || directRoot.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(string(directRootBody), `./_bp/collab.js`) || !strings.Contains(string(directRootBody), `./_bp/cred_widget.js`) {
		t.Fatalf("direct root view = %d, cache %q, body %q, %v", directRoot.StatusCode, directRoot.Header.Get("Cache-Control"), directRootBody, err)
	}
	directView, err := directClient.Get(directHTTPS.URL + "/view/browser-managed/asset")
	if err != nil {
		t.Fatal(err)
	}
	directBody, err := io.ReadAll(directView.Body)
	directView.Body.Close()
	if err != nil || directView.StatusCode != http.StatusOK || string(directBody) != "view:/asset" {
		t.Fatalf("direct node view = %d %q, %v", directView.StatusCode, directBody, err)
	}
	widgetRequest, err := http.NewRequest(http.MethodPost, directHTTPS.URL+"/view/browser-managed/_bp/collab", strings.NewReader(`{"action":"end_operation"}`))
	if err != nil {
		t.Fatal(err)
	}
	widgetRequest.Header.Set("Content-Type", "application/json")
	widgetRequest.Header.Set("Origin", settings.DirectOrigin)
	widgetResponse, err := directClient.Do(widgetRequest)
	if err != nil {
		t.Fatal(err)
	}
	widgetResponse.Body.Close()
	if widgetResponse.StatusCode != http.StatusOK {
		t.Fatalf("direct _bp endpoint returned %d", widgetResponse.StatusCode)
	}
	widgetRequest, err = http.NewRequest(http.MethodPost, directHTTPS.URL+"/view/browser-managed/_bp/collab", strings.NewReader(`{"action":"end_operation"}`))
	if err != nil {
		t.Fatal(err)
	}
	widgetRequest.Header.Set("Content-Type", "application/json")
	widgetRequest.Header.Set("Origin", panel.URL)
	widgetResponse, err = directClient.Do(widgetRequest)
	if err != nil {
		t.Fatal(err)
	}
	widgetResponse.Body.Close()
	if widgetResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("old panel origin was accepted by direct _bp endpoint: %d", widgetResponse.StatusCode)
	}

	client, csrf = test.login(t)
	centerCookie = ""
	for _, cookie := range client.Jar.Cookies(pageURL) {
		if cookie.Name == "bp_center_session" {
			centerCookie = cookie.Name + "=" + cookie.Value
		}
	}
	websocket, reader, websocketResponse = openCenterTunnelWebSocket(t, address, panel.URL, centerCookie)
	if websocketResponse.StatusCode != http.StatusSwitchingProtocols {
		websocket.Close()
		t.Fatalf("second center websocket status = %d", websocketResponse.StatusCode)
	}
	state, err := service.StopManagedBrowser("browser-managed")
	if err != nil || state.StateSeq == 0 {
		websocket.Close()
		t.Fatalf("remote stop did not upload a sealed capsule: %#v, %v", state, err)
	}
	_ = websocket.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := reader.ReadByte(); err == nil {
		websocket.Close()
		t.Fatal("stopping the browser left its center WebSocket open")
	}
	websocket.Close()
	managed, err := service.store.GetBrowser("browser-managed")
	if err != nil || managed.LatestStateSeq != state.StateSeq || managed.LatestCapsulePath == "" {
		t.Fatalf("center did not persist stopped capsule state: %#v, %v", managed, err)
	}
	if _, err := os.Stat(managed.LatestCapsulePath); err != nil {
		t.Fatalf("uploaded capsule is missing: %v", err)
	}
	updated, err := service.UpdateManagedBrowserConfig("browser-managed", ManagedBrowserConfig{OwnerNodeID: "node-a",
		Name: "Managed browser updated", Engine: "chromix", DisplayDriver: "xvnc", RegionID: "region-us", DisplayID: "auto", ProxyMode: "keep",
		CacheMode: "local_cached", LeasePolicy: "offline_autonomous", Tags: []string{"e2e", "updated"}, Notes: "changed"})
	if err != nil || updated.ConfigRev <= state.ConfigRev || !strings.Contains(updated.SnapshotJSON, "Managed browser updated") {
		t.Fatalf("online config update = %#v, %v", updated, err)
	}
	if _, err := service.StartManagedBrowser("browser-managed", ""); err != nil {
		t.Fatalf("restart before move failed: %v", err)
	}
	if err := service.store.RecordNodeHeartbeat("node-b", time.Now().Unix(), `{"display_drivers":["xvnc"],"installed_engines":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := service.LiveMoveManagedBrowser("browser-managed", "node-b"); err == nil || !strings.Contains(err.Error(), "chromix") {
		t.Fatalf("move to node without the engine returned %v", err)
	}
	sourceAfterRejectedMove, err := storeA.LoadBrowser("browser-managed")
	if err != nil || sourceAfterRejectedMove.Fenced || sourceAfterRejectedMove.RunState != "running" {
		t.Fatalf("source changed after rejected move: %#v, %v", sourceAfterRejectedMove, err)
	}
	if err := service.store.RecordNodeHeartbeat("node-b", time.Now().Unix(), `{"display_drivers":["xvnc"],"installed_engines":[{"engine":"camoufox","version":"1"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := service.LiveMoveManagedBrowser("browser-managed", "node-b"); err == nil || !strings.Contains(err.Error(), "chromix") {
		t.Fatalf("move to node missing the engine returned %v", err)
	}
	if err := service.store.RecordNodeHeartbeat("node-b", time.Now().Unix(), `{"display_drivers":["xvnc","selkies"],"installed_engines":[{"engine":"chromix","version":"1"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := service.LiveMoveManagedBrowser("browser-managed", "node-b"); err != nil {
		t.Fatalf("live move failed: %v", err)
	}
	moved, err := service.store.GetBrowser("browser-managed")
	if err != nil || moved.OwnerNodeID != "node-b" || moved.OwnerEpoch != 2 {
		t.Fatalf("moved center owner = %#v, %v", moved, err)
	}
	imported, err := storeB.LoadBrowser("browser-managed")
	if err != nil || imported.OwnerEpoch != 2 || imported.Fenced || imported.RunState != "stopped" {
		t.Fatalf("target node did not activate the new epoch: %#v, %v", imported, err)
	}
	if imported.Config.DisplayDriver != "xvnc" {
		t.Fatalf("target display driver = %q, want xvnc", imported.Config.DisplayDriver)
	}
	desiredJSON, err := service.store.OpenDesiredBrowserConfig(moved.DesiredConfigCipher)
	if err != nil {
		t.Fatal(err)
	}
	var desired centerDispatchedBrowser
	if err := json.Unmarshal([]byte(desiredJSON), &desired); err != nil || desired.DisplayDriver != "xvnc" {
		t.Fatalf("adapted desired display driver = %q, %v", desired.DisplayDriver, err)
	}
	capsuleFile, err := os.Open(moved.LatestCapsulePath)
	if err != nil {
		t.Fatal(err)
	}
	header, err := capsule.InspectHeader(capsuleFile)
	if err != nil {
		capsuleFile.Close()
		t.Fatal(err)
	}
	dek, err := capsule.UnwrapCenterDEK(header, service.vaultKey.PrivateKey)
	if err != nil {
		capsuleFile.Close()
		t.Fatal(err)
	}
	if _, err := capsuleFile.Seek(0, io.SeekStart); err != nil {
		capsuleFile.Close()
		clear(dek)
		t.Fatal(err)
	}
	opened, err := capsule.OpenWithDEK(capsuleFile, dek, t.TempDir(), capsule.Limits{})
	capsuleFile.Close()
	clear(dek)
	if err != nil {
		t.Fatal(err)
	}
	var capsulePolicy map[string]json.RawMessage
	if err := json.Unmarshal(opened.Manifest.Policy, &capsulePolicy); err != nil {
		t.Fatal(err)
	}
	if _, ok := capsulePolicy["display_driver"]; ok {
		t.Fatalf("managed capsule policy contains display_driver: %s", opened.Manifest.Policy)
	}
	profilePath := filepath.Join(nodeBDir, "profiles", "browser-managed", "Cookies")
	if content, err := os.ReadFile(profilePath); err != nil || string(content) != "e2e-profile-cookie" {
		t.Fatalf("target capsule profile was not restored: %q, %v", content, err)
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-ephemeral-move", OwnerNodeID: "node-a",
		Name: "Ephemeral move", Engine: "chromix", OSPersona: "windows", DisplayDriver: "selkies", RegionID: "region-us", DisplayID: "auto",
		CacheMode: "ephemeral_cache", LeasePolicy: "strict_lease", Tags: []string{"vip", "hk"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartManagedBrowser("browser-ephemeral-move", ""); err != nil {
		t.Fatalf("start ephemeral browser before move: %v", err)
	}
	if err := service.LiveMoveManagedBrowser("browser-ephemeral-move", "node-b"); err != nil {
		t.Fatalf("move ephemeral browser: %v", err)
	}
	movedEphemeral, err := storeB.LoadBrowser("browser-ephemeral-move")
	if err != nil {
		t.Fatal(err)
	}
	var movedTags []string
	if err := json.Unmarshal([]byte(movedEphemeral.Config.TagsJSON), &movedTags); err != nil {
		t.Fatal(err)
	}
	var movedFingerprint noderuntime.FingerprintConfig
	if err := json.Unmarshal([]byte(movedEphemeral.Config.FingerprintJSON), &movedFingerprint); err != nil {
		t.Fatal(err)
	}
	if movedEphemeral.Config.CacheMode != "ephemeral_cache" || movedEphemeral.Config.LeasePolicy != "strict_lease" ||
		!reflect.DeepEqual(movedTags, []string{"vip", "hk"}) || movedFingerprint.OSPersona != "windows" {
		t.Fatalf("moved capsule configuration = %#v, tags %v, fingerprint %#v", movedEphemeral.Config, movedTags, movedFingerprint)
	}
	if _, err := os.Stat(filepath.Join(nodeBDir, "profiles", "browser-ephemeral-move")); !os.IsNotExist(err) {
		t.Fatalf("ephemeral target profile remained after activation: %v", err)
	}
	startedEphemeral, err := service.StartManagedBrowser("browser-ephemeral-move", "")
	if err != nil || startedEphemeral.RunState != "running" {
		t.Fatalf("ephemeral target did not start without a passphrase: %#v, %v", startedEphemeral, err)
	}
	if _, err := service.StopManagedBrowser("browser-ephemeral-move"); err != nil {
		t.Fatalf("stop ephemeral target: %v", err)
	}
	_, err = service.UpdateManagedBrowserConfig("browser-managed", ManagedBrowserConfig{OwnerNodeID: "node-b",
		Name: "Managed browser Selkies preference", DisplayDriver: "selkies", RegionID: "region-us", DisplayID: "auto",
		ProxyMode: "keep", CacheMode: "local_cached", LeasePolicy: "offline_autonomous", Tags: []string{"e2e"}})
	if err != nil {
		t.Fatalf("Selkies preference update failed: %v", err)
	}
	if _, err := service.StartManagedBrowser("browser-managed", ""); err != nil {
		t.Fatalf("restart before pure-Xvnc move failed: %v", err)
	}
	if err := service.store.RecordNodeHeartbeat("node-c", time.Now().Unix(), `{"display_drivers":["xvnc"],"installed_engines":[{"engine":"chromix","version":"1"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := service.LiveMoveManagedBrowser("browser-managed", "node-c"); err != nil {
		t.Fatalf("move to Xvnc-only node failed: %v", err)
	}
	importedOnXvncOnly, err := storeC.LoadBrowser("browser-managed")
	if err != nil || importedOnXvncOnly.OwnerEpoch != 3 || importedOnXvncOnly.Config.DisplayDriver != "xvnc" {
		t.Fatalf("Xvnc-only target activation = %#v, %v", importedOnXvncOnly, err)
	}
	if err := service.DeleteManagedBrowser("browser-managed"); err != nil {
		t.Fatalf("remote delete failed: %v", err)
	}
	if _, err := service.store.GetBrowser("browser-managed"); err == nil {
		t.Fatal("center browser remained after remote delete")
	}
	source, err := storeA.LoadBrowser("browser-managed")
	if err != nil || !source.Fenced {
		t.Fatalf("source instance was not fenced at the new epoch: %#v, %v", source, err)
	}
	_ = nodeA
	_ = nodeB
	_ = nodeC
	_ = httpB
}

func TestCenterTunnelViewBurstDoesNotStarve(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", executable)
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center e2e recovery passphrase"})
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
	enrollment := test.enroll(t, "node-burst", "")
	startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, "node-burst") {
		t.Fatal("burst test node did not establish its mTLS tunnel")
	}
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "browser-burst", OwnerNodeID: "node-burst",
		Name: "Burst browser", Engine: "chromix", RegionID: "region-us", DisplayID: "auto"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartManagedBrowser("browser-burst", ""); err != nil {
		t.Fatalf("start burst test browser: %v", err)
	}
	client, _ := test.login(t)
	pageURL, err := url.Parse(panel.URL)
	if err != nil {
		t.Fatal(err)
	}
	centerCookie := ""
	for _, cookie := range client.Jar.Cookies(pageURL) {
		if cookie.Name == "bp_center_session" {
			centerCookie = cookie.Name + "=" + cookie.Value
		}
	}
	if centerCookie == "" {
		t.Fatal("center login did not set its session cookie")
	}
	const burstSize = 24
	start := make(chan struct{})
	ready := make(chan struct{}, burstSize+1)
	results := make(chan error, burstSize+1)
	for index := 0; index < burstSize; index++ {
		go func() {
			ready <- struct{}{}
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, panel.URL+"/view/browser-burst/resource", nil)
			if err != nil {
				results <- err
				return
			}
			response, err := client.Do(request)
			if err != nil {
				results <- err
				return
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil {
				results <- readErr
				return
			}
			if response.StatusCode != http.StatusOK || string(body) != "view:/resource" {
				results <- fmt.Errorf("view burst response = %d %q", response.StatusCode, body)
				return
			}
			results <- nil
		}()
	}
	go func() {
		ready <- struct{}{}
		<-start
		conn, reader, response, err := dialCenterTunnelWebSocketPath(pageURL.Host, panel.URL, centerCookie, "/view/browser-burst/stream", 4*time.Second)
		if err != nil {
			results <- err
			return
		}
		if response.StatusCode != http.StatusSwitchingProtocols {
			conn.Close()
			results <- fmt.Errorf("burst websocket status = %d", response.StatusCode)
			return
		}
		if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			conn.Close()
			results <- err
			return
		}
		defer conn.Close()
		mask := [4]byte{1, 2, 3, 4}
		_, err = conn.Write([]byte{0x81, 0x81, mask[0], mask[1], mask[2], mask[3], 'x' ^ mask[0]})
		if err != nil {
			results <- err
			return
		}
		var frame [3]byte
		if _, err := io.ReadFull(reader, frame[:]); err != nil {
			results <- err
			return
		}
		if frame != [3]byte{0x81, 1, 'x'} {
			results <- fmt.Errorf("burst websocket echo frame = %v", frame)
			return
		}
		results <- nil
	}()
	for index := 0; index < burstSize+1; index++ {
		<-ready
	}
	close(start)
	for index := 0; index < burstSize+1; index++ {
		if err := <-results; err != nil {
			t.Errorf("center tunnel burst request failed: %v", err)
		}
	}
}

func waitForNodeTunnels(t *testing.T, service *Server, nodeIDs ...string) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		allOnline := true
		for _, nodeID := range nodeIDs {
			if !service.HasNodeTunnel(nodeID) {
				allOnline = false
				break
			}
		}
		if allOnline {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func waitForNodeBrowser(t *testing.T, store *sqlstore.NodeStore, browserID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := store.LoadBrowser(browserID); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pending browser %s was not created by heartbeat dispatch", browserID)
}

func TestCenterRestructuredPagesAndDirectConfig(t *testing.T) {
	test := newCenterTest(t)
	test.enroll(t, "node-ui", "")
	client, csrf := test.login(t)
	for _, route := range []string{"/", "/nodes", "/nodes/enroll", "/fingerprints", "/proxies", "/tokens", "/migrations", "/settings"} {
		resp, err := client.Get(test.http.URL + route)
		if err != nil {
			t.Fatalf("GET %s: %v", route, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s status=%d", route, resp.StatusCode)
		}
		if route == "/nodes" && bytes.Contains(body, []byte("data-node-wizard")) {
			t.Fatal("/nodes should not inline the enroll wizard")
		}
		if route == "/nodes/enroll" {
			for _, needle := range []string{"data-node-wizard", "data-wiz-priv", "data-wiz-install-dir", "data-wiz-download-label", "data-wiz-advanced"} {
				if !bytes.Contains(body, []byte(needle)) {
					t.Fatalf("/nodes/enroll missing %q", needle)
				}
			}
		}
	}
	mintResp := postForm(t, client, test.http.URL+"/nodes/tokens", url.Values{"csrf": {csrf}, "return": {"/nodes/enroll"}})
	mintResp.Body.Close()
	if mintResp.StatusCode != http.StatusSeeOther || mintResp.Header.Get("Location") != "/nodes/enroll" {
		t.Fatalf("mint enroll token redirect = %d %q", mintResp.StatusCode, mintResp.Header.Get("Location"))
	}
	directResp := postForm(t, client, test.http.URL+"/nodes/node-ui/direct", url.Values{"csrf": {csrf}, "direct_origin": {"https://edge-ui.example.com"}, "prefer_direct": {"0"}})
	directResp.Body.Close()
	cfg, err := test.server.NodeDirectConfig("node-ui")
	if err != nil || cfg.DirectOrigin != "https://edge-ui.example.com" || cfg.PreferDirect {
		t.Fatalf("saved direct config = %#v, %v", cfg, err)
	}
	pwResp := postForm(t, client, test.http.URL+"/settings/password", url.Values{"csrf": {csrf}, "current_password": {"center-test-password"}, "new_password": {"updated-center-pass"}})
	pwResp.Body.Close()
	if pwResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change status = %d", pwResp.StatusCode)
	}
}

func TestAdminTOTPSetupReplayRecoveryDisable(t *testing.T) {
	test := newCenterTest(t)
	secret, formatted, uri, svg, err := test.server.StartTOTPSetup("session-a")
	if err != nil || formatted == "" || !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(string(svg), "<svg") {
		t.Fatalf("TOTP setup = %q %q %q %v", secret, formatted, uri, err)
	}
	code, err := TOTPCode(secret, test.now.Unix()/totpPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := test.server.ConfirmTOTPSetup("session-a", code)
	if err != nil || len(codes) != 8 {
		t.Fatalf("TOTP confirmation = %d recovery codes, %v", len(codes), err)
	}
	if !test.server.TOTPStatus().Enabled || test.server.TOTPStatus().RecoveryCount != 8 {
		t.Fatalf("TOTP status = %#v", test.server.TOTPStatus())
	}
	if _, err := test.server.VerifyAdminTOTP(code); !errors.Is(err, errTOTPInvalid) {
		t.Fatalf("replayed TOTP error = %v", err)
	}
	method, err := test.server.VerifyAdminTOTP(codes[0])
	if err != nil || method != "password+recovery" || test.server.TOTPStatus().RecoveryCount != 7 {
		t.Fatalf("recovery verification = %q, %v, status %#v", method, err, test.server.TOTPStatus())
	}
	if _, err := test.server.VerifyAdminTOTP(codes[0]); !errors.Is(err, errTOTPInvalid) {
		t.Fatalf("replayed recovery code error = %v", err)
	}
	test.setNow(test.now.Add(30 * time.Second))
	code, _ = TOTPCode(secret, test.now.Unix()/totpPeriodSeconds)
	if err := test.server.DisableTOTP("center-test-password", code); err != nil {
		t.Fatal(err)
	}
	if test.server.TOTPStatus().Enabled {
		t.Fatal("TOTP remains enabled after disable")
	}
	audits, err := test.server.store.ListSecurityAudits("", 20)
	if err != nil || len(audits) < 2 {
		t.Fatalf("TOTP audit rows = %#v, %v", audits, err)
	}
}

func TestCenterLoginRateLimitSessionTTLAndAudit(t *testing.T) {
	test := newCenterTest(t)
	for i := 0; i < 8; i++ {
		form := url.Values{"password": {"wrong"}}
		request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "198.51.100.4:1234"
		recorder := httptest.NewRecorder()
		test.server.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("login failure %d status = %d", i, recorder.Code)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=wrong"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "198.51.100.4:1234"
	recorder := httptest.NewRecorder()
	test.server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limited response = %d", recorder.Code)
	}
	audits, err := test.server.store.ListSecurityAudits("denied", 20)
	if err != nil || len(audits) < 9 {
		t.Fatalf("denied audits = %d, %v", len(audits), err)
	}

	ttlTest := newCenterTest(t)
	if err := ttlTest.server.SaveLoginSessionMinutes(5); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"password": {"center-test-password"}}
	request = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	ttlTest.server.ServeHTTP(recorder, request)
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge != 300 {
		t.Fatalf("login cookie = %#v", cookies)
	}
	ttlTest.setNow(ttlTest.now.Add(6 * time.Minute))
	request = httptest.NewRequest(http.MethodGet, "/nodes", nil)
	request.AddCookie(cookies[0])
	recorder = httptest.NewRecorder()
	ttlTest.server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/login" {
		t.Fatalf("expired session response = %d %q", recorder.Code, recorder.Header().Get("Location"))
	}
}

func TestNodeMTLSHandlerRoutesAndRequiresClientCertificate(t *testing.T) {
	test := newCenterTest(t)
	handler := test.server.NodeMTLSHandler()
	for _, path := range []string{"/login", "/assets/app.css", "/mcp", "/api/v3/enroll"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("NodeMTLSHandler(%q) status = %d", path, recorder.Code)
		}
	}

	serverTLS, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtlsServer := httptest.NewUnstartedServer(handler)
	mtlsServer.TLS = serverTLS
	mtlsServer.StartTLS()
	defer mtlsServer.Close()

	roots := x509.NewCertPool()
	roots.AddCert(test.server.ca.certificate)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "bp-center"}}}
	defer client.CloseIdleConnections()
	resp, err := client.Get(mtlsServer.URL + "/api/v3/recovery-dek")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("mTLS request without a client certificate succeeded with HTTP %d", resp.StatusCode)
	}
}

func TestClientIPUsesForwardedHeadersOnlyForLoopbackProxy(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("X-Forwarded-For", "203.0.113.10, invalid, 198.51.100.20")
	request.Header.Set("X-Real-IP", "192.0.2.8")
	if got := clientIP(request); got != "198.51.100.20" {
		t.Fatalf("clientIP(loopback proxy) = %q", got)
	}

	request.RemoteAddr = "203.0.113.44:1234"
	if got := clientIP(request); got != "203.0.113.44" {
		t.Fatalf("clientIP(non-loopback source) = %q", got)
	}
}

func TestEnrollRateLimitUsesForwardedClientIP(t *testing.T) {
	test := newCenterTest(t)
	body, err := json.Marshal(enrollRequest{NodeID: "node-rate-limit", SigPubkey: hex.EncodeToString(bytes.Repeat([]byte{9}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	postEnroll := func(forwardedIP string) *http.Response {
		request, err := http.NewRequest(http.MethodPost, test.http.URL+"/api/v3/enroll", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Forwarded-For", forwardedIP)
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	for attempt := 0; attempt < 8; attempt++ {
		response := postEnroll("198.51.100.31")
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("enrollment failure %d status = %d", attempt+1, response.StatusCode)
		}
	}
	blocked := postEnroll("198.51.100.31")
	blocked.Body.Close()
	if blocked.StatusCode != http.StatusTooManyRequests || blocked.Header.Get("Retry-After") == "" {
		t.Fatalf("ninth enrollment status/retry = %d/%q", blocked.StatusCode, blocked.Header.Get("Retry-After"))
	}
	otherIP := postEnroll("198.51.100.32")
	otherIP.Body.Close()
	if otherIP.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other forwarded IP enrollment status = %d", otherIP.StatusCode)
	}
}

func TestLoginFailureBucketsStayBounded(t *testing.T) {
	test := newCenterTest(t)
	now := test.now
	test.server.loginSweepAt = now.Add(time.Hour)
	for index := 0; index < maxLoginFailureKeys; index++ {
		key := fmt.Sprintf("ip-%04d", index)
		test.server.loginFailures[key] = []time.Time{now.Add(time.Duration(index) * time.Second)}
	}
	test.server.loginMu.Lock()
	request := httptest.NewRequest(http.MethodPost, "/api/v3/enroll", nil)
	recorder := httptest.NewRecorder()
	if test.server.rateLimitKey(recorder, request, "enroll:new-ip", "enroll_denied", now) {
		t.Fatal("new bucket was unexpectedly rate limited")
	}
	test.server.failRateLimitKey(request, "enroll:new-ip", "enroll_denied", "authorization_missing", now)
	test.server.loginMu.Unlock()
	if len(test.server.loginFailures) != maxLoginFailureKeys {
		t.Fatalf("login failure bucket count = %d", len(test.server.loginFailures))
	}
	if _, found := test.server.loginFailures["ip-0000"]; found {
		t.Fatal("oldest login failure bucket was retained")
	}
}

func TestHeartbeatRecordsTelemetryAndNetworkMetadata(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "telemetry-node", "")
	caps := `{"goos":"linux","goarch":"amd64","display_drivers":["xvnc"],"installed_engines":[{"engine":"chromix","version":"1"}],"active_browsers":2,"mem_total_mib":1000,"mem_used_mib":500,"disk_total_mib":4000,"disk_used_mib":2000}`
	body := `{"cert_serial":"` + enrollment.CertSerial + `","capabilities":` + caps + `,"browsers":[]}`
	response := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/telemetry-node/heartbeat", enrollment.CertSerial, []byte(body))
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d", response.StatusCode)
	}
	node, err := test.server.store.GetNode("telemetry-node")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal([]byte(node.CapabilitiesJSON), &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"mem_total_mib", "mem_used_mib", "disk_total_mib", "disk_used_mib", "installed_engines", "display_drivers", "remote_ip", "cert_not_after_unix"} {
		if got[key] == nil {
			t.Errorf("heartbeat capability %q missing from %s", key, node.CapabilitiesJSON)
		}
	}
}

func TestCenterRecoveryBackupAndCommandLog(t *testing.T) {
	test := newCenterTest(t)
	if _, _, err := test.server.UpdateRecoveryPassphrase("updated center passphrase", false); err != nil {
		t.Fatal(err)
	}
	if _, err := capsule.RecoverPrivateKey(*test.server.vaultKey.PassSlot, test.server.encKeyID, "updated center passphrase"); err != nil {
		t.Fatalf("new recovery passphrase failed: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "backup")
	if _, _, err := test.server.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: dir}, "", false); err != nil {
		t.Fatal(err)
	}
	if got := test.server.GetCenterBackupConfig(); got.Kind != "local" || got.LocalDir != dir {
		t.Fatalf("backup config = %#v", got)
	}
	test.enroll(t, "log-node", "")
	if err := test.server.RenameNode("log-node", "Renamed node"); err != nil {
		t.Fatal(err)
	}
	nodeRecord, err := test.server.store.GetNode("log-node")
	if err != nil || nodeRecord.Name != "Renamed node" {
		t.Fatalf("renamed node = %#v, %v", nodeRecord, err)
	}
	if _, err := test.server.CreateManagedBrowser(ManagedBrowserConfig{BrowserID: "logged-browser", OwnerNodeID: "log-node"}); err != nil {
		t.Fatal(err)
	}
	logs, before, err := test.server.store.ListCommandLogs(0, 20)
	if err != nil || before != 0 || len(logs) != 1 || logs[0].Action != "create" || logs[0].BrowserID != "logged-browser" {
		t.Fatalf("command logs = %#v, %d, %v", logs, before, err)
	}
}

func TestTOTPLoginChallengeCompletesWithSecondFactor(t *testing.T) {
	test := newCenterTest(t)
	secret, _, _, _, err := test.server.StartTOTPSetup("setup")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := TOTPCode(secret, test.now.Unix()/totpPeriodSeconds)
	if _, err := test.server.ConfirmTOTPSetup("setup", code); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"password": {"center-test-password"}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "203.0.113.2:55"
	recorder := httptest.NewRecorder()
	test.server.ServeHTTP(recorder, request)
	challengeStart := strings.Index(recorder.Body.String(), `name="next" value="`)
	if recorder.Code != http.StatusOK || challengeStart < 0 {
		t.Fatalf("login challenge response = %d %s", recorder.Code, recorder.Body.String())
	}
	challengeStart += len(`name="next" value="`)
	challengeEnd := strings.Index(recorder.Body.String()[challengeStart:], `"`)
	if challengeEnd < 1 {
		t.Fatal("login challenge token is missing")
	}
	challenge := recorder.Body.String()[challengeStart : challengeStart+challengeEnd]
	test.setNow(test.now.Add(30 * time.Second))
	code, _ = TOTPCode(secret, test.now.Unix()/totpPeriodSeconds)
	form = url.Values{"next": {challenge}, "password": {code}}
	request = httptest.NewRequest(http.MethodPost, "/login/totp", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "203.0.113.2:55"
	recorder = httptest.NewRecorder()
	test.server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther || len(recorder.Result().Cookies()) != 1 {
		t.Fatalf("login TOTP completion = %d", recorder.Code)
	}
}

func TestImportCapsuleToNodeOverMTLSTunnel(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "import-node", "")
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(test.server)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(mtls.Close)
	node, nodeStore, _, nodeDir := startCenterTunnelNode(t, test.http.URL, mtls.URL, enrollment, true)
	defer node.Close()
	defer nodeStore.Close()
	if !waitForNodeTunnels(t, test.server, "import-node") {
		t.Fatal("import node did not establish tunnel")
	}
	ctx := context.Background()
	if err := test.server.SaveNodeEngine(ctx, "import-node", "chromix", "test-version", "", "", ""); err != nil {
		t.Fatal(err)
	}
	engines, err := test.server.ListNodeEngines(ctx, "import-node")
	if err != nil || len(engines.Engines) != 1 || engines.Engines[0].Version != "test-version" {
		t.Fatalf("remote engines = %#v, %v", engines, err)
	}
	if err := test.server.DeleteNodeEngine(ctx, "import-node", "chromix", "test-version", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := test.server.TriggerNodeReport(ctx, "import-node"); err != nil {
		t.Fatal(err)
	}
	reportedNode, err := test.server.store.GetNode("import-node")
	if err != nil {
		t.Fatal(err)
	}
	var capabilities map[string]json.RawMessage
	if err := json.Unmarshal([]byte(reportedNode.CapabilitiesJSON), &capabilities); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"goos", "goarch", "display_drivers", "installed_engines", "active_browsers",
		"mem_total_mib", "mem_used_mib", "disk_total_mib", "disk_used_mib", "remote_ip", "cert_not_after_unix"} {
		if len(capabilities[key]) == 0 {
			t.Errorf("node report omitted %q: %s", key, reportedNode.CapabilitiesJSON)
		}
	}
	if err := test.server.SaveNodeEngine(ctx, "import-node", "chromix", "test-version", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := test.server.TriggerNodeReport(ctx, "import-node"); err != nil {
		t.Fatal(err)
	}
	noEngineEnrollment := test.enroll(t, "no-engine-target", "")
	if err := test.server.store.RecordNodeHeartbeat(noEngineEnrollment.NodeID, time.Now().Unix(), `{"display_drivers":["xvnc"],"installed_engines":[]}`); err != nil {
		t.Fatal(err)
	}
	unsupportedCapsule := createRestoreTestCapsule(t, test.server, "unsupported-import", 1, 1, "Unsupported target")
	if _, err := test.server.ImportCapsuleToNode("no-engine-target", bytes.NewReader(unsupportedCapsule), ""); err == nil || !strings.Contains(err.Error(), "chromix") {
		t.Fatalf("import to target without engine returned %v", err)
	}
	if _, err := test.server.store.GetBrowser("unsupported-import"); err == nil {
		t.Fatal("engine rejection created a center browser")
	}
	if _, err := os.Stat(filepath.Join(test.server.cfg.Dir, "capsules", "unsupported-import")); !os.IsNotExist(err) {
		t.Fatalf("engine rejection wrote a capsule directory: %v", err)
	}
	backupDir := filepath.Join(t.TempDir(), "center-mirror")
	synced, failed, err := test.server.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: backupDir}, "", true)
	if err != nil || synced != 1 || failed != 0 {
		t.Fatalf("backup config sync = %d/%d, %v", synced, failed, err)
	}
	synced, failed, err = test.server.UpdateRecoveryPassphrase("updated recovery passphrase", true)
	if err != nil || synced != 1 || failed != 0 {
		t.Fatalf("recovery passphrase sync = %d/%d, %v", synced, failed, err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile := t.TempDir()
	if err := os.WriteFile(filepath.Join(profile, "Cookies"), []byte("imported capsule"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(t.TempDir(), "source.bpbundle")
	source, err := os.Create(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = capsule.Seal(source, profile, nil,
		capsule.SealMeta{BrowserID: "imported-browser", OwnerEpoch: 1, StateSeq: 1, EncKeyID: test.server.encKeyID},
		capsule.Manifest{BrowserID: "imported-browser", Name: "Imported", Engine: "chromix"},
		capsule.VaultKeyPair{PublicKey: test.server.vaultKey.PublicKey, CenterPublicKey: test.server.vaultKey.PublicKey},
		capsule.Signer{SigKeyID: "import-signer", PrivateKey: signerKey})
	if err != nil {
		source.Close()
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	priorSnapshot := `{"name":"Before Restore","run_state":"stopped"}`
	if err := test.server.store.RegisterNodeBrowser("imported-browser", "previous-node", 7, "offline_autonomous", 0, priorSnapshot); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.UpdateBrowserSnapshot("imported-browser", 0, 12, "", "", priorSnapshot); err != nil {
		t.Fatal(err)
	}
	desired, err := json.Marshal(centerDispatchedBrowser{BrowserID: "imported-browser", OwnerEpoch: 7,
		Name: "Before Restore", Engine: "old-engine", DisplayDriver: "selkies"})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveDesiredBrowserConfig("imported-browser", string(desired)); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat("import-node", time.Now().Unix(), `{"display_drivers":["xvnc"],"installed_engines":[{"engine":"chromix","version":"test-version"}]}`); err != nil {
		t.Fatal(err)
	}
	source, err = os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	browserID, err := test.server.ImportCapsuleToNode("import-node", source, "")
	source.Close()
	if err != nil || browserID != "imported-browser" {
		t.Fatalf("capsule import = %q, %v", browserID, err)
	}
	browser, err := test.server.store.GetBrowser(browserID)
	if err != nil || browser.OwnerNodeID != "import-node" || browser.OwnerEpoch != 8 || browser.LatestStateSeq != 12 {
		t.Fatalf("imported center browser = %#v, %v", browser, err)
	}
	var restoredSnapshot browserSnapshot
	if err := json.Unmarshal([]byte(browser.SnapshotJSON), &restoredSnapshot); err != nil || restoredSnapshot.Name != "Imported" {
		t.Fatalf("imported center snapshot = %#v, %v", restoredSnapshot, err)
	}
	importedNodeBrowser, err := nodeStore.LoadBrowser(browserID)
	if err != nil || importedNodeBrowser.OwnerEpoch != 8 || importedNodeBrowser.StateSeq != 12 || importedNodeBrowser.Config.Name != "Imported" {
		t.Fatalf("node imported browser state = %#v, %v", importedNodeBrowser, err)
	}
	if importedNodeBrowser.Config.DisplayDriver != "xvnc" {
		t.Fatalf("adapted node display driver = %q, want xvnc", importedNodeBrowser.Config.DisplayDriver)
	}
	importedCapsules, err := nodeStore.ListCapsules(browserID)
	if err != nil || len(importedCapsules) != 1 || importedCapsules[0].StateSeq != 1 {
		t.Fatalf("node imported capsule records = %#v, %v", importedCapsules, err)
	}
	updatedDesiredJSON, err := test.server.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
	if err != nil {
		t.Fatal(err)
	}
	var updatedDesired centerDispatchedBrowser
	if err := json.Unmarshal([]byte(updatedDesiredJSON), &updatedDesired); err != nil || updatedDesired.DisplayDriver != "xvnc" || updatedDesired.Engine != "chromix" {
		t.Fatalf("adapted desired config = %#v, %v", updatedDesired, err)
	}
	ephemeralVault, err := capsule.GenerateVaultKey("foreign-enc-key", "foreign node recovery passphrase")
	if err != nil {
		t.Fatal(err)
	}
	_, ephemeralSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephemeralProfile := t.TempDir()
	if err := os.WriteFile(filepath.Join(ephemeralProfile, "Cookies"), []byte("foreign ephemeral profile"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ephemeralCapsule bytes.Buffer
	_, err = capsule.Seal(&ephemeralCapsule, ephemeralProfile, nil,
		capsule.SealMeta{BrowserID: "ephemeral-import", OwnerEpoch: 1, StateSeq: 2, EncKeyID: "foreign-enc-key"},
		capsule.Manifest{BrowserID: "ephemeral-import", Name: "Ephemeral restore", Engine: "chromix",
			Policy: json.RawMessage(`{"cache_mode":"ephemeral_cache"}`)},
		capsule.VaultKeyPair{PublicKey: ephemeralVault.PublicKey, CenterPublicKey: test.server.vaultKey.PublicKey},
		capsule.Signer{SigKeyID: "ephemeral-import-signer", PrivateKey: ephemeralSigner})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RegisterNodeBrowser("ephemeral-import", "previous-node", 4, "offline_autonomous", 0,
		`{"name":"Ephemeral restore","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.UpdateBrowserSnapshot("ephemeral-import", 0, 6, "", "",
		`{"name":"Ephemeral restore","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := test.server.ImportCapsuleToNode("import-node", bytes.NewReader(ephemeralCapsule.Bytes()), ""); err != nil {
		t.Fatalf("ephemeral capsule import = %v", err)
	}
	ephemeralProfileDir := filepath.Join(nodeDir, "profiles", "ephemeral-import")
	if _, err := os.Stat(ephemeralProfileDir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral profile remained after activation: %v", err)
	}
	localEphemeralCapsule := filepath.Join(nodeDir, "capsules", "ephemeral-import", "seq-00000000000000000006.bpbundle")
	if _, err := os.Stat(filepath.Join(nodeDir, "capsules", "ephemeral-import", "seq-00000000000000000002.bpbundle")); !os.IsNotExist(err) {
		t.Fatalf("old downloaded capsule remained after reseal: %v", err)
	}
	resealedFile, err := os.Open(localEphemeralCapsule)
	if err != nil {
		t.Fatal(err)
	}
	resealedHeader, err := capsule.InspectHeader(resealedFile)
	resealedFile.Close()
	if err != nil || resealedHeader.EncKeyID == "foreign-enc-key" || resealedHeader.StateSeq != 6 {
		t.Fatalf("target-local capsule header = %#v, %v", resealedHeader, err)
	}
	started, err := test.server.StartManagedBrowser("ephemeral-import", "")
	if err != nil || started.RunState != "running" {
		t.Fatalf("start from target-local capsule without passphrase = %#v, %v", started, err)
	}
	if content, err := os.ReadFile(filepath.Join(ephemeralProfileDir, "Cookies")); err != nil || string(content) != "foreign ephemeral profile" {
		t.Fatalf("restored ephemeral profile = %q, %v", content, err)
	}
	if _, err := test.server.StopManagedBrowser("ephemeral-import"); err != nil {
		t.Fatalf("stop restored ephemeral browser: %v", err)
	}
	mirrored := filepath.Join(backupDir, browserID, fmt.Sprintf("seq-%020d.bpbundle", 1))
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(mirrored); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("center backup sink did not mirror imported capsule")
		}
		time.Sleep(10 * time.Millisecond)
	}
	failoverEnrollment := test.enroll(t, "capsule-failover-node", "")
	failoverNode, failoverNodeStore, _, _ := startCenterTunnelNode(t, test.http.URL, mtls.URL, failoverEnrollment, true)
	defer failoverNode.Close()
	defer failoverNodeStore.Close()
	if !waitForNodeTunnels(t, test.server, "capsule-failover-node") {
		t.Fatal("capsule failover node did not establish its mTLS tunnel")
	}
	if err := test.server.store.TransferImportedBrowser("imported-browser", "capsule-failover-node", 9); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(test.server.cfg.Dir, "capsules", "imported-browser", "1.bpbundle")); err != nil {
		t.Fatal(err)
	}
	if err := test.server.activateManagedTarget("imported-browser", "capsule-failover-node"); err != nil {
		t.Fatalf("failover activation from remote capsule fallback: %v", err)
	}
	if _, err := os.Stat(filepath.Join(test.server.cfg.Dir, "capsules", "imported-browser", "1.bpbundle")); err != nil {
		t.Fatalf("remote capsule was not restored to the center vault: %v", err)
	}
	failoverBrowser, err := failoverNodeStore.LoadBrowser("imported-browser")
	if err != nil || failoverBrowser.OwnerEpoch != 9 || failoverBrowser.StateSeq != 12 {
		t.Fatalf("failover node browser state = %#v, %v", failoverBrowser, err)
	}
	if err := test.server.store.SetSetting(deletedBrowserNamesSetting, `{"deleted-import":"Old Deleted Name"}`); err != nil {
		t.Fatal(err)
	}
	deletedCapsule := createRestoreTestCapsule(t, test.server, "deleted-import", 2, 2, "Restored Deleted Browser")
	if restoredID, err := test.server.ImportCapsuleToNode("import-node", bytes.NewReader(deletedCapsule), ""); err != nil || restoredID != "deleted-import" {
		t.Fatalf("deleted browser restore = %q, %v", restoredID, err)
	}
	deletedNames, err := test.server.deletedBrowserNames()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := deletedNames["deleted-import"]; exists {
		t.Fatal("deleted browser name memo remained after successful restore")
	}
}

func TestRestoreOldRemoteCapsuleKeepsSequenceAndLeasePolicy(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "resume-node", "")
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(test.server)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(mtls.Close)
	_, nodeStore, _, nodeDir := startCenterTunnelNode(t, test.http.URL, mtls.URL, enrollment, true)
	defer nodeStore.Close()
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("restore node did not establish its mTLS tunnel")
	}
	if err := test.server.SaveNodeEngine(context.Background(), enrollment.NodeID, "chromix", "test", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := test.server.TriggerNodeReport(context.Background(), enrollment.NodeID); err != nil {
		t.Fatal(err)
	}
	remoteDir := filepath.Join(t.TempDir(), "remote-capsules")
	if _, _, err := test.server.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: remoteDir}, "", false); err != nil {
		t.Fatal(err)
	}
	const browserID = "resume-browser"
	profile := t.TempDir()
	if err := os.WriteFile(filepath.Join(profile, "Cookies"), []byte("resume-cookie"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var oldCapsule bytes.Buffer
	_, err = capsule.Seal(&oldCapsule, profile, nil, capsule.SealMeta{BrowserID: browserID, OwnerEpoch: 1, StateSeq: 1, EncKeyID: test.server.encKeyID},
		capsule.Manifest{BrowserID: browserID, Name: "Resume browser", Engine: "chromix", CacheMode: "ephemeral_cache", LeasePolicy: "strict_lease"},
		capsule.VaultKeyPair{PublicKey: test.server.vaultKey.PublicKey, CenterPublicKey: test.server.vaultKey.PublicKey},
		capsule.Signer{SigKeyID: "resume-signer", PrivateKey: signerKey})
	if err != nil {
		t.Fatal(err)
	}
	capsuleBytes := map[uint64][]byte{1: oldCapsule.Bytes(), 2: createRestoreTestCapsule(t, test.server, browserID, 1, 2, "Resume browser"),
		3: createRestoreTestCapsule(t, test.server, browserID, 1, 3, "Resume browser")}
	centerCapsuleDir := filepath.Join(test.server.cfg.Dir, "capsules", browserID)
	if err := os.MkdirAll(centerCapsuleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	remote := test.server.currentRemoteSink()
	for seq, data := range capsuleBytes {
		centerPath := filepath.Join(centerCapsuleDir, fmt.Sprintf("%d.bpbundle", seq))
		if err := os.WriteFile(centerPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		sourcePath := filepath.Join(t.TempDir(), fmt.Sprintf("%d.bpbundle", seq))
		if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := remote.Put(context.Background(), browserID, seq, sourcePath, ""); err != nil {
			t.Fatal(err)
		}
	}
	sequenceTwoPath := filepath.Join(centerCapsuleDir, "2.bpbundle")
	sequenceTwoDigest, err := fileSHA256(sequenceTwoPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RegisterNodeBrowser(browserID, "old-owner", 4, "offline_autonomous", 0,
		`{"name":"Resume browser","engine":"chromix","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.UpdateBrowserSnapshot(browserID, 0, 3, filepath.Join(centerCapsuleDir, "3.bpbundle"), "",
		`{"name":"Resume browser","engine":"chromix","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.DeleteBrowser(browserID); err != nil {
		t.Fatal(err)
	}
	if restoredID, err := test.server.RestoreFromRemoteSink(context.Background(), browserID, 1, enrollment.NodeID, ""); err != nil || restoredID != browserID {
		t.Fatalf("restore old remote capsule = %q, %v", restoredID, err)
	}
	centerBrowser, err := test.server.store.GetBrowser(browserID)
	if err != nil || centerBrowser.LeasePolicy != "strict_lease" || centerBrowser.LatestStateSeq < 3 {
		t.Fatalf("restored center browser state = %#v, %v", centerBrowser, err)
	}
	nodeBrowser, err := nodeStore.LoadBrowser(browserID)
	if err != nil || nodeBrowser.StateSeq < 3 || nodeBrowser.Config.LeasePolicy != "strict_lease" {
		t.Fatalf("restored node browser state = %#v, %v", nodeBrowser, err)
	}
	started, err := test.server.StartManagedBrowser(browserID, "")
	if err != nil || started.RunState != "running" {
		t.Fatalf("start restored browser without passphrase = %#v, %v", started, err)
	}
	_, err = test.server.StopManagedBrowser(browserID)
	if err != nil {
		t.Fatalf("stop restored browser: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		nodeBrowser, err = nodeStore.LoadBrowser(browserID)
		if err == nil && nodeBrowser.StateSeq == 4 && nodeBrowser.RunState == "stopped" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || nodeBrowser.StateSeq != 4 || nodeBrowser.RunState != "stopped" {
		t.Fatalf("stopped node browser state = %#v, %v", nodeBrowser, err)
	}
	localSequenceFour := filepath.Join(nodeDir, "capsules", browserID, "seq-00000000000000000004.bpbundle")
	if _, err := os.Stat(localSequenceFour); err != nil {
		t.Fatalf("node sequence 4 capsule was not created: %v", err)
	}
	sequenceTwoDigestAfter, err := fileSHA256(sequenceTwoPath)
	if err != nil || sequenceTwoDigestAfter != sequenceTwoDigest {
		t.Fatalf("existing sequence 2 capsule changed: %q, %v", sequenceTwoDigestAfter, err)
	}
}

func TestActivateFailoverTargetRejectsMissingEngineBeforeOwnershipChange(t *testing.T) {
	test := newCenterTest(t)
	test.enroll(t, "failover-source", "")
	target := test.enroll(t, "failover-target", "")
	if err := test.server.store.RecordNodeHeartbeat(target.NodeID, test.now.Unix(),
		`{"display_drivers":["xvnc"],"installed_engines":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RegisterNodeBrowser("failover-preflight", "failover-source", 7, "offline_autonomous", 0,
		`{"name":"Failover preflight","engine":"chromix","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	before, err := test.server.store.GetBrowser("failover-preflight")
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.ActivateFailoverTarget("failover-preflight", target.NodeID, true); err == nil || !strings.Contains(err.Error(), "chromix") {
		t.Fatalf("failover to target without engine returned %v", err)
	}
	after, err := test.server.store.GetBrowser("failover-preflight")
	if err != nil || after.OwnerNodeID != before.OwnerNodeID || after.OwnerEpoch != before.OwnerEpoch {
		t.Fatalf("failed preflight changed browser ownership: before %#v, after %#v, %v", before, after, err)
	}
}

func TestDirectViewReauthRoundTripAndStoppedGuard(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BP_CENTER_TEST_CHILD_BINARY", executable)
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")
	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-test-password", RecoveryPassphrase: "center direct reauth passphrase"})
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
	enrollment := test.enroll(t, "node-direct", "")
	node, nodeStore, _, _ := startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, "node-direct") {
		t.Fatal("node did not establish mTLS tunnel")
	}

	// Verify heartbeat synced center_origin onto node store.
	deadline := time.Now().Add(5 * time.Second)
	syncedOrigin := ""
	for time.Now().Before(deadline) {
		if got, getErr := nodeStore.GetSetting("center_origin"); getErr == nil && got != "" {
			syncedOrigin = got
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if syncedOrigin != panel.URL {
		t.Fatalf("node synced center_origin = %q, want %q", syncedOrigin, panel.URL)
	}

	directHTTPS := httptest.NewTLSServer(node)
	defer directHTTPS.Close()
	if err := service.SaveNodeSettings("node-direct", directHTTPS.URL, true, 0); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"browser-one", "browser-two"} {
		if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
			BrowserID: id, OwnerNodeID: "node-direct", Name: id, Engine: "chromix",
			DisplayDriver: "selkies", RegionID: "region-us", DisplayID: "auto",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := service.StartManagedBrowser(id, ""); err != nil {
			t.Fatal(err)
		}
	}

	// Unauthenticated top-level view redirects to /login?next=... and preserves next across login & retries.
	unauthClient := panel.Client()
	unauthClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	wantLoginNext := "/login?next=" + url.QueryEscape("/view/browser-one/?direct=1")
	unauthResp, err := unauthClient.Get(panel.URL + "/view/browser-one/?direct=1")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusSeeOther || unauthResp.Header.Get("Location") != wantLoginNext {
		t.Fatalf("unauthenticated direct reauth = %d %q, want %q", unauthResp.StatusCode, unauthResp.Header.Get("Location"), wantLoginNext)
	}
	for _, viewPath := range []string{"/view/browser-one/", "/sessions/sess-1/view/"} {
		resp, getErr := unauthClient.Get(panel.URL + viewPath)
		if getErr != nil {
			t.Fatal(getErr)
		}
		resp.Body.Close()
		want := "/login?next=" + url.QueryEscape(viewPath)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
			t.Fatalf("unauthenticated %s = %d %q, want %q", viewPath, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
	for _, nonRootPath := range []string{"/view/browser-one/_bp/collab", "/view/browser-one/app.js", "/sessions/sess-1/view/app.js"} {
		resp, getErr := unauthClient.Get(panel.URL + nonRootPath)
		if getErr != nil {
			t.Fatal(getErr)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Fatalf("unauthenticated non-root %s = %d %q, want /login", nonRootPath, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	loginPageResp, err := unauthClient.Get(panel.URL + wantLoginNext)
	if err != nil {
		t.Fatal(err)
	}
	loginPageBody, err := io.ReadAll(loginPageResp.Body)
	loginPageResp.Body.Close()
	if err != nil || loginPageResp.StatusCode != http.StatusOK || loginPageResp.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(string(loginPageBody), `name="next" value="/view/browser-one/?direct=1"`) {
		t.Fatalf("login page did not preserve next: status=%d cache=%q body=%s err=%v", loginPageResp.StatusCode, loginPageResp.Header.Get("Cache-Control"), loginPageBody, err)
	}
	badLoginResp, err := unauthClient.PostForm(panel.URL+"/login", url.Values{"password": {"wrong"}, "next": {"/view/browser-one/?direct=1"}})
	if err != nil {
		t.Fatal(err)
	}
	badLoginBody, err := io.ReadAll(badLoginResp.Body)
	badLoginResp.Body.Close()
	if err != nil || badLoginResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(badLoginBody), `name="next" value="/view/browser-one/?direct=1"`) {
		t.Fatalf("failed login lost next input: status=%d body=%s err=%v", badLoginResp.StatusCode, badLoginBody, err)
	}
	for _, unsafeNext := range []string{"https://evil.example/p", "//evil.example/p", "/logout", "/login?x=1"} {
		unsafeResp, getErr := unauthClient.Get(panel.URL + "/login?next=" + url.QueryEscape(unsafeNext))
		if getErr != nil {
			t.Fatal(getErr)
		}
		unsafeBody, _ := io.ReadAll(unsafeResp.Body)
		unsafeResp.Body.Close()
		if !strings.Contains(string(unsafeBody), `name="next" value=""`) {
			t.Fatalf("unsafe next %q was reflected in login form: %s", unsafeNext, unsafeBody)
		}
	}
	okLoginResp, err := unauthClient.PostForm(panel.URL+"/login", url.Values{"password": {"center-test-password"}, "next": {"/view/browser-one/?direct=1"}})
	if err != nil {
		t.Fatal(err)
	}
	okLoginResp.Body.Close()
	if okLoginResp.StatusCode != http.StatusSeeOther || okLoginResp.Header.Get("Location") != "/view/browser-one/?direct=1" {
		t.Fatalf("login with next redirected to %d %q", okLoginResp.StatusCode, okLoginResp.Header.Get("Location"))
	}

	// Authenticated center client + direct TLS client sharing a real cookie jar.
	adminClient, _ := test.login(t)
	adminClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	directJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	directClient := directHTTPS.Client()
	directClient.Jar = directJar
	directClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	extractTicket := func(htmlBody string) string {
		marker := `name="ticket" value="`
		start := strings.Index(htmlBody, marker)
		if start < 0 {
			t.Fatalf("handoff HTML missing hidden ticket input: %s", htmlBody)
		}
		rest := htmlBody[start+len(marker):]
		end := strings.IndexByte(rest, '"')
		if end <= 0 {
			t.Fatalf("handoff HTML malformed hidden ticket input: %s", htmlBody)
		}
		return rest[:end]
	}

	// Round-trip re-auth for BOTH browsers on the same direct node using ONE cookie jar.
	for _, id := range []string{"browser-one", "browser-two"} {
		expiredReq, err := http.NewRequest(http.MethodGet, directHTTPS.URL+"/view/"+id+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		expiredReq.Header.Set("Accept", "text/html,application/xhtml+xml")
		expiredResp, err := directClient.Do(expiredReq)
		if err != nil {
			t.Fatal(err)
		}
		expiredResp.Body.Close()
		wantCenter := panel.URL + "/view/" + id + "/?direct=1"
		if expiredResp.StatusCode != http.StatusSeeOther || expiredResp.Header.Get("Location") != wantCenter {
			t.Fatalf("expired direct view for %s = %d %q, want %q", id, expiredResp.StatusCode, expiredResp.Header.Get("Location"), wantCenter)
		}

		reauthResp, err := adminClient.Get(wantCenter)
		if err != nil {
			t.Fatal(err)
		}
		reauthBody, err := io.ReadAll(reauthResp.Body)
		reauthResp.Body.Close()
		if err != nil || reauthResp.StatusCode != http.StatusOK {
			t.Fatalf("center direct reauth for %s = %d, %v", id, reauthResp.StatusCode, err)
		}
		html := string(reauthBody)
		wantAction := `action="` + directHTTPS.URL + `/view/center-handoff"`
		if !strings.Contains(html, wantAction) || strings.Contains(html, "center-handoff?ticket=") {
			t.Fatalf("center direct handoff form should POST ticket in body, got: %s", html)
		}
		ticket := extractTicket(html)
		handoffResp, err := directClient.PostForm(directHTTPS.URL+"/view/center-handoff", url.Values{"ticket": {ticket}})
		if err != nil {
			t.Fatal(err)
		}
		cookies := handoffResp.Cookies()
		handoffResp.Body.Close()
		if handoffResp.StatusCode != http.StatusSeeOther || handoffResp.Header.Get("Location") != "/view/"+id+"/" {
			t.Fatalf("direct handoff for %s = %d %q", id, handoffResp.StatusCode, handoffResp.Header.Get("Location"))
		}
		if len(cookies) != 1 || cookies[0].Path != "/view/"+id+"/" || !cookies[0].Secure || cookies[0].MaxAge != int((12*time.Hour)/time.Second) {
			t.Fatalf("direct viewer cookie for %s = %#v", id, cookies)
		}
	}

	// Both browsers remain accessible simultaneously in the SAME cookie jar without clobbering each other.
	for _, id := range []string{"browser-one", "browser-two"} {
		viewResp, err := directClient.Get(directHTTPS.URL + "/view/" + id + "/asset")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(viewResp.Body)
		viewResp.Body.Close()
		if err != nil || viewResp.StatusCode != http.StatusOK || string(body) != "view:/asset" {
			t.Fatalf("concurrent direct view for %s = %d %q, %v", id, viewResp.StatusCode, body, err)
		}
	}

	// Clearing node direct_origin falls through to center-proxied view on ?direct=1.
	if err := service.SaveNodeSettings("node-direct", "", false, 0); err != nil {
		t.Fatal(err)
	}
	fallbackResp, err := adminClient.Get(panel.URL + "/view/browser-one/?direct=1")
	if err != nil {
		t.Fatal(err)
	}
	fallbackBody, err := io.ReadAll(fallbackResp.Body)
	fallbackResp.Body.Close()
	if err != nil || fallbackResp.StatusCode != http.StatusOK || !strings.Contains(string(fallbackBody), "./_bp/collab.js") {
		t.Fatalf("direct_origin fallback view = %d %q, %v", fallbackResp.StatusCode, fallbackBody, err)
	}

	// Stopped browser redirects to /browsers/<id> without starting on GET ?direct=1.
	if err := service.SaveNodeSettings("node-direct", directHTTPS.URL, true, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := service.StopManagedBrowser("browser-one"); err != nil {
		t.Fatal(err)
	}
	stoppedResp, err := adminClient.Get(panel.URL + "/view/browser-one/?direct=1")
	if err != nil {
		t.Fatal(err)
	}
	stoppedResp.Body.Close()
	if stoppedResp.StatusCode != http.StatusSeeOther || stoppedResp.Header.Get("Location") != "/browsers/browser-one" {
		t.Fatalf("stopped browser direct reauth = %d %q", stoppedResp.StatusCode, stoppedResp.Header.Get("Location"))
	}
	stoppedRecord, err := service.store.GetBrowser("browser-one")
	if err != nil {
		t.Fatal(err)
	}
	var stoppedSnap browserSnapshot
	_ = json.Unmarshal([]byte(stoppedRecord.SnapshotJSON), &stoppedSnap)
	if stoppedSnap.RunState == "running" {
		t.Fatalf("GET /view/<id>/?direct=1 unexpectedly started stopped browser: %+v", stoppedSnap)
	}
}
