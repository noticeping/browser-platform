package nodeweb

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func TestCenterSyncReusesClientAndSendsChangedSnapshots(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	validFrom := time.Now().Add(-time.Hour)
	validUntil := time.Now().Add(24 * time.Hour)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test center CA"},
		NotBefore: validFrom, NotAfter: validUntil, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCertificate, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "bp-center"},
		NotBefore: validFrom, NotAfter: validUntil, DNSNames: []string{"bp-center"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, rootTemplate, &serverKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER}))
	if err != nil {
		t.Fatal(err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "sync-node"},
		NotBefore: validFrom, NotAfter: validUntil, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, rootTemplate, &clientKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCertificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	clientKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKeyDER})
	_, err = tls.X509KeyPair(clientCertificatePEM, clientKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(rootCertificate)

	type observedSnapshot struct {
		present bool
		value   string
	}
	var observed []observedSnapshot
	var savedSnapshots = make(map[string]string)
	var responseInterval = 90
	var mu sync.Mutex
	var connections atomic.Int32
	var heartbeatRequests int
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad heartbeat", http.StatusBadRequest)
			return
		}
		var browserReports []map[string]json.RawMessage
		if err := json.Unmarshal(request["browsers"], &browserReports); err != nil {
			http.Error(w, "bad browser reports", http.StatusBadRequest)
			return
		}
		mu.Lock()
		heartbeatRequests++
		for _, report := range browserReports {
			var browserID string
			_ = json.Unmarshal(report["browser_id"], &browserID)
			snapshotRaw, present := report["snapshot_json"]
			var snapshot string
			if present {
				_ = json.Unmarshal(snapshotRaw, &snapshot)
				savedSnapshots[browserID] = snapshot
			}
			observed = append(observed, observedSnapshot{present: present, value: snapshot})
		}
		needSnapshots := []string(nil)
		if heartbeatRequests == 4 {
			delete(savedSnapshots, "browser-delta")
			needSnapshots = []string{"browser-delta"}
		}
		interval := responseInterval
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(centerHeartbeatResponse{HeartbeatIntervalSeconds: interval, NeedSnapshots: needSnapshots})
	})
	center := httptest.NewUnstartedServer(handler)
	center.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, NextProtos: []string{"http/1.1"}}
	center.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	center.StartTLS()
	defer center.Close()

	nodeDir := filepath.Join(t.TempDir(), "node")
	store, err := sqlstore.OpenNodeStore(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting("browser_defaults_json", `{"heartbeat_interval_seconds":75}`); err != nil {
		t.Fatal(err)
	}
	nodeServer, err := New(Config{Dir: nodeDir, PanelOrigin: "http://127.0.0.1", Backend: "native", Store: store,
		AdminPassword: "sync-test-password", RecoveryPassphrase: "sync test recovery passphrase"})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	defer nodeServer.Close()
	if interval := nodeServer.currentHeartbeatInterval(); interval != 75*time.Second {
		t.Fatalf("startup heartbeat interval = %s", interval)
	}
	if err := store.CreateBrowser("browser-delta", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateBrowserConfig("browser-delta", func(config *sqlstore.BrowserConfig) error {
		config.Name, config.Engine, config.DisplayDriver, config.LeasePolicy = "Original", "chromix", "xvnc", "strict_lease"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keyCipher, err := store.SealSecret(string(clientKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	enrollmentJSON, err := json.Marshal(centerEnrollment{NodeID: "sync-node", MTLSURL: center.URL, CertSerial: "serial-1",
		CertPEM: string(clientCertificatePEM), KeyCipher: keyCipher, CACertPEM: string(rootPEM)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting("enrollment_json", string(enrollmentJSON)); err != nil {
		t.Fatal(err)
	}

	clientOne, _, err := nodeServer.centerSyncClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeServer.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	clientTwo, _, err := nodeServer.centerSyncClient()
	if err != nil {
		t.Fatal(err)
	}
	if clientOne != clientTwo {
		t.Fatal("consecutive heartbeat calls did not reuse the cached HTTP client")
	}
	if err := nodeServer.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	firstSnapshot := observed[0].value
	firstSnapshotPresent := observed[0].present
	secondSnapshotPresent := observed[1].present
	storedAfterSecond := savedSnapshots["browser-delta"]
	mu.Unlock()
	if !firstSnapshotPresent || secondSnapshotPresent {
		t.Fatalf("snapshot presence in first two heartbeats = %v/%v", firstSnapshotPresent, secondSnapshotPresent)
	}
	if storedAfterSecond != firstSnapshot {
		t.Fatal("center's stored snapshot changed after a heartbeat omitted the unchanged snapshot")
	}
	if interval := nodeServer.currentHeartbeatInterval(); interval != 90*time.Second {
		t.Fatalf("heartbeat response interval = %s", interval)
	}
	if encoded, err := store.GetSetting("browser_defaults_json"); err != nil || noderuntime.ParseBrowserDefaults(encoded).HeartbeatIntervalSeconds != 90 {
		t.Fatalf("persisted heartbeat interval = %q, %v", encoded, err)
	}

	if err := store.UpdateBrowserConfig("browser-delta", func(config *sqlstore.BrowserConfig) error {
		config.Name = "Changed"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := nodeServer.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	thirdSnapshotPresent := observed[2].present
	updatedSnapshot := savedSnapshots["browser-delta"]
	mu.Unlock()
	if !thirdSnapshotPresent || !strings.Contains(updatedSnapshot, `"name":"Changed"`) {
		t.Fatalf("changed snapshot was not sent: present=%v snapshot=%s", thirdSnapshotPresent, updatedSnapshot)
	}

	if err := nodeServer.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-nodeServer.centerSyncNotify:
	default:
		t.Fatal("NeedSnapshots response did not schedule an immediate sync")
	}
	if err := nodeServer.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	fifthSnapshotPresent := observed[4].present
	mu.Unlock()
	if !fifthSnapshotPresent {
		t.Fatal("snapshot requested by center was not resent")
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("TLS connection count across heartbeats = %d, want 1", got)
	}

	for len(nodeServer.heartbeatIntervalChanged) > 0 {
		<-nodeServer.heartbeatIntervalChanged
	}
	defaults := noderuntime.ParseBrowserDefaults("")
	defaults.HeartbeatIntervalSeconds = 42
	encodedDefaults, err := json.Marshal(defaults)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/_center/policies/defaults", bytes.NewReader(encodedDefaults))
	recorder := httptest.NewRecorder()
	nodeServer.centerBrowserDefaults(recorder, request)
	if recorder.Code != http.StatusOK || nodeServer.currentHeartbeatInterval() != 42*time.Second {
		t.Fatalf("center defaults response/interval = %d/%s", recorder.Code, nodeServer.currentHeartbeatInterval())
	}
	select {
	case <-nodeServer.heartbeatIntervalChanged:
	default:
		t.Fatal("browser defaults update did not notify the heartbeat loop")
	}
	mu.Lock()
	responseInterval = 45
	mu.Unlock()
	if err := nodeServer.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	if nodeServer.currentHeartbeatInterval() != 45*time.Second {
		t.Fatalf("updated heartbeat response interval = %s", nodeServer.currentHeartbeatInterval())
	}
}
