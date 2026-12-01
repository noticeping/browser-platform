package nodeweb

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/sqlstore"
)

type acmeErrorTransport struct{}

func (acmeErrorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("ACME requests disabled in unit test")
}

func TestManagedTLSDirectOriginPushPersistsAndReportsCapabilities(t *testing.T) {
	node, err := New(Config{Dir: t.TempDir(), PanelOrigin: "http://127.0.0.1", TLSListen: ":28443",
		ACMEHTTPClient: &http.Client{Transport: acmeErrorTransport{}}, ACMEPropagationDelay: -1,
		RecoveryPassphrase: "managed TLS node test passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})

	requestBody, err := json.Marshal(struct {
		DirectOrigin string           `json:"direct_origin"`
		ManagedTLS   ManagedTLSConfig `json:"managed_tls"`
	}{DirectOrigin: "https://worker.example.com:28443", ManagedTLS: ManagedTLSConfig{
		Host: " Worker.Example.COM. ", DirectoryURL: " https://acme.example/directory ", Email: " ops@example.com ",
	}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/_center/direct-origin", strings.NewReader(string(requestBody)))
	response := httptest.NewRecorder()
	node.internalTunnelHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("direct-origin push returned %d: %s", response.Code, response.Body.String())
	}
	encoded, err := node.store.GetSetting("managed_tls_json")
	if err != nil {
		t.Fatal(err)
	}
	var persisted ManagedTLSConfig
	if err := json.Unmarshal([]byte(encoded), &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != (ManagedTLSConfig{Host: "worker.example.com", DirectoryURL: "https://acme.example/directory", Email: "ops@example.com"}) {
		t.Fatalf("persisted managed TLS config = %#v", persisted)
	}

	deadline := time.Now().Add(2 * time.Second)
	for node.TLSStatus().LastError == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	status := node.TLSStatus()
	if status.Host != "worker.example.com" || status.State == "" || status.LastError == "" {
		t.Fatalf("managed TLS status = %#v", status)
	}
	heartbeat, _, _ := node.buildHeartbeatRequest("serial", nil, nil)
	capabilities := heartbeat.Capabilities
	if capabilities.TLSListenAddr != ":28443" || capabilities.TLSCertHost != "worker.example.com" ||
		capabilities.TLSCertState != status.State || capabilities.TLSCertError == "" {
		t.Fatalf("TLS heartbeat capabilities = %#v", capabilities)
	}
	if _, err := node.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "worker.example.com"}); err == nil {
		t.Fatal("certificate was available before issuance")
	}
}

func TestManagedTLSPersistenceRestoresCachedCertificate(t *testing.T) {
	dir := t.TempDir()
	initial, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1", RecoveryPassphrase: "managed TLS restart passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	if err := initial.applyManagedTLS(ManagedTLSConfig{Host: " Viewer.Example.COM ", DirectoryURL: " https://acme.example/directory "}); err != nil {
		t.Fatal(err)
	}
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	writeCachedTestCertificate(t, dir, "viewer.example.com")

	restarted, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1", TLSListen: "127.0.0.1:0",
		ACMEHTTPClient: &http.Client{Transport: acmeErrorTransport{}}, RecoveryPassphrase: "managed TLS restart passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restarted.Close(); err != nil {
			t.Errorf("close restarted node: %v", err)
		}
	})
	config := restarted.TLSConfig()
	if config == nil || config.MinVersion != tls.VersionTLS12 || len(config.NextProtos) != 2 {
		t.Fatalf("TLS config = %#v", config)
	}
	certificate, err := config.GetCertificate(&tls.ClientHelloInfo{ServerName: "viewer.example.com"})
	if err != nil {
		t.Fatalf("cached certificate was not available after restart: %v", err)
	}
	if certificate.Leaf == nil || certificate.Leaf.VerifyHostname("viewer.example.com") != nil {
		t.Fatalf("restored certificate leaf = %#v", certificate.Leaf)
	}
	status := restarted.TLSStatus()
	if status.Host != "viewer.example.com" || status.State != "ready" || status.NotAfter != certificate.Leaf.NotAfter.Unix() {
		t.Fatalf("restored TLS status = %#v", status)
	}
	heartbeat, _, _ := restarted.buildHeartbeatRequest("serial", nil, nil)
	capabilities := heartbeat.Capabilities
	if capabilities.TLSListenAddr != "127.0.0.1:0" || capabilities.TLSCertHost != status.Host || capabilities.TLSCertState != status.State ||
		capabilities.TLSCertNotAfter != status.NotAfter || capabilities.TLSCertError != "" {
		t.Fatalf("restored TLS capabilities = %#v", capabilities)
	}
}

func TestTLSConfigIsNilWhenBuiltInTLSIsDisabled(t *testing.T) {
	node := startTestNode(t)
	if node.TLSConfig() != nil || node.TLSStatus().State != "idle" {
		t.Fatalf("disabled built-in TLS config/status = %#v/%#v", node.TLSConfig(), node.TLSStatus())
	}
}

func TestCenterHeartbeatAppliesChangedManagedTLS(t *testing.T) {
	certificates := newCenterSyncTestCertificates(t)
	center := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(centerHeartbeatResponse{ManagedTLS: &ManagedTLSConfig{
			Host: " Worker.Example.Test. ", DirectoryURL: " https://acme.example/directory ", Email: " ops@example.test ",
		}})
	}))
	center.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificates.serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: certificates.clientCAs, NextProtos: []string{"http/1.1"}}
	center.StartTLS()
	defer center.Close()

	dir := t.TempDir()
	store, err := sqlstore.OpenNodeStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	node, err := New(Config{Dir: dir, PanelOrigin: "http://127.0.0.1", TLSListen: "127.0.0.1:0", Store: store,
		ACMEHTTPClient: &http.Client{Transport: acmeErrorTransport{}}, RecoveryPassphrase: "heartbeat managed TLS passphrase"})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	keyCipher, err := store.SealSecret(string(certificates.clientKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := json.Marshal(centerEnrollment{NodeID: "sync-node", MTLSURL: center.URL, CertSerial: "serial",
		CertPEM: string(certificates.clientCertificatePEM), KeyCipher: keyCipher, CACertPEM: string(certificates.rootPEM),
		CenterVaultPub: hex.EncodeToString(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting("enrollment_json", string(enrollment)); err != nil {
		t.Fatal(err)
	}
	if err := node.syncCenterOnce(); err != nil {
		t.Fatal(err)
	}
	encoded, err := store.GetSetting("managed_tls_json")
	if err != nil {
		t.Fatal(err)
	}
	var managedTLS ManagedTLSConfig
	if err := json.Unmarshal([]byte(encoded), &managedTLS); err != nil {
		t.Fatal(err)
	}
	if managedTLS != (ManagedTLSConfig{Host: "worker.example.test", DirectoryURL: "https://acme.example/directory", Email: "ops@example.test"}) ||
		node.TLSStatus().Host != "worker.example.test" {
		t.Fatalf("heartbeat managed TLS config/status = %#v/%#v", managedTLS, node.TLSStatus())
	}
}

func writeCachedTestCertificate(t *testing.T, dir, host string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: bigSerial(t), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "acme")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(cacheDir, host+".crt"), certificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, host+".key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func bigSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	return serial
}
