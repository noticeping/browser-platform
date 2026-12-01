package nodetls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"browser-platform/v3/internal/nodedns"
)

const testHost = "n-7f3a9c12.n.example.test"

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(duration time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(duration)
	c.mu.Unlock()
}

type dns01Store struct {
	store *nodedns.MemoryStore
}

func (d dns01Store) Present(_ context.Context, host, value string) error {
	return d.store.SetACMETXT(nodeLabel(host), value, 5*time.Minute)
}

func (d dns01Store) CleanUp(_ context.Context, host, value string) error {
	return d.store.ClearACMETXT(nodeLabel(host), value)
}

type testFixture struct {
	managerConfig Config
	cacheDir      string
	clock         *testClock
	store         *nodedns.MemoryStore
	acme          *localACME
	rootPool      *x509.CertPool
}

func newTestFixture(t *testing.T, cacheDir string) *testFixture {
	t.Helper()
	clock := &testClock{now: time.Now().UTC().Truncate(time.Second)}
	store := nodedns.NewMemoryStoreWithClock(clock.Now)
	if err := store.SyncZone(nodedns.ZoneConfig{Zone: "n.example.test", NSHost: "ns.n.example.test"}); err != nil {
		t.Fatal(err)
	}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddress := packetConn.LocalAddr().(*net.UDPAddr)
	tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(udpAddress.Port)))
	if err != nil {
		packetConn.Close()
		t.Fatal(err)
	}
	dnsContext, cancelDNS := context.WithCancel(context.Background())
	dnsServer := nodedns.NewServer(store)
	dnsDone := make(chan struct{})
	go func() {
		defer close(dnsDone)
		dnsServer.ServeConns(dnsContext, packetConn, tcpListener)
	}()

	acmeServer := newLocalACME(clock.Now, net.JoinHostPort("127.0.0.1", fmt.Sprint(udpAddress.Port)))
	server := httptest.NewTLSServer(acmeServer)
	acmeServer.baseURL = server.URL
	rootPool := x509.NewCertPool()
	rootPool.AddCert(acmeServer.rootCert)
	managerConfig := Config{
		CacheDir:         cacheDir,
		DNS01:            dns01Store{store: store},
		HTTPClient:       server.Client(),
		Now:              clock.Now,
		PropagationDelay: -1,
	}
	cleanup := func() {
		server.Close()
		cancelDNS()
		<-dnsDone
	}
	t.Cleanup(cleanup)
	return &testFixture{
		managerConfig: managerConfig,
		cacheDir:      cacheDir,
		clock:         clock,
		store:         store,
		acme:          acmeServer,
		rootPool:      rootPool,
	}
}

func TestFirstIssuanceUsesRealDNSAndServesTLS(t *testing.T) {
	fixture := newTestFixture(t, filepath.Join(t.TempDir(), "cert-cache"))
	manager, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetTarget(Target{Host: " " + strings.ToUpper(testHost) + ". ", DirectoryURL: fixture.acme.directoryURL("directory"), Email: "ops@example.test"})
	if err := manager.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	status := manager.Status()
	if status.State != StateReady || status.Host != testHost || status.NotAfter == 0 || status.LastError != "" {
		t.Fatalf("unexpected status: %+v", status)
	}
	certificate, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.Leaf.VerifyHostname(testHost); err != nil {
		t.Fatal(err)
	}
	for _, hello := range []*tls.ClientHelloInfo{
		nil,
		{ServerName: ""},
		{ServerName: "other.example.test"},
	} {
		_, err := manager.GetCertificate(hello)
		if err == nil {
			t.Fatalf("GetCertificate(%+v) succeeded without the configured SNI", hello)
		}
		if err.Error() != "no TLS certificate ready for host" {
			t.Fatalf("GetCertificate(%+v) returned an unexpected error: %v", hello, err)
		}
	}
	if got := fixture.store.LookupACMETXT(nodeLabel(testHost)); len(got) != 0 {
		t.Fatalf("ACME TXT records remain after cleanup: %v", got)
	}
	assertFileMode(t, filepath.Join(fixture.cacheDir, testHost+".key"), 0600)
	accountKeys, err := filepath.Glob(filepath.Join(fixture.cacheDir, "account-*.key"))
	if err != nil {
		t.Fatal(err)
	}
	if len(accountKeys) != 1 {
		t.Fatalf("got %d account keys, want 1", len(accountKeys))
	}
	assertFileMode(t, accountKeys[0], 0600)
	if !fixture.acme.dnsChecks.Load() {
		t.Fatal("ACME server did not validate DNS over loopback UDP")
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		io.WriteString(response, "served")
	}))
	server.TLS = &tls.Config{GetCertificate: manager.GetCertificate, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	noSNListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer noSNListener.Close()
	serverHandshake := make(chan error, 1)
	go func() {
		connection, err := noSNListener.Accept()
		if err != nil {
			serverHandshake <- err
			return
		}
		defer connection.Close()
		serverConnection := tls.Server(connection, &tls.Config{GetCertificate: manager.GetCertificate, MinVersion: tls.VersionTLS12})
		serverHandshake <- serverConnection.Handshake()
	}()
	connection, err := net.Dial("tcp", noSNListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	noSNIClient := tls.Client(connection, &tls.Config{ServerName: "", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	clientHandshakeErr := noSNIClient.Handshake()
	noSNIClient.Close()
	if clientHandshakeErr == nil {
		t.Fatal("TLS handshake without SNI succeeded")
	}
	if err := <-serverHandshake; err == nil {
		t.Fatal("TLS server accepted a handshake without SNI")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: fixture.rootPool, ServerName: testHost, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Get("https://" + testHost)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "served" {
		t.Fatalf("got response body %q", body)
	}
}

func TestRestartReusesCachedCertificate(t *testing.T) {
	fixture := newTestFixture(t, filepath.Join(t.TempDir(), "cert-cache"))
	first, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Host: testHost, DirectoryURL: fixture.acme.directoryURL("directory")}
	first.SetTarget(target)
	if err := first.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	original, err := first.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	orderCount := fixture.acme.orderCountValue()
	second, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	second.SetTarget(target)
	cached, err := second.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	if cached.Leaf.SerialNumber.Cmp(original.Leaf.SerialNumber) != 0 {
		t.Fatal("restart loaded a different certificate")
	}
	if second.Status().State != StateReady {
		t.Fatalf("restart status is not ready: %+v", second.Status())
	}
	if err := second.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := fixture.acme.orderCountValue(); got != orderCount {
		t.Fatalf("restart created %d additional orders", got-orderCount)
	}
}

func TestClockDrivenRenewalHotSwapsCertificate(t *testing.T) {
	fixture := newTestFixture(t, filepath.Join(t.TempDir(), "cert-cache"))
	fixture.managerConfig.RenewBefore = 30 * 24 * time.Hour
	manager, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetTarget(Target{Host: testHost, DirectoryURL: fixture.acme.directoryURL("directory")})
	if err := manager.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(75 * 24 * time.Hour)
	if err := manager.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	second, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	if first.Leaf.SerialNumber.Cmp(second.Leaf.SerialNumber) == 0 {
		t.Fatal("renewal retained the prior certificate serial")
	}
	if !second.Leaf.NotAfter.After(first.Leaf.NotAfter) {
		t.Fatalf("renewed certificate expires at %s, prior expires at %s", second.Leaf.NotAfter, first.Leaf.NotAfter)
	}
}

func TestRenewalFailurePreservesUnexpiredCertificate(t *testing.T) {
	fixture := newTestFixture(t, filepath.Join(t.TempDir(), "cert-cache"))
	fixture.managerConfig.RenewBefore = 30 * 24 * time.Hour
	manager, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetTarget(Target{Host: testHost, DirectoryURL: fixture.acme.directoryURL("directory")})
	if err := manager.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	original, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(75 * 24 * time.Hour)
	fixture.acme.setOrderFailure(true)
	err = manager.EnsureNow(context.Background())
	if err == nil {
		t.Fatal("renewal unexpectedly succeeded")
	}
	status := manager.Status()
	if status.State != StateError || status.LastError == "" {
		t.Fatalf("unexpected renewal failure status: %+v", status)
	}
	active, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: testHost})
	if err != nil {
		t.Fatal(err)
	}
	if active.Leaf.SerialNumber.Cmp(original.Leaf.SerialNumber) != 0 {
		t.Fatal("renewal failure replaced the active certificate")
	}
	if !fixture.clock.Now().Before(active.Leaf.NotAfter) {
		t.Fatal("preserved certificate is expired")
	}
}

func TestDirectorySwitchAndTargetClear(t *testing.T) {
	fixture := newTestFixture(t, filepath.Join(t.TempDir(), "cert-cache"))
	manager, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetTarget(Target{Host: testHost, DirectoryURL: fixture.acme.directoryURL("directory")})
	if err := manager.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	secondHost := "n-12345678.n.example.test"
	manager.SetTarget(Target{Host: secondHost, DirectoryURL: fixture.acme.directoryURL("directory-two")})
	if err := manager.EnsureNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	accountKeys, err := filepath.Glob(filepath.Join(fixture.cacheDir, "account-*.key"))
	if err != nil {
		t.Fatal(err)
	}
	if len(accountKeys) != 2 || filepath.Base(accountKeys[0]) == filepath.Base(accountKeys[1]) {
		t.Fatalf("directory switch produced account key files %v", accountKeys)
	}
	manager.SetTarget(Target{})
	if status := manager.Status(); status.State != StateIdle || status.Host != "" {
		t.Fatalf("target clear did not set idle status: %+v", status)
	}
	if _, err := manager.GetCertificate(nil); err == nil {
		t.Fatal("target clear left an active certificate")
	}
}

func TestBackgroundLoopReconcilesAndWaitsForCancellation(t *testing.T) {
	fixture := newTestFixture(t, filepath.Join(t.TempDir(), "cert-cache"))
	ready := make(chan struct{}, 1)
	fixture.managerConfig.OnStatusChange = func(status Status) {
		if status.State == StateReady {
			select {
			case ready <- struct{}{}:
			default:
			}
		}
	}
	manager, err := NewManager(fixture.managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	manager.SetTarget(Target{Host: testHost, DirectoryURL: fixture.acme.directoryURL("directory")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("background loop did not issue a certificate")
	}
	cancel()
	manager.Wait()
	if manager.Status().State != StateReady {
		t.Fatalf("background loop ended with status %+v", manager.Status())
	}
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode is %04o, want %04o", path, got, want)
	}
}

func nodeLabel(host string) string {
	return strings.SplitN(host, ".", 2)[0]
}

type localACME struct {
	mu          sync.Mutex
	baseURL     string
	rootCert    *x509.Certificate
	rootKey     *ecdsa.PrivateKey
	now         func() time.Time
	resolver    *net.Resolver
	accounts    map[string]*ecdsa.PublicKey
	thumbprints map[string]string
	nonces      map[string]struct{}
	orders      map[string]*localOrder
	nextNonce   uint64
	nextOrder   uint64
	nextSerial  int64
	failOrder   bool
	orderCount  int
	dnsChecks   atomic.Bool
}

type localOrder struct {
	uri        string
	host       string
	authzURI   string
	challenge  string
	thumbprint string
	accepted   bool
	certURL    string
	certPEM    []byte
}

type jwsEnvelope struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwsProtected struct {
	Algorithm string          `json:"alg"`
	Nonce     string          `json:"nonce"`
	URL       string          `json:"url"`
	JWK       json.RawMessage `json:"jwk"`
	KID       string          `json:"kid"`
}

type ecJWK struct {
	Curve string `json:"crv"`
	Type  string `json:"kty"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

type verifiedJWS struct {
	Payload    []byte
	PublicKey  *ecdsa.PublicKey
	Thumbprint string
}

func newLocalACME(now func() time.Time, dnsAddress string) *localACME {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	nowTime := now()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Browser Platform Test CA"},
		NotBefore:             nowTime.Add(-time.Hour),
		NotAfter:              nowTime.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		panic(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		panic(err)
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddress)
		},
	}
	return &localACME{
		rootCert:    rootCert,
		rootKey:     rootKey,
		now:         now,
		resolver:    resolver,
		accounts:    make(map[string]*ecdsa.PublicKey),
		thumbprints: make(map[string]string),
		nonces:      make(map[string]struct{}),
		orders:      make(map[string]*localOrder),
	}
}

func (s *localACME) directoryURL(name string) string {
	return s.baseURL + "/" + name
}

func (s *localACME) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/directory" || request.URL.Path == "/directory-two" {
		response.Header().Set("Content-Type", "application/json")
		json.NewEncoder(response).Encode(map[string]string{
			"newNonce":   s.baseURL + "/nonce",
			"newAccount": s.baseURL + "/account",
			"newOrder":   s.baseURL + "/order",
		})
		return
	}
	if request.URL.Path == "/nonce" {
		s.writeNonce(response)
		return
	}
	verified, err := s.verifyJWS(request)
	if err != nil {
		s.writeProblem(response, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case request.URL.Path == "/account":
		s.handleAccount(response, verified)
	case request.URL.Path == "/order":
		s.handleNewOrder(response, verified)
	case strings.HasPrefix(request.URL.Path, "/order/"):
		s.handleOrder(response, request.URL.Path)
	case strings.HasPrefix(request.URL.Path, "/authorization/"):
		s.handleAuthorization(response, request.URL.Path, verified)
	case strings.HasPrefix(request.URL.Path, "/challenge/"):
		s.handleChallenge(response, request.URL.Path, verified)
	case strings.HasPrefix(request.URL.Path, "/finalize/"):
		s.handleFinalize(response, request.URL.Path, verified)
	case strings.HasPrefix(request.URL.Path, "/certificate/"):
		s.handleCertificate(response, request.URL.Path)
	default:
		s.writeProblem(response, http.StatusNotFound, "unknown ACME endpoint")
	}
}

func (s *localACME) writeNonce(response http.ResponseWriter) {
	s.mu.Lock()
	s.nextNonce++
	nonce := fmt.Sprintf("test-nonce-%d", s.nextNonce)
	s.nonces[nonce] = struct{}{}
	s.mu.Unlock()
	response.Header().Set("Replay-Nonce", nonce)
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(http.StatusOK)
}

func (s *localACME) writeJSONHeaders(response http.ResponseWriter, status int) {
	s.mu.Lock()
	s.nextNonce++
	nonce := fmt.Sprintf("test-nonce-%d", s.nextNonce)
	s.nonces[nonce] = struct{}{}
	s.mu.Unlock()
	response.Header().Set("Replay-Nonce", nonce)
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(status)
}

func (s *localACME) writeProblem(response http.ResponseWriter, status int, detail string) {
	s.mu.Lock()
	s.nextNonce++
	nonce := fmt.Sprintf("test-nonce-%d", s.nextNonce)
	s.nonces[nonce] = struct{}{}
	s.mu.Unlock()
	response.Header().Set("Replay-Nonce", nonce)
	response.Header().Set("Content-Type", "application/problem+json")
	response.WriteHeader(status)
	json.NewEncoder(response).Encode(struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
		Status int    `json:"status"`
	}{Type: "urn:ietf:params:acme:error:serverInternal", Detail: detail, Status: status})
}

func (s *localACME) verifyJWS(request *http.Request) (verifiedJWS, error) {
	var envelope jwsEnvelope
	if err := json.NewDecoder(request.Body).Decode(&envelope); err != nil {
		return verifiedJWS{}, err
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
	if err != nil {
		return verifiedJWS{}, err
	}
	var protected jwsProtected
	if err := json.Unmarshal(protectedJSON, &protected); err != nil {
		return verifiedJWS{}, err
	}
	if protected.URL != s.baseURL+request.URL.RequestURI() {
		return verifiedJWS{}, fmt.Errorf("JWS URL %q did not match request", protected.URL)
	}
	s.mu.Lock()
	if _, ok := s.nonces[protected.Nonce]; !ok {
		s.mu.Unlock()
		return verifiedJWS{}, fmt.Errorf("unknown ACME nonce")
	}
	delete(s.nonces, protected.Nonce)
	var publicKey *ecdsa.PublicKey
	thumbprint := ""
	if len(protected.JWK) != 0 {
		publicKey, thumbprint, err = parseJWK(protected.JWK)
	}
	if protected.KID != "" {
		publicKey = s.accounts[protected.KID]
		thumbprint = s.thumbprints[protected.KID]
	}
	s.mu.Unlock()
	if err != nil {
		return verifiedJWS{}, err
	}
	if publicKey == nil || protected.Algorithm != "ES256" {
		return verifiedJWS{}, fmt.Errorf("unsupported ACME account key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return verifiedJWS{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != 64 {
		return verifiedJWS{}, fmt.Errorf("invalid JWS signature")
	}
	signed := []byte(envelope.Protected + "." + envelope.Payload)
	digest := sha256.Sum256(signed)
	if !ecdsa.Verify(publicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return verifiedJWS{}, fmt.Errorf("invalid JWS signature")
	}
	return verifiedJWS{Payload: payload, PublicKey: publicKey, Thumbprint: thumbprint}, nil
}

func parseJWK(data []byte) (*ecdsa.PublicKey, string, error) {
	var jwk ecJWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, "", err
	}
	if jwk.Curve != "P-256" || jwk.Type != "EC" {
		return nil, "", fmt.Errorf("unsupported JWK")
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, "", err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, "", err
	}
	publicKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}
	if !publicKey.Curve.IsOnCurve(publicKey.X, publicKey.Y) {
		return nil, "", fmt.Errorf("JWK point is outside P-256")
	}
	canonical, err := json.Marshal(struct {
		Curve string `json:"crv"`
		Type  string `json:"kty"`
		X     string `json:"x"`
		Y     string `json:"y"`
	}{Curve: jwk.Curve, Type: jwk.Type, X: jwk.X, Y: jwk.Y})
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(canonical)
	return publicKey, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func (s *localACME) handleAccount(response http.ResponseWriter, request verifiedJWS) {
	kid := s.baseURL + "/account/" + request.Thumbprint
	s.mu.Lock()
	_, exists := s.accounts[kid]
	s.accounts[kid] = request.PublicKey
	s.thumbprints[kid] = request.Thumbprint
	s.mu.Unlock()
	response.Header().Set("Location", kid)
	status := http.StatusCreated
	if exists {
		status = http.StatusOK
	}
	response.Header().Set("Content-Type", "application/json")
	s.writeJSONHeaders(response, status)
	json.NewEncoder(response).Encode(struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	}{Status: "valid", Contact: []string{}})
}

func (s *localACME) handleNewOrder(response http.ResponseWriter, request verifiedJWS) {
	var payload struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := json.Unmarshal(request.Payload, &payload); err != nil || len(payload.Identifiers) != 1 || payload.Identifiers[0].Type != "dns" {
		s.writeProblem(response, http.StatusBadRequest, "invalid order identifiers")
		return
	}
	s.mu.Lock()
	if s.failOrder {
		s.mu.Unlock()
		s.writeProblem(response, http.StatusBadRequest, "forced ACME order failure")
		return
	}
	s.nextOrder++
	orderID := fmt.Sprint(s.nextOrder)
	s.orderCount++
	orderURI := s.baseURL + "/order/" + orderID
	authzURI := s.baseURL + "/authorization/" + orderID
	order := &localOrder{
		uri:        orderURI,
		host:       payload.Identifiers[0].Value,
		authzURI:   authzURI,
		challenge:  "dns-token-" + orderID,
		thumbprint: request.Thumbprint,
	}
	s.orders[orderID] = order
	s.mu.Unlock()
	response.Header().Set("Location", orderURI)
	response.Header().Set("Content-Type", "application/json")
	s.writeJSONHeaders(response, http.StatusCreated)
	json.NewEncoder(response).Encode(s.orderJSON(order, "pending"))
}

func (s *localACME) orderJSON(order *localOrder, status string) struct {
	Status         string              `json:"status"`
	Expires        string              `json:"expires"`
	Identifiers    []map[string]string `json:"identifiers"`
	Authorizations []string            `json:"authorizations"`
	Finalize       string              `json:"finalize"`
	Certificate    string              `json:"certificate,omitempty"`
} {
	return struct {
		Status         string              `json:"status"`
		Expires        string              `json:"expires"`
		Identifiers    []map[string]string `json:"identifiers"`
		Authorizations []string            `json:"authorizations"`
		Finalize       string              `json:"finalize"`
		Certificate    string              `json:"certificate,omitempty"`
	}{
		Status:         status,
		Expires:        s.now().Add(time.Hour).Format(time.RFC3339),
		Identifiers:    []map[string]string{{"type": "dns", "value": order.host}},
		Authorizations: []string{order.authzURI},
		Finalize:       s.baseURL + "/finalize/" + strings.TrimPrefix(order.uri, s.baseURL+"/order/"),
		Certificate:    order.certURL,
	}
}

func (s *localACME) handleOrder(response http.ResponseWriter, path string) {
	order, ok := s.orderForPath(path)
	if !ok {
		s.writeProblem(response, http.StatusNotFound, "unknown order")
		return
	}
	status := "pending"
	if order.accepted {
		status = "ready"
	}
	response.Header().Set("Location", order.uri)
	response.Header().Set("Content-Type", "application/json")
	s.writeJSONHeaders(response, http.StatusOK)
	json.NewEncoder(response).Encode(s.orderJSON(order, status))
}

func (s *localACME) handleAuthorization(response http.ResponseWriter, path string, _ verifiedJWS) {
	order, ok := s.orderForPath(path)
	if !ok {
		s.writeProblem(response, http.StatusNotFound, "unknown authorization")
		return
	}
	status := "pending"
	challengeStatus := "pending"
	if order.accepted {
		status = "valid"
		challengeStatus = "valid"
	}
	response.Header().Set("Content-Type", "application/json")
	s.writeJSONHeaders(response, http.StatusOK)
	json.NewEncoder(response).Encode(struct {
		Identifier map[string]string   `json:"identifier"`
		Status     string              `json:"status"`
		Challenges []map[string]string `json:"challenges"`
	}{
		Identifier: map[string]string{"type": "dns", "value": order.host},
		Status:     status,
		Challenges: []map[string]string{{
			"type":   "dns-01",
			"url":    s.baseURL + "/challenge/" + strings.TrimPrefix(order.uri, s.baseURL+"/order/"),
			"token":  order.challenge,
			"status": challengeStatus,
		}},
	})
}

func (s *localACME) handleChallenge(response http.ResponseWriter, path string, _ verifiedJWS) {
	order, ok := s.orderForPath(path)
	if !ok {
		s.writeProblem(response, http.StatusNotFound, "unknown challenge")
		return
	}
	expected := dns01Expected(order.challenge, order.thumbprint)
	values, err := s.resolver.LookupTXT(context.Background(), "_acme-challenge."+order.host)
	if err != nil || !contains(values, expected) {
		s.writeProblem(response, http.StatusBadRequest, "DNS-01 TXT did not match account thumbprint and challenge token")
		return
	}
	s.dnsChecks.Store(true)
	s.mu.Lock()
	order.accepted = true
	s.mu.Unlock()
	response.Header().Set("Content-Type", "application/json")
	s.writeJSONHeaders(response, http.StatusOK)
	json.NewEncoder(response).Encode(struct {
		Type   string `json:"type"`
		URL    string `json:"url"`
		Token  string `json:"token"`
		Status string `json:"status"`
	}{Type: "dns-01", URL: s.baseURL + path, Token: order.challenge, Status: "processing"})
}

func (s *localACME) handleFinalize(response http.ResponseWriter, path string, request verifiedJWS) {
	order, ok := s.orderForPath(path)
	if !ok || !order.accepted {
		s.writeProblem(response, http.StatusBadRequest, "order authorization is incomplete")
		return
	}
	var payload struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(request.Payload, &payload); err != nil {
		s.writeProblem(response, http.StatusBadRequest, "invalid CSR payload")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(payload.CSR)
	if err != nil {
		s.writeProblem(response, http.StatusBadRequest, "invalid CSR encoding")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != order.host {
		s.writeProblem(response, http.StatusBadRequest, "invalid CSR")
		return
	}
	s.mu.Lock()
	s.nextSerial++
	serial := big.NewInt(s.nextSerial + 1)
	s.mu.Unlock()
	now := s.now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		DNSNames:     append([]string(nil), csr.DNSNames...),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, s.rootCert, csr.PublicKey, s.rootKey)
	if err != nil {
		s.writeProblem(response, http.StatusInternalServerError, err.Error())
		return
	}
	certificatePEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.rootCert.Raw})...)
	s.mu.Lock()
	order.certURL = s.baseURL + "/certificate/" + strings.TrimPrefix(order.uri, s.baseURL+"/order/")
	order.certPEM = certificatePEM
	s.mu.Unlock()
	response.Header().Set("Location", order.uri)
	response.Header().Set("Content-Type", "application/json")
	s.writeJSONHeaders(response, http.StatusOK)
	json.NewEncoder(response).Encode(s.orderJSON(order, "valid"))
}

func (s *localACME) handleCertificate(response http.ResponseWriter, path string) {
	order, ok := s.orderForPath(path)
	if !ok || len(order.certPEM) == 0 {
		s.writeProblem(response, http.StatusNotFound, "unknown certificate")
		return
	}
	s.mu.Lock()
	certificatePEM := append([]byte(nil), order.certPEM...)
	s.mu.Unlock()
	response.Header().Set("Replay-Nonce", s.nextNonceValue())
	response.Header().Set("Content-Type", "application/pem-certificate-chain")
	response.WriteHeader(http.StatusOK)
	response.Write(certificatePEM)
}

func (s *localACME) orderForPath(path string) (*localOrder, bool) {
	orderID := path[strings.LastIndex(path, "/")+1:]
	s.mu.Lock()
	defer s.mu.Unlock()
	order, ok := s.orders[orderID]
	return order, ok
}

func (s *localACME) nextNonceValue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextNonce++
	nonce := fmt.Sprintf("test-nonce-%d", s.nextNonce)
	s.nonces[nonce] = struct{}{}
	return nonce
}

func (s *localACME) setOrderFailure(fail bool) {
	s.mu.Lock()
	s.failOrder = fail
	s.mu.Unlock()
}

func (s *localACME) orderCountValue() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.orderCount
}

func dns01Expected(token, thumbprint string) string {
	digest := sha256.Sum256([]byte(token + "." + thumbprint))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
