package center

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
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/nodeweb"
	"browser-platform/v3/internal/sqlstore"
)

func TestManagedTLSFullStackDNS01AndDirectViewerHandoff(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "managed-node-e2e", "")
	mtlsServer, _ := startNodeMTLSServer(t, test.server, []enrollResponse{enrollment})
	provider := test.server.DNSProvider().(*nodedns.MemoryStore)
	dnsAddress, stopDNS := startLoopbackDNSServer(t, provider)
	defer stopDNS()

	acme := newManagedTLSE2EACME(dnsAddress)
	acmeServer := httptest.NewTLSServer(acme)
	acme.baseURL = acmeServer.URL
	defer acmeServer.Close()

	nodeDir := filepath.Join(t.TempDir(), "node")
	backend, engineRoot := centerTunnelNativeBackend(t, nodeDir, true)
	nodeStore, err := sqlstore.OpenNodeStore(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	initializer, err := nodeweb.New(nodeweb.Config{Dir: nodeDir, PanelOrigin: test.http.URL, Backend: "native",
		EngineRoot: engineRoot, Store: nodeStore, RecoveryPassphrase: "managed TLS e2e node passphrase", RuntimeBackend: backend})
	if err != nil {
		nodeStore.Close()
		t.Fatal(err)
	}
	if err := initializer.Close(); err != nil {
		t.Fatal(err)
	}
	nodeStore, err = sqlstore.OpenNodeStore(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	encryptedKey, err := nodeStore.SealSecret(enrollment.KeyPEM)
	if err != nil {
		nodeStore.Close()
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
	}{CenterURL: test.http.URL, NodeID: enrollment.NodeID, MTLSURL: mtlsServer.URL,
		CertSerial: enrollment.CertSerial, CertPEM: enrollment.CertPEM, KeyCipher: encryptedKey,
		CACertPEM: enrollment.CACertPEM, CenterVaultPub: enrollment.CenterVaultPub})
	if err != nil {
		nodeStore.Close()
		t.Fatal(err)
	}
	if err := nodeStore.SetSetting("enrollment_json", string(enrollmentJSON)); err != nil {
		nodeStore.Close()
		t.Fatal(err)
	}

	tlsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		nodeStore.Close()
		t.Fatal(err)
	}
	defer tlsListener.Close()
	node, err := nodeweb.New(nodeweb.Config{Dir: nodeDir, PanelOrigin: test.http.URL, Backend: "native",
		EngineRoot: engineRoot, Store: nodeStore, RecoveryPassphrase: "managed TLS e2e node passphrase", RuntimeBackend: backend,
		TLSListen: tlsListener.Addr().String(), ACMEHTTPClient: acmeServer.Client(), ACMEPropagationDelay: -1})
	if err != nil {
		nodeStore.Close()
		t.Fatal(err)
	}
	tlsHTTPServer := &http.Server{Addr: tlsListener.Addr().String(), Handler: node, TLSConfig: node.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	tlsServeDone := make(chan error, 1)
	go func() { tlsServeDone <- tlsHTTPServer.ServeTLS(tlsListener, "", "") }()
	t.Cleanup(func() {
		_ = tlsHTTPServer.Close()
		<-tlsServeDone
		if err := node.Close(); err != nil {
			t.Errorf("close TLS node: %v", err)
		}
	})
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node did not connect to center over mTLS")
	}
	waitForInitialNodeHeartbeat(t, test.server, enrollment.NodeID)

	if err := test.server.SaveNodeDNSConfig(NodeDNSConfig{Enabled: true, Zone: "nodes.example.test", NSHost: "ns1.nodes.example.test",
		ACMEDirectoryURL: acmeServer.URL + "/directory", ACMEEmail: "ops@example.test"}); err != nil {
		t.Fatal(err)
	}
	_, portText, err := net.SplitHostPort(tlsListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var tlsPort int
	if _, err := fmt.Sscan(portText, &tlsPort); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeDirectSettings(enrollment.NodeID, NodeDirectSettings{DirectMode: DirectModeManagedBuiltin,
		DNSLabel: "worker", PublicIPv4: "8.8.4.4", TLSPort: tlsPort}); err != nil {
		t.Fatal(err)
	}
	const host = "worker.nodes.example.test"
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status := node.TLSStatus()
		if status.State == "ready" && status.Host == host {
			break
		}
		if status.State == "error" {
			t.Fatalf("managed TLS issuance failed: %+v", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status := node.TLSStatus(); status.State != "ready" || status.Host != host || status.NotAfter == 0 {
		t.Fatalf("managed TLS did not become ready: %+v", status)
	}
	if !acme.dnsChecks.Load() {
		t.Fatal("ACME server did not validate the TXT record through loopback UDP")
	}
	if values := provider.LookupACMETXT("worker"); len(values) != 0 {
		t.Fatalf("DNS-01 TXT records remain after issuance: %v", values)
	}
	managedTLSJSON, err := nodeStore.GetSetting("managed_tls_json")
	if err != nil {
		t.Fatal(err)
	}
	var pushedTLS nodeweb.ManagedTLSConfig
	if err := json.Unmarshal([]byte(managedTLSJSON), &pushedTLS); err != nil || pushedTLS.Host != host || pushedTLS.DirectoryURL != acmeServer.URL+"/directory" {
		t.Fatalf("center-pushed managed TLS settings = %#v, %v", pushedTLS, err)
	}
	if got, err := nodeStore.GetSetting("direct_origin"); err != nil || got != fmt.Sprintf("https://%s:%d", host, tlsPort) {
		t.Fatalf("center-pushed direct origin = %q, %v", got, err)
	}

	waitForTLSHeartbeat(t, test.server, enrollment.NodeID, host)
	if err := test.server.store.CreateBrowser("managed-tls-browser", enrollment.NodeID, "offline_autonomous", 0); err != nil {
		t.Fatal(err)
	}
	ticket, err := test.server.IssueDirectViewTicket(enrollment.NodeID, "managed-tls-browser", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(acme.rootCert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootPool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != net.JoinHostPort(host, portText) {
				return nil, fmt.Errorf("unexpected viewer dial address %q", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, tlsListener.Addr().String())
		}}
	defer transport.CloseIdleConnections()
	viewerClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	viewerURL := fmt.Sprintf("https://%s:%d/view/center-handoff", host, tlsPort)
	response, err := viewerClient.PostForm(viewerURL, url.Values{"ticket": {ticket}})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/view/managed-tls-browser/" {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("direct viewer handoff returned %d %q: %s", response.StatusCode, response.Header.Get("Location"), body)
	}
	if response.TLS == nil || response.TLS.Version < tls.VersionTLS12 || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		t.Fatalf("viewer TLS handshake was not verified: %#v", response.TLS)
	}
	if err := response.TLS.PeerCertificates[0].VerifyHostname(host); err != nil {
		t.Fatalf("viewer certificate does not verify %q: %v", host, err)
	}
	cookies := response.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "bp_viewer" || !cookies[0].Secure {
		t.Fatalf("direct viewer cookie = %#v", cookies)
	}
}

func waitForTLSHeartbeat(t *testing.T, service *Server, nodeID, host string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		node, err := service.store.GetNode(nodeID)
		if err == nil {
			var capabilities struct {
				TLSCertHost  string `json:"tls_cert_host"`
				TLSCertState string `json:"tls_cert_state"`
			}
			if json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities) == nil && capabilities.TLSCertHost == host && capabilities.TLSCertState == "ready" {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	node, err := service.store.GetNode(nodeID)
	t.Fatalf("center did not receive ready TLS heartbeat, node=%#v err=%v", node, err)
}

func waitForInitialNodeHeartbeat(t *testing.T, service *Server, nodeID string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		node, err := service.store.GetNode(nodeID)
		if err == nil && node.LastHeartbeat > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("node %q did not send its initial heartbeat", nodeID)
}

type managedTLSE2EACME struct {
	mu           sync.Mutex
	baseURL      string
	rootCert     *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	resolver     *net.Resolver
	accounts     map[string]*ecdsa.PublicKey
	thumbprints  map[string]string
	nonces       map[string]struct{}
	orders       map[string]*managedTLSE2EOrder
	nonceCounter uint64
	nextOrder    uint64
	dnsChecks    atomic.Bool
}

type managedTLSE2EOrder struct {
	id         string
	host       string
	token      string
	thumbprint string
	accepted   bool
	certPEM    []byte
}

type managedTLSE2EJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type managedTLSE2EProtected struct {
	Algorithm string          `json:"alg"`
	Nonce     string          `json:"nonce"`
	URL       string          `json:"url"`
	JWK       json.RawMessage `json:"jwk"`
	KID       string          `json:"kid"`
}

type managedTLSE2EJWK struct {
	Curve string `json:"crv"`
	Type  string `json:"kty"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

type managedTLSE2ERequest struct {
	Payload    []byte
	PublicKey  *ecdsa.PublicKey
	Thumbprint string
}

func newManagedTLSE2EACME(dnsAddress string) *managedTLSE2EACME {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Browser Platform E2E CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		panic(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		panic(err)
	}
	return &managedTLSE2EACME{rootCert: rootCert, rootKey: rootKey,
		resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddress)
		}}, accounts: make(map[string]*ecdsa.PublicKey), thumbprints: make(map[string]string),
		nonces: make(map[string]struct{}), orders: make(map[string]*managedTLSE2EOrder)}
}

func (s *managedTLSE2EACME) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/directory" {
		s.writeJSONHeaders(w, http.StatusOK, "")
		_ = json.NewEncoder(w).Encode(struct {
			NewNonce   string `json:"newNonce"`
			NewAccount string `json:"newAccount"`
			NewOrder   string `json:"newOrder"`
		}{s.baseURL + "/nonce", s.baseURL + "/account", s.baseURL + "/order"})
		return
	}
	if r.Method == http.MethodHead && r.URL.Path == "/nonce" {
		s.writeNonce(w, http.StatusOK)
		return
	}
	verified, err := s.verifyJWS(r)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case r.URL.Path == "/account":
		s.handleAccount(w, verified)
	case r.URL.Path == "/order":
		s.handleNewOrder(w, verified)
	case strings.HasPrefix(r.URL.Path, "/authorization/"):
		s.handleAuthorization(w, r.URL.Path)
	case strings.HasPrefix(r.URL.Path, "/challenge/"):
		s.handleChallenge(w, r.URL.Path)
	case strings.HasPrefix(r.URL.Path, "/order/"):
		s.handleOrder(w, r.URL.Path)
	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		s.handleFinalize(w, r.URL.Path, verified)
	case strings.HasPrefix(r.URL.Path, "/certificate/"):
		s.handleCertificate(w, r.URL.Path)
	default:
		s.writeProblem(w, http.StatusNotFound, "unknown ACME endpoint")
	}
}

func (s *managedTLSE2EACME) verifyJWS(r *http.Request) (managedTLSE2ERequest, error) {
	var envelope managedTLSE2EJWS
	if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
		return managedTLSE2ERequest{}, err
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
	if err != nil {
		return managedTLSE2ERequest{}, err
	}
	var protected managedTLSE2EProtected
	if err := json.Unmarshal(protectedJSON, &protected); err != nil {
		return managedTLSE2ERequest{}, err
	}
	if protected.URL != s.baseURL+r.URL.RequestURI() {
		return managedTLSE2ERequest{}, fmt.Errorf("JWS URL %q did not match request", protected.URL)
	}
	s.mu.Lock()
	if _, ok := s.nonces[protected.Nonce]; !ok {
		s.mu.Unlock()
		return managedTLSE2ERequest{}, fmt.Errorf("unknown ACME nonce")
	}
	delete(s.nonces, protected.Nonce)
	var publicKey *ecdsa.PublicKey
	var thumbprint string
	if len(protected.JWK) != 0 {
		publicKey, thumbprint, err = managedTLSE2EParseJWK(protected.JWK)
	}
	if protected.KID != "" {
		publicKey = s.accounts[protected.KID]
		thumbprint = s.thumbprints[protected.KID]
	}
	s.mu.Unlock()
	if err != nil {
		return managedTLSE2ERequest{}, err
	}
	if publicKey == nil || protected.Algorithm != "ES256" {
		return managedTLSE2ERequest{}, fmt.Errorf("unsupported ACME account key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return managedTLSE2ERequest{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != 64 {
		return managedTLSE2ERequest{}, fmt.Errorf("invalid JWS signature")
	}
	digest := sha256.Sum256([]byte(envelope.Protected + "." + envelope.Payload))
	if !ecdsa.Verify(publicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return managedTLSE2ERequest{}, fmt.Errorf("invalid JWS signature")
	}
	return managedTLSE2ERequest{Payload: payload, PublicKey: publicKey, Thumbprint: thumbprint}, nil
}

func managedTLSE2EParseJWK(data []byte) (*ecdsa.PublicKey, string, error) {
	var jwk managedTLSE2EJWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, "", err
	}
	if jwk.Curve != "P-256" || jwk.Type != "EC" {
		return nil, "", fmt.Errorf("unsupported JWK")
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, "", err
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, "", err
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !key.Curve.IsOnCurve(key.X, key.Y) {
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
	return key, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func (s *managedTLSE2EACME) handleAccount(w http.ResponseWriter, request managedTLSE2ERequest) {
	kid := s.baseURL + "/account/" + request.Thumbprint
	s.mu.Lock()
	s.accounts[kid] = request.PublicKey
	s.thumbprints[kid] = request.Thumbprint
	s.mu.Unlock()
	s.writeJSONHeaders(w, http.StatusCreated, kid)
	_ = json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
		Orders string `json:"orders"`
	}{"valid", s.baseURL + "/orders"})
}

func (s *managedTLSE2EACME) handleNewOrder(w http.ResponseWriter, request managedTLSE2ERequest) {
	var payload struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if json.Unmarshal(request.Payload, &payload) != nil || len(payload.Identifiers) != 1 || payload.Identifiers[0].Type != "dns" {
		s.writeProblem(w, http.StatusBadRequest, "invalid DNS order")
		return
	}
	s.mu.Lock()
	s.nextOrder++
	id := fmt.Sprint(s.nextOrder)
	order := &managedTLSE2EOrder{id: id, host: payload.Identifiers[0].Value, token: "dns-token-" + id, thumbprint: request.Thumbprint}
	s.orders[id] = order
	s.mu.Unlock()
	s.writeOrder(w, http.StatusCreated, order, "pending")
}

func (s *managedTLSE2EACME) handleOrder(w http.ResponseWriter, path string) {
	order, ok := s.order(path)
	if !ok {
		s.writeProblem(w, http.StatusNotFound, "unknown order")
		return
	}
	status := "pending"
	if order.accepted {
		status = "ready"
	}
	s.writeOrder(w, http.StatusOK, order, status)
}

func (s *managedTLSE2EACME) handleAuthorization(w http.ResponseWriter, path string) {
	order, ok := s.order(path)
	if !ok {
		s.writeProblem(w, http.StatusNotFound, "unknown authorization")
		return
	}
	status := "pending"
	challengeStatus := "pending"
	if order.accepted {
		status = "valid"
		challengeStatus = "valid"
	}
	s.writeJSONHeaders(w, http.StatusOK, "")
	_ = json.NewEncoder(w).Encode(struct {
		Identifier map[string]string   `json:"identifier"`
		Status     string              `json:"status"`
		Challenges []map[string]string `json:"challenges"`
	}{map[string]string{"type": "dns", "value": order.host}, status, []map[string]string{{
		"type": "dns-01", "url": s.baseURL + "/challenge/" + order.id, "token": order.token, "status": challengeStatus,
	}}})
}

func (s *managedTLSE2EACME) handleChallenge(w http.ResponseWriter, path string) {
	order, ok := s.order(path)
	if !ok {
		s.writeProblem(w, http.StatusNotFound, "unknown challenge")
		return
	}
	expected := managedTLSE2EDNS01Value(order.token, order.thumbprint)
	values, err := s.resolver.LookupTXT(context.Background(), "_acme-challenge."+order.host)
	if err != nil || !managedTLSE2EContains(values, expected) {
		s.writeProblem(w, http.StatusBadRequest, "DNS-01 TXT did not match the ACME challenge")
		return
	}
	s.dnsChecks.Store(true)
	s.mu.Lock()
	order.accepted = true
	s.mu.Unlock()
	s.writeJSONHeaders(w, http.StatusOK, "")
	_ = json.NewEncoder(w).Encode(struct {
		Type   string `json:"type"`
		URL    string `json:"url"`
		Token  string `json:"token"`
		Status string `json:"status"`
	}{"dns-01", s.baseURL + path, order.token, "processing"})
}

func (s *managedTLSE2EACME) handleFinalize(w http.ResponseWriter, path string, request managedTLSE2ERequest) {
	order, ok := s.order(path)
	if !ok || !order.accepted {
		s.writeProblem(w, http.StatusBadRequest, "order authorization is incomplete")
		return
	}
	var payload struct {
		CSR string `json:"csr"`
	}
	if json.Unmarshal(request.Payload, &payload) != nil {
		s.writeProblem(w, http.StatusBadRequest, "invalid CSR payload")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(payload.CSR)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "invalid CSR encoding")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != order.host {
		s.writeProblem(w, http.StatusBadRequest, "invalid CSR")
		return
	}
	now := time.Now()
	certificateTemplate := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject,
		DNSNames: append([]string(nil), csr.DNSNames...), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, s.rootCert, csr.PublicKey, s.rootKey)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, err.Error())
		return
	}
	certificatePEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.rootCert.Raw})...)
	s.mu.Lock()
	order.certPEM = certificatePEM
	s.mu.Unlock()
	s.writeOrder(w, http.StatusOK, order, "valid")
}

func (s *managedTLSE2EACME) handleCertificate(w http.ResponseWriter, path string) {
	order, ok := s.order(path)
	if !ok || len(order.certPEM) == 0 {
		s.writeProblem(w, http.StatusNotFound, "unknown certificate")
		return
	}
	w.Header().Set("Replay-Nonce", s.newNonce())
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(order.certPEM)
}

func (s *managedTLSE2EACME) order(path string) (*managedTLSE2EOrder, bool) {
	id := path[strings.LastIndex(path, "/")+1:]
	s.mu.Lock()
	defer s.mu.Unlock()
	order, ok := s.orders[id]
	return order, ok
}

func (s *managedTLSE2EACME) writeOrder(w http.ResponseWriter, status int, order *managedTLSE2EOrder, state string) {
	orderURL := s.baseURL + "/order/" + order.id
	certificateURL := ""
	if len(order.certPEM) != 0 {
		certificateURL = s.baseURL + "/certificate/" + order.id
	}
	s.writeJSONHeaders(w, status, orderURL)
	_ = json.NewEncoder(w).Encode(struct {
		Status         string              `json:"status"`
		Expires        string              `json:"expires"`
		Identifiers    []map[string]string `json:"identifiers"`
		Authorizations []string            `json:"authorizations"`
		Finalize       string              `json:"finalize"`
		Certificate    string              `json:"certificate,omitempty"`
	}{state, time.Now().Add(time.Hour).Format(time.RFC3339), []map[string]string{{"type": "dns", "value": order.host}},
		[]string{s.baseURL + "/authorization/" + order.id}, s.baseURL + "/finalize/" + order.id, certificateURL})
}

func (s *managedTLSE2EACME) writeJSONHeaders(w http.ResponseWriter, status int, location string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Replay-Nonce", s.newNonce())
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.WriteHeader(status)
}

func (s *managedTLSE2EACME) writeProblem(w http.ResponseWriter, status int, detail string) {
	s.writeJSONHeaders(w, status, "")
	_ = json.NewEncoder(w).Encode(struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
		Status int    `json:"status"`
	}{"urn:ietf:params:acme:error:serverInternal", detail, status})
}

func (s *managedTLSE2EACME) writeNonce(w http.ResponseWriter, status int) {
	w.Header().Set("Replay-Nonce", s.newNonce())
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

func (s *managedTLSE2EACME) newNonce() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonceCounter++
	nonce := fmt.Sprintf("managed-tls-e2e-nonce-%d", s.nonceCounter)
	s.nonces[nonce] = struct{}{}
	return nonce
}

func managedTLSE2EDNS01Value(token, thumbprint string) string {
	digest := sha256.Sum256([]byte(token + "." + thumbprint))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func managedTLSE2EContains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
