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
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"

	StateIdle    = "idle"
	StateIssuing = "issuing"
	StateReady   = "ready"
	StateError   = "error"
)

type DNS01Client interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
}

type Config struct {
	CacheDir         string
	DNS01            DNS01Client
	HTTPClient       *http.Client
	Now              func() time.Time
	RenewBefore      time.Duration
	CheckInterval    time.Duration
	PropagationDelay time.Duration
	OnStatusChange   func(Status)
}

type Target struct {
	Host         string
	DirectoryURL string
	Email        string
}

type Status struct {
	Host      string `json:"host,omitempty"`
	State     string `json:"state"`
	NotAfter  int64  `json:"not_after_unix,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

type activeCertificate struct {
	host        string
	certificate *tls.Certificate
}

type Manager struct {
	cfg       Config
	mu        sync.Mutex
	target    Target
	status    Status
	active    atomic.Pointer[activeCertificate]
	wake      chan struct{}
	issueMu   sync.Mutex
	startOnce sync.Once
	waitGroup sync.WaitGroup
}

func NewManager(cfg Config) (*Manager, error) {
	if cfg.CacheDir == "" {
		return nil, errors.New("nodetls: CacheDir is required")
	}
	if cfg.DNS01 == nil {
		return nil, errors.New("nodetls: DNS01 client is required")
	}
	if err := os.MkdirAll(cfg.CacheDir, 0700); err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RenewBefore == 0 {
		cfg.RenewBefore = 30 * 24 * time.Hour
	}
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = 12 * time.Hour
	}
	if cfg.PropagationDelay == 0 {
		cfg.PropagationDelay = 2 * time.Second
	}
	return &Manager{
		cfg:    cfg,
		status: Status{State: StateIdle},
		wake:   make(chan struct{}, 1),
	}, nil
}

func (m *Manager) SetTarget(target Target) {
	target.Host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Host)), ".")
	if strings.ContainsAny(target.Host, "/\\") || strings.Contains(target.Host, "..") {
		target.Host = ""
	}
	target.DirectoryURL = strings.TrimSpace(target.DirectoryURL)
	if target.DirectoryURL == "" {
		target.DirectoryURL = LetsEncryptProduction
	}
	if target.Host == "" {
		m.mu.Lock()
		m.target = target
		m.active.Store(nil)
		changed := m.status != (Status{State: StateIdle})
		m.status = Status{State: StateIdle}
		callback := m.cfg.OnStatusChange
		m.mu.Unlock()
		if changed && callback != nil {
			callback(Status{State: StateIdle})
		}
		m.signalWake()
		return
	}

	m.mu.Lock()
	if m.target == target && m.active.Load() != nil {
		m.mu.Unlock()
		return
	}
	hostChanged := m.target.Host != target.Host
	m.target = target
	active := m.active.Load()
	if active != nil && active.host != target.Host {
		m.active.Store(nil)
	}
	status := m.status
	changed := false
	if hostChanged {
		status = Status{Host: target.Host, State: StateIdle}
		changed = m.status != status
		m.status = status
	}
	callback := m.cfg.OnStatusChange
	m.mu.Unlock()
	if changed && callback != nil {
		callback(status)
	}

	cached, ok := m.loadCertificate(target.Host)
	m.mu.Lock()
	if m.target == target {
		if ok {
			m.active.Store(&activeCertificate{host: target.Host, certificate: cached})
		}
		active := m.active.Load()
		if !ok && active != nil && active.host != target.Host {
			m.active.Store(nil)
			active = nil
		}
		status := Status{Host: target.Host, State: StateIdle}
		if active != nil && active.host == target.Host && active.certificate.Leaf != nil && m.cfg.Now().Before(active.certificate.Leaf.NotAfter) {
			status = Status{Host: target.Host, State: StateReady, NotAfter: active.certificate.Leaf.NotAfter.Unix()}
		}
		changed := m.status != status
		m.status = status
		callback := m.cfg.OnStatusChange
		m.mu.Unlock()
		if changed && callback != nil {
			callback(status)
		}
		m.signalWake()
		return
	}
	m.mu.Unlock()
	m.signalWake()
}

func (m *Manager) EnsureNow(ctx context.Context) error {
	m.issueMu.Lock()
	defer m.issueMu.Unlock()

	target := m.currentTarget()
	if target.Host == "" {
		return nil
	}

	current := m.active.Load()
	if current == nil || current.host != target.Host || current.certificate.Leaf == nil || !m.cfg.Now().Before(current.certificate.Leaf.NotAfter) {
		cached, ok := m.loadCertificate(target.Host)
		if ok {
			loaded := &activeCertificate{host: target.Host, certificate: cached}
			m.mu.Lock()
			if m.target != target {
				m.mu.Unlock()
				return nil
			}
			m.active.Store(loaded)
			current = loaded
			m.mu.Unlock()
		}
	}
	if current != nil && current.host == target.Host && current.certificate.Leaf != nil && m.cfg.Now().Before(current.certificate.Leaf.NotAfter) {
		if current.certificate.Leaf.NotAfter.Sub(m.cfg.Now()) > m.cfg.RenewBefore {
			m.setStatus(target, Status{Host: target.Host, State: StateReady, NotAfter: current.certificate.Leaf.NotAfter.Unix()})
			return nil
		}
	}
	if !m.targetMatches(target) {
		return nil
	}

	existingNotAfter := int64(0)
	if current != nil && current.host == target.Host && current.certificate.Leaf != nil && m.cfg.Now().Before(current.certificate.Leaf.NotAfter) {
		existingNotAfter = current.certificate.Leaf.NotAfter.Unix()
	}
	m.setStatus(target, Status{Host: target.Host, State: StateIssuing, NotAfter: existingNotAfter})
	issued, err := m.issue(ctx, target)
	if err != nil {
		m.setStatus(target, Status{Host: target.Host, State: StateError, NotAfter: existingNotAfter, LastError: err.Error()})
		return err
	}
	if !m.commitCertificate(target, issued) {
		return nil
	}
	return nil
}

func (m *Manager) Start(ctx context.Context) {
	m.startOnce.Do(func() {
		m.waitGroup.Add(1)
		go m.run(ctx)
	})
}

func (m *Manager) Wait() {
	m.waitGroup.Wait()
}

func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	active := m.active.Load()
	if active == nil || !m.cfg.Now().Before(active.certificate.Leaf.NotAfter) {
		return nil, errors.New("no TLS certificate ready for host")
	}
	if hello != nil && hello.ServerName != "" && !strings.EqualFold(hello.ServerName, active.host) {
		return nil, fmt.Errorf("no TLS certificate ready for host %q", hello.ServerName)
	}
	return active.certificate, nil
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *Manager) issue(ctx context.Context, target Target) (*tls.Certificate, error) {
	accountKey, err := m.accountKey(target.DirectoryURL)
	if err != nil {
		return nil, err
	}
	client := &acme.Client{Key: accountKey, DirectoryURL: target.DirectoryURL, HTTPClient: m.cfg.HTTPClient}
	account := &acme.Account{}
	if target.Email != "" {
		account.Contact = []string{"mailto:" + target.Email}
	}
	if _, err := client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(target.Host))
	if err != nil {
		return nil, err
	}
	for _, authzURL := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, err
		}
		if authorization.Status == acme.StatusValid {
			continue
		}
		var challenge *acme.Challenge
		for _, candidate := range authorization.Challenges {
			if candidate.Type == "dns-01" {
				challenge = candidate
				break
			}
		}
		if challenge == nil {
			return nil, fmt.Errorf("ACME authorization for %s has no dns-01 challenge", target.Host)
		}
		if err := m.fulfillChallenge(ctx, client, target.Host, authorization.URI, challenge); err != nil {
			return nil, err
		}
	}
	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return nil, err
	}

	domainKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: target.Host}, DNSNames: []string{target.Host}}, domainKey)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, err
	}
	certificatePEM := make([]byte, 0)
	for _, der := range chain {
		certificatePEM = append(certificatePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(domainKey)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(target.Host); err != nil {
		return nil, err
	}
	if err := atomicWrite(filepath.Join(m.cfg.CacheDir, target.Host+".crt"), certificatePEM); err != nil {
		return nil, err
	}
	if err := atomicWrite(filepath.Join(m.cfg.CacheDir, target.Host+".key"), keyPEM); err != nil {
		return nil, err
	}
	certificate.Leaf = leaf
	return &certificate, nil
}

func (m *Manager) fulfillChallenge(ctx context.Context, client *acme.Client, host, authzURL string, challenge *acme.Challenge) error {
	value, err := client.DNS01ChallengeRecord(challenge.Token)
	if err != nil {
		return err
	}
	if err := m.cfg.DNS01.Present(ctx, host, value); err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		m.cfg.DNS01.CleanUp(cleanupCtx, host, value)
	}()
	if m.cfg.PropagationDelay > 0 {
		timer := time.NewTimer(m.cfg.PropagationDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if _, err := client.Accept(ctx, challenge); err != nil {
		return err
	}
	_, err = client.WaitAuthorization(ctx, authzURL)
	return err
}

func (m *Manager) accountKey(directoryURL string) (*ecdsa.PrivateKey, error) {
	digest := sha256.Sum256([]byte(directoryURL))
	path := filepath.Join(m.cfg.CacheDir, fmt.Sprintf("account-%x.key", digest[:6]))
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("invalid ACME account key PEM")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := atomicWrite(path, keyPEM); err != nil {
		return nil, err
	}
	return key, nil
}

func (m *Manager) loadCertificate(host string) (*tls.Certificate, bool) {
	certificatePEM, err := os.ReadFile(filepath.Join(m.cfg.CacheDir, host+".crt"))
	if err != nil {
		return nil, false
	}
	keyPEM, err := os.ReadFile(filepath.Join(m.cfg.CacheDir, host+".key"))
	if err != nil {
		return nil, false
	}
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, false
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.VerifyHostname(host) != nil || !m.cfg.Now().Before(leaf.NotAfter) {
		return nil, false
	}
	certificate.Leaf = leaf
	return &certificate, true
}

func (m *Manager) currentTarget() Target {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.target
}

func (m *Manager) targetMatches(target Target) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.target == target
}

func (m *Manager) setStatus(target Target, status Status) {
	m.mu.Lock()
	if m.target != target {
		m.mu.Unlock()
		return
	}
	changed := m.status != status
	if changed {
		m.status = status
	}
	callback := m.cfg.OnStatusChange
	m.mu.Unlock()
	if changed && callback != nil {
		callback(status)
	}
}

func (m *Manager) commitCertificate(target Target, certificate *tls.Certificate) bool {
	status := Status{Host: target.Host, State: StateReady, NotAfter: certificate.Leaf.NotAfter.Unix()}
	m.mu.Lock()
	if m.target != target {
		m.mu.Unlock()
		return false
	}
	m.active.Store(&activeCertificate{host: target.Host, certificate: certificate})
	changed := m.status != status
	if changed {
		m.status = status
	}
	callback := m.cfg.OnStatusChange
	m.mu.Unlock()
	if changed && callback != nil {
		callback(status)
	}
	return true
}

func (m *Manager) signalWake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) run(ctx context.Context) {
	defer m.waitGroup.Done()
	timer := time.NewTimer(m.cfg.CheckInterval)
	defer timer.Stop()
	backoff := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-timer.C:
		}
		err := m.EnsureNow(ctx)
		delay := m.cfg.CheckInterval
		if err != nil {
			if backoff == 0 {
				backoff = 15 * time.Second
			}
			delay = backoff
			backoff *= 2
			if backoff > time.Hour {
				backoff = time.Hour
			}
		}
		if err == nil {
			backoff = 0
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(delay)
	}
}

func atomicWrite(path string, data []byte) error {
	directory := filepath.Dir(path)
	temp, err := os.CreateTemp(directory, ".nodetls-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}
