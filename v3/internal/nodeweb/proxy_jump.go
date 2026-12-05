package nodeweb

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/localrelay"
)

const (
	defaultJumpMaxStreams = 256
	maxJumpGrantTTL       = 48 * time.Hour
	jumpDialTimeout       = 12 * time.Second
	tcpProbeTimeout       = 5 * time.Second
)

type jumpUpstreamSpec struct {
	Protocol           string `json:"protocol"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	UsernameSuffixMode string `json:"username_suffix_mode,omitempty"`
	CAPEM              string `json:"ca_pem,omitempty"`
}

type jumpGrantRequest struct {
	GrantID   string           `json:"grant_id"`
	Secret    string           `json:"secret"`
	BrowserID string           `json:"browser_id,omitempty"`
	ExpiresAt int64            `json:"expires_at"`
	Upstream  jumpUpstreamSpec `json:"upstream"`
}

type jumpGrant struct {
	grantID   string
	secret    string
	browserID string
	upstream  jumpUpstreamSpec
	expiresAt time.Time
	dialer    *localrelay.UpstreamDialer
	ctx       context.Context
	cancel    context.CancelFunc
}

type proxyJumpManager struct {
	mu         sync.Mutex
	enabled    bool
	maxStreams int
	active     int
	grants     map[string]*jumpGrant
}

func newProxyJumpManager() *proxyJumpManager {
	return &proxyJumpManager{
		maxStreams: defaultJumpMaxStreams,
		grants:     make(map[string]*jumpGrant),
	}
}

func (m *proxyJumpManager) Enabled() bool {
	m.mu.Lock()
	enabled := m.enabled
	m.mu.Unlock()
	return enabled
}

func (m *proxyJumpManager) SetEnabled(enabled bool) {
	m.mu.Lock()
	m.enabled = enabled
	var revoked []*jumpGrant
	if !enabled {
		for id, grant := range m.grants {
			revoked = append(revoked, grant)
			delete(m.grants, id)
		}
	}
	m.mu.Unlock()
	for _, grant := range revoked {
		grant.close()
	}
}

func (m *proxyJumpManager) Close() {
	m.SetEnabled(false)
}

func (m *proxyJumpManager) UpsertGrant(req jumpGrantRequest) error {
	if !validJumpGrantID(req.GrantID) {
		return errors.New("invalid jump grant ID")
	}
	if len(req.Secret) < 16 || len(req.Secret) > 256 {
		return errors.New("invalid jump grant secret")
	}
	now := time.Now()
	expiresAt := time.Unix(req.ExpiresAt, 0)
	if !expiresAt.After(now) {
		return errors.New("jump grant is already expired")
	}
	if maxExpiry := now.Add(maxJumpGrantTTL); expiresAt.After(maxExpiry) {
		expiresAt = maxExpiry
	}
	upstream, cfg, err := parseJumpUpstream(req.Upstream)
	if err != nil {
		return err
	}

	m.mu.Lock()
	expired := m.sweepExpiredLocked(now)
	if !m.enabled {
		m.mu.Unlock()
		closeJumpGrants(expired)
		return errors.New("proxy jump is disabled on this node")
	}
	if existing, ok := m.grants[req.GrantID]; ok && existing.secret == req.Secret && existing.upstream == upstream {
		existing.expiresAt = expiresAt
		existing.browserID = req.BrowserID
		m.mu.Unlock()
		closeJumpGrants(expired)
		return nil
	}
	m.mu.Unlock()
	closeJumpGrants(expired)

	dialer, err := localrelay.NewUpstreamDialer(cfg)
	if err != nil {
		return err
	}
	grantCtx, grantCancel := context.WithCancel(context.Background())
	grant := &jumpGrant{
		grantID:   req.GrantID,
		secret:    req.Secret,
		browserID: req.BrowserID,
		upstream:  upstream,
		expiresAt: expiresAt,
		dialer:    dialer,
		ctx:       grantCtx,
		cancel:    grantCancel,
	}

	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		grant.close()
		return errors.New("proxy jump is disabled on this node")
	}
	replaced := m.grants[req.GrantID]
	m.grants[req.GrantID] = grant
	m.mu.Unlock()
	if replaced != nil {
		replaced.close()
	}
	return nil
}

func (m *proxyJumpManager) RevokeGrant(grantID string) {
	m.mu.Lock()
	grant := m.grants[grantID]
	delete(m.grants, grantID)
	m.mu.Unlock()
	if grant != nil {
		grant.close()
	}
}

func (m *proxyJumpManager) authenticate(authHeader string) (*jumpGrant, string, bool) {
	rawUser, password, ok := parseBasicProxyAuth(authHeader)
	if !ok {
		return nil, "", false
	}
	grantID, accountKey, _ := strings.Cut(rawUser, ".")
	if grantID == "" {
		return nil, "", false
	}
	now := time.Now()
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return nil, "", false
	}
	grant := m.grants[grantID]
	if grant == nil {
		m.mu.Unlock()
		return nil, "", false
	}
	if !grant.expiresAt.After(now) {
		delete(m.grants, grantID)
		m.mu.Unlock()
		grant.close()
		return nil, "", false
	}
	matched := subtle.ConstantTimeCompare([]byte(password), []byte(grant.secret)) == 1
	m.mu.Unlock()
	if !matched {
		return nil, "", false
	}
	return grant, accountKey, true
}

func (m *proxyJumpManager) acquireStream() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.active >= m.maxStreams {
		return false
	}
	m.active++
	return true
}

func (m *proxyJumpManager) releaseStream() {
	m.mu.Lock()
	if m.active > 0 {
		m.active--
	}
	m.mu.Unlock()
}

func (m *proxyJumpManager) sweepExpiredLocked(now time.Time) []*jumpGrant {
	var expired []*jumpGrant
	for id, grant := range m.grants {
		if !grant.expiresAt.After(now) {
			expired = append(expired, grant)
			delete(m.grants, id)
		}
	}
	return expired
}

func (g *jumpGrant) close() {
	g.cancel()
	_ = g.dialer.Close()
}

func closeJumpGrants(grants []*jumpGrant) {
	for _, grant := range grants {
		grant.close()
	}
}

func validJumpGrantID(id string) bool {
	if len(id) < 4 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		isDigit := ch >= '0' && ch <= '9'
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

func parseJumpUpstream(raw jumpUpstreamSpec) (jumpUpstreamSpec, localrelay.Config, error) {
	proto := strings.ToLower(strings.TrimSpace(raw.Protocol))
	if proto != string(localrelay.ModeSOCKS5) && proto != string(localrelay.ModeHTTP) && proto != string(localrelay.ModeHTTPS) {
		return jumpUpstreamSpec{}, localrelay.Config{}, errors.New("invalid jump upstream protocol")
	}
	host := strings.TrimSpace(raw.Host)
	if host == "" || raw.Port < 1 || raw.Port > 65535 {
		return jumpUpstreamSpec{}, localrelay.Config{}, errors.New("invalid jump upstream address")
	}
	spec := jumpUpstreamSpec{
		Protocol:           proto,
		Host:               host,
		Port:               raw.Port,
		Username:           raw.Username,
		Password:           raw.Password,
		UsernameSuffixMode: strings.TrimSpace(raw.UsernameSuffixMode),
		CAPEM:              strings.TrimSpace(raw.CAPEM),
	}
	cfg := localrelay.Config{
		Mode:               localrelay.Mode(proto),
		UpstreamAddr:       net.JoinHostPort(host, strconv.Itoa(raw.Port)),
		Username:           spec.Username,
		Password:           spec.Password,
		UsernameSuffixMode: spec.UsernameSuffixMode,
		CAPEM:              spec.CAPEM,
		DialTimeout:        10 * time.Second,
	}
	return spec, cfg, nil
}

func parseBasicProxyAuth(header string) (string, string, bool) {
	kind, encoded, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(kind, "basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user == "" || pass == "" {
		return "", "", false
	}
	return user, pass, true
}

func validConnectTarget(raw string) (string, bool) {
	target := strings.TrimSpace(raw)
	host, portText, err := net.SplitHostPort(target)
	port, portErr := strconv.Atoi(portText)
	if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

func (s *Server) applyProxyJumpEnabled(enabled bool) error {
	value := ""
	if enabled {
		value = "1"
	}
	if err := s.store.SetSetting("allow_proxy_jump", value); err != nil {
		return err
	}
	s.jump.SetEnabled(enabled)
	return nil
}

func (s *Server) handleProxyJumpConnect(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || !s.jump.Enabled() {
		http.NotFound(w, r)
		return
	}
	authHeader := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if authHeader == "" {
		http.NotFound(w, r)
		return
	}
	grant, accountKey, ok := s.jump.authenticate(authHeader)
	if !ok {
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	targetRaw := r.Host
	if targetRaw == "" {
		targetRaw = r.URL.Host
	}
	target, valid := validConnectTarget(targetRaw)
	if !valid {
		http.Error(w, "invalid connect target", http.StatusBadRequest)
		return
	}
	if !s.jump.acquireStream() {
		http.Error(w, "jump relay busy", http.StatusServiceUnavailable)
		return
	}
	defer s.jump.releaseStream()

	dialCtx, dialCancel := context.WithTimeout(r.Context(), jumpDialTimeout)
	stopGrantDial := context.AfterFunc(grant.ctx, dialCancel)
	upstream, err := grant.dialer.Connect(dialCtx, target, accountKey)
	stopGrantDial()
	dialCancel()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	if r.ProtoMajor == 2 {
		s.tunnelJumpH2(w, r, grant, upstream)
		return
	}
	s.tunnelJumpH1(w, r, grant, upstream)
}

func (s *Server) tunnelJumpH2(w http.ResponseWriter, r *http.Request, grant *jumpGrant, upstream net.Conn) {
	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}
	stopReqWatch := context.AfterFunc(r.Context(), func() { _ = upstream.Close() })
	defer stopReqWatch()
	stopGrantWatch := context.AfterFunc(grant.ctx, func() { _ = upstream.Close() })
	defer stopGrantWatch()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, r.Body)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(flushingResponseWriter{w: w, rc: rc}, upstream)
	_ = upstream.Close()
	_ = r.Body.Close()
	<-done
}

func (s *Server) tunnelJumpH1(w http.ResponseWriter, r *http.Request, grant *jumpGrant, upstream net.Conn) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connect hijack unavailable", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	if _, err := fmt.Fprint(clientBuf, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientBuf.Flush(); err != nil {
		return
	}
	stopGrantWatch := context.AfterFunc(grant.ctx, func() {
		_ = upstream.Close()
		_ = clientConn.Close()
	})
	defer stopGrantWatch()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, clientBuf.Reader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(clientConn, upstream)
	_ = upstream.Close()
	_ = clientConn.Close()
	<-done
}

type flushingResponseWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (f flushingResponseWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if n > 0 {
		_ = f.rc.Flush()
	}
	return n, err
}

func (s *Server) centerJumpConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AllowProxyJump bool `json:"allow_proxy_jump"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		http.Error(w, "invalid jump config request", http.StatusBadRequest)
		return
	}
	changed := req.AllowProxyJump != s.jump.Enabled()
	if err := s.applyProxyJumpEnabled(req.AllowProxyJump); err != nil {
		http.Error(w, "failed to persist jump config", http.StatusInternalServerError)
		return
	}
	if changed {
		s.notifyCenterSync()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) centerJumpGrants(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_center/jump/grants" {
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req jumpGrantRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<17)).Decode(&req); err != nil {
			http.Error(w, "invalid jump grant request", http.StatusBadRequest)
			return
		}
		if err := s.jump.UpsertGrant(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	grantID := strings.TrimPrefix(r.URL.Path, "/_center/jump/grants/")
	if grantID == "" || strings.Contains(grantID, "/") || r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.jump.RevokeGrant(grantID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) centerProbeTCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		http.Error(w, "invalid tcp probe request", http.StatusBadRequest)
		return
	}
	target, ok := validConnectTarget(req.Address)
	if !ok {
		http.Error(w, "invalid tcp probe address", http.StatusBadRequest)
		return
	}
	start := time.Now()
	dialCtx, cancel := context.WithTimeout(r.Context(), tcpProbeTimeout)
	conn, err := (&net.Dialer{Timeout: tcpProbeTimeout}).DialContext(dialCtx, "tcp", target)
	cancel()
	dialMs := time.Since(start).Milliseconds()
	if dialMs < 1 {
		dialMs = 1
	}
	if err != nil {
		writeNodeJSON(w, http.StatusOK, struct {
			OK     bool   `json:"ok"`
			DialMs int64  `json:"dial_ms"`
			Error  string `json:"error"`
		}{OK: false, DialMs: dialMs, Error: err.Error()})
		return
	}
	_ = conn.Close()
	writeNodeJSON(w, http.StatusOK, struct {
		OK     bool  `json:"ok"`
		DialMs int64 `json:"dial_ms"`
	}{OK: true, DialMs: dialMs})
}
