package displayauth

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrHandoffInvalid  = errors.New("handoff code is invalid or expired")
	ErrScalingConflict = errors.New("scaling revision conflict")
	ErrScalingInvalid  = errors.New("scaling value is invalid")
)

type Backend struct {
	SocketPath  string
	MasterToken string
	DPR         string
}

type Config struct {
	AllowedOrigin string
	CookieName    string
	CookieTTL     time.Duration
	Backends      map[string]Backend
}

type Scaling struct {
	Percent  int    `json:"percent"`
	Revision uint64 `json:"revision"`
	Locked   bool   `json:"locked"`
}

type HandoffSession struct {
	SessionID string
	BrowserID string
	ViewerID  string
	Cookie    *http.Cookie
}

type handoff struct {
	browserID string
	viewerID  string
	expiresAt time.Time
}

type session struct {
	browserID string
	viewerID  string
	expiresAt time.Time
}

type Service struct {
	config         Config
	secureCookie   bool
	mu             sync.Mutex
	backends       map[string]Backend
	handoffs       map[string]handoff
	sessions       map[string]session
	conns          map[string]map[net.Conn]struct{}
	scaling        map[string]Scaling
	wsCount        map[string]int
	lastDisconnect map[string]time.Time
}

func New(config Config) (*Service, error) {
	parsed, err := parseOrigin(config.AllowedOrigin)
	if err != nil {
		return nil, err
	}
	if config.CookieName == "" {
		config.CookieName = "bp_viewer"
	}
	if config.CookieTTL <= 0 {
		config.CookieTTL = 12 * time.Hour
	}
	backends := make(map[string]Backend, len(config.Backends))
	for browserID, backend := range config.Backends {
		backends[browserID] = backend
	}
	return &Service{
		config:         config,
		secureCookie:   strings.EqualFold(parsed.Scheme, "https"),
		backends:       backends,
		handoffs:       make(map[string]handoff),
		sessions:       make(map[string]session),
		conns:          make(map[string]map[net.Conn]struct{}),
		scaling:        make(map[string]Scaling),
		wsCount:        make(map[string]int),
		lastDisconnect: make(map[string]time.Time),
	}, nil
}

func parseOrigin(origin string) (*url.URL, error) {
	parsed, err := url.Parse(origin)
	if err != nil || (!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) ||
		parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || strings.Contains(origin, "#") {
		return nil, errors.New("invalid allowed panel origin")
	}
	return parsed, nil
}

func (s *Service) AllowedOrigin() string {
	s.mu.Lock()
	origin := s.config.AllowedOrigin
	s.mu.Unlock()
	return origin
}

func (s *Service) SetAllowedOrigin(origin string) error {
	parsed, err := parseOrigin(origin)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.config.AllowedOrigin = origin
	s.secureCookie = strings.EqualFold(parsed.Scheme, "https")
	s.mu.Unlock()
	return nil
}

func (s *Service) SetBackend(browserID string, backend Backend) {
	s.mu.Lock()
	s.backends[browserID] = backend
	s.mu.Unlock()
}

func (s *Service) RemoveBackend(browserID string) {
	s.mu.Lock()
	delete(s.backends, browserID)
	delete(s.scaling, browserID)
	s.mu.Unlock()
	s.RevokeBrowser(browserID)
}

func (s *Service) backend(browserID string) (Backend, bool) {
	s.mu.Lock()
	backend, ok := s.backends[browserID]
	s.mu.Unlock()
	return backend, ok
}

func (s *Service) IssueHandoff(browserID, viewerID string, ttl time.Duration) string {
	code := randomHex(32)
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	now := time.Now()
	s.mu.Lock()
	for key, entry := range s.handoffs {
		if !entry.expiresAt.After(now) {
			delete(s.handoffs, key)
		}
	}
	s.handoffs[code] = handoff{browserID: browserID, viewerID: viewerID, expiresAt: now.Add(ttl)}
	s.mu.Unlock()
	return code
}

func (s *Service) ExchangeHandoff(code string) (HandoffSession, error) {
	s.mu.Lock()
	entry, ok := s.handoffs[code]
	delete(s.handoffs, code)
	if !ok || !entry.expiresAt.After(time.Now()) {
		s.mu.Unlock()
		return HandoffSession{}, ErrHandoffInvalid
	}
	sessionID := randomHex(32)
	expiresAt := time.Now().Add(s.config.CookieTTL)
	s.sessions[sessionID] = session{browserID: entry.browserID, viewerID: entry.viewerID, expiresAt: expiresAt}
	cookie := s.buildCookie(sessionID, entry.browserID, expiresAt)
	s.mu.Unlock()
	return HandoffSession{SessionID: sessionID, BrowserID: entry.browserID, ViewerID: entry.viewerID, Cookie: cookie}, nil
}

func (s *Service) buildCookie(sessionID, browserID string, expiresAt time.Time) *http.Cookie {
	maxAge := int((s.config.CookieTTL + time.Second - 1) / time.Second)
	if maxAge < 1 {
		maxAge = 1
	}
	cookieExpires := expiresAt
	if minExpires := time.Now().Add(time.Duration(maxAge) * time.Second); cookieExpires.Before(minExpires) {
		cookieExpires = minExpires
	}
	return &http.Cookie{
		Name:     s.config.CookieName,
		Value:    sessionID,
		Path:     "/view/" + url.PathEscape(browserID) + "/",
		HttpOnly: true,
		Secure:   s.secureCookie,
		SameSite: http.SameSiteLaxMode,
		Expires:  cookieExpires,
		MaxAge:   maxAge,
	}
}

func (s *Service) shouldRenew(expiresAt, now time.Time) bool {
	interval := 5 * time.Minute
	if quarter := s.config.CookieTTL / 4; quarter < interval {
		interval = quarter
	}
	return expiresAt.Sub(now) <= s.config.CookieTTL-interval
}

func (s *Service) authenticate(r *http.Request, browserID string, renew bool) (string, *http.Cookie, bool, bool) {
	now := time.Now()
	hasCookie := false
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cookie := range r.Cookies() {
		if cookie.Name != s.config.CookieName {
			continue
		}
		hasCookie = true
		viewer, ok := s.sessions[cookie.Value]
		if !ok {
			continue
		}
		if !viewer.expiresAt.After(now) {
			delete(s.sessions, cookie.Value)
			continue
		}
		if viewer.browserID != browserID {
			continue
		}
		var renewed *http.Cookie
		if renew && s.shouldRenew(viewer.expiresAt, now) {
			viewer.expiresAt = now.Add(s.config.CookieTTL)
			s.sessions[cookie.Value] = viewer
			renewed = s.buildCookie(cookie.Value, browserID, viewer.expiresAt)
		}
		return cookie.Value, renewed, true, true
	}
	return "", nil, false, hasCookie
}

func (s *Service) HandoffHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || origins[0] != s.AllowedOrigin() {
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
		handoffSession, err := s.ExchangeHandoff(r.URL.Query().Get("code"))
		if err != nil {
			http.Error(w, "handoff rejected", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, handoffSession.Cookie)
		w.WriteHeader(http.StatusNoContent)
	})
}

func (s *Service) ValidateSession(r *http.Request, browserID string) (string, bool) {
	sessionID, _, ok, _ := s.authenticate(r, browserID, false)
	return sessionID, ok
}

func (s *Service) TouchSession(w http.ResponseWriter, r *http.Request, browserID string) (string, bool) {
	sessionID, renewed, ok, _ := s.authenticate(r, browserID, true)
	if !ok {
		return "", false
	}
	if renewed != nil {
		http.SetCookie(w, renewed)
	}
	return sessionID, true
}

func (s *Service) ProxyHandler(browserID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws := isWebSocket(r)
		wsOriginOK := !ws
		if ws {
			origins := r.Header.Values("Origin")
			wsOriginOK = len(origins) == 1 && origins[0] == s.AllowedOrigin()
		}
		sessionID, renewed, ok, hasCookie := s.authenticate(r, browserID, wsOriginOK)
		if !hasCookie {
			http.Error(w, "viewer session required", http.StatusUnauthorized)
			return
		}
		if !ok {
			http.Error(w, "viewer session rejected", http.StatusUnauthorized)
			return
		}
		backend, ok := s.backend(browserID)
		if !ok || backend.SocketPath == "" {
			http.Error(w, "display backend unavailable", http.StatusBadGateway)
			return
		}
		if ws {
			if !wsOriginOK {
				http.Error(w, "origin forbidden", http.StatusForbidden)
				return
			}
			s.proxyWebSocket(w, r, sessionID, browserID, backend, renewed)
			return
		}
		s.proxyHTTP(w, r, sessionID, browserID, backend, renewed)
	})
}

func (s *Service) DirectProxyHandler(browserID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backend, ok := s.backend(browserID)
		if !ok || backend.SocketPath == "" {
			http.Error(w, "display backend unavailable", http.StatusBadGateway)
			return
		}
		if isWebSocket(r) {
			s.proxyWebSocket(w, r, "", browserID, backend, nil)
			return
		}
		s.proxyHTTP(w, r, "", browserID, backend, nil)
	})
}

func (s *Service) proxyHTTP(w http.ResponseWriter, r *http.Request, sessionID, browserID string, backend Backend, renewed *http.Cookie) {
	conn, err := (&net.Dialer{}).DialContext(r.Context(), "unix", backend.SocketPath)
	if err != nil {
		http.Error(w, "display backend unavailable", http.StatusBadGateway)
		return
	}
	if !s.track(sessionID, browserID, conn) {
		conn.Close()
		http.Error(w, "viewer session revoked", http.StatusUnauthorized)
		return
	}
	defer s.untrack(sessionID, browserID, conn)
	defer conn.Close()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-r.Context().Done():
			conn.Close()
		case <-finished:
		}
	}()
	request := r.Clone(r.Context())
	request.RequestURI = ""
	request.URL.Scheme = "http"
	request.URL.Host = "display"
	request.Host = "display"
	cleanInternalHeaders(request.Header)
	request.Header.Set("master-token", backend.MasterToken)
	request.Close = true
	if err := request.Write(conn); err != nil {
		http.Error(w, "display backend request failed", http.StatusBadGateway)
		return
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		http.Error(w, "display backend response failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for name, values := range response.Header {
		if isHopHeader(name) {
			continue
		}
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if renewed != nil {
		http.SetCookie(w, renewed)
	}
	w.WriteHeader(response.StatusCode)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	_, _ = io.Copy(w, response.Body)
}

func (s *Service) proxyWebSocket(w http.ResponseWriter, r *http.Request, sessionID, browserID string, backend Backend, renewed *http.Cookie) {
	conn, err := (&net.Dialer{}).DialContext(r.Context(), "unix", backend.SocketPath)
	if err != nil {
		http.Error(w, "display backend unavailable", http.StatusBadGateway)
		return
	}
	if !s.track(sessionID, browserID, conn) {
		conn.Close()
		http.Error(w, "viewer session revoked", http.StatusUnauthorized)
		return
	}
	defer s.untrack(sessionID, browserID, conn)
	clientRequest := r.Clone(r.Context())
	clientRequest.RequestURI = ""
	clientRequest.URL.Scheme = "http"
	clientRequest.URL.Host = "display"
	clientRequest.Host = "display"
	cleanInternalHeaders(clientRequest.Header)
	clientRequest.Header.Set("master-token", backend.MasterToken)
	clientRequest.Header.Set("Connection", "Upgrade")
	clientRequest.Header.Set("Upgrade", "websocket")
	if err := clientRequest.Write(conn); err != nil {
		conn.Close()
		http.Error(w, "display backend upgrade failed", http.StatusBadGateway)
		return
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, clientRequest)
	if err != nil {
		conn.Close()
		http.Error(w, "display backend upgrade failed", http.StatusBadGateway)
		return
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		defer response.Body.Close()
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
		conn.Close()
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		conn.Close()
		http.Error(w, "websocket upgrade unavailable", http.StatusInternalServerError)
		return
	}
	client, clientBuffer, err := hijacker.Hijack()
	if err != nil {
		conn.Close()
		return
	}
	if !s.track(sessionID, browserID, client) {
		client.Close()
		conn.Close()
		return
	}
	s.mu.Lock()
	s.wsCount[browserID]++
	s.mu.Unlock()
	defer s.viewerDisconnected(browserID)
	defer s.untrack(sessionID, browserID, client)
	defer client.Close()
	defer conn.Close()
	_, _ = fmt.Fprintf(clientBuffer, "HTTP/1.1 101 Switching Protocols\r\n")
	if renewed != nil {
		_, _ = fmt.Fprintf(clientBuffer, "Set-Cookie: %s\r\n", renewed.String())
	}
	for name, values := range response.Header {
		for _, value := range values {
			_, _ = fmt.Fprintf(clientBuffer, "%s: %s\r\n", name, value)
		}
	}
	_, _ = fmt.Fprint(clientBuffer, "\r\n")
	if err := clientBuffer.Flush(); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(conn, clientBuffer.Reader)
		conn.Close()
	}()
	_, _ = io.Copy(client, reader)
}

func (s *Service) ActiveViewers(browserID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wsCount[browserID]
}

func (s *Service) LastDisconnectedAt(browserID string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastDisconnect[browserID]
}

func (s *Service) viewerDisconnected(browserID string) {
	s.mu.Lock()
	s.wsCount[browserID]--
	if s.wsCount[browserID] == 0 {
		s.lastDisconnect[browserID] = time.Now()
	}
	s.mu.Unlock()
}

func (s *Service) track(sessionID, browserID string, conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sessionID == "" {
		if _, ok := s.backends[browserID]; !ok {
			return false
		}
		sessionID = "direct:" + browserID
		if s.conns[sessionID] == nil {
			s.conns[sessionID] = make(map[net.Conn]struct{})
		}
		s.conns[sessionID][conn] = struct{}{}
		return true
	}
	viewer, ok := s.sessions[sessionID]
	if !ok || viewer.browserID != browserID || !viewer.expiresAt.After(time.Now()) {
		return false
	}
	if s.conns[sessionID] == nil {
		s.conns[sessionID] = make(map[net.Conn]struct{})
	}
	s.conns[sessionID][conn] = struct{}{}
	return true
}

func (s *Service) untrack(sessionID, browserID string, conn net.Conn) {
	if sessionID == "" {
		sessionID = "direct:" + browserID
	}
	s.mu.Lock()
	delete(s.conns[sessionID], conn)
	if len(s.conns[sessionID]) == 0 {
		delete(s.conns, sessionID)
	}
	s.mu.Unlock()
}

func (s *Service) RevokeSession(sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	connections := s.conns[sessionID]
	delete(s.conns, sessionID)
	s.mu.Unlock()
	for conn := range connections {
		_ = conn.Close()
	}
}

func (s *Service) RevokeBrowser(browserID string) {
	s.mu.Lock()
	var connections []net.Conn
	for code, entry := range s.handoffs {
		if entry.browserID == browserID {
			delete(s.handoffs, code)
		}
	}
	for sessionID, viewer := range s.sessions {
		if viewer.browserID != browserID {
			continue
		}
		delete(s.sessions, sessionID)
		for conn := range s.conns[sessionID] {
			connections = append(connections, conn)
		}
		delete(s.conns, sessionID)
	}
	for conn := range s.conns["direct:"+browserID] {
		connections = append(connections, conn)
	}
	delete(s.conns, "direct:"+browserID)
	s.mu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
}

func (s *Service) GetScaling(browserID string) (Scaling, error) {
	backend, ok := s.backend(browserID)
	if !ok {
		return Scaling{}, errors.New("display backend unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.scaling[browserID]
	if !ok {
		value = Scaling{Percent: 0}
	}
	value.Locked = strings.HasPrefix(backend.DPR, "fixed-")
	if value.Locked {
		value.Percent = 0
	}
	return value, nil
}

func (s *Service) SetScaling(browserID string, percent int, expectedRev uint64) (Scaling, error) {
	backend, ok := s.backend(browserID)
	if !ok {
		return Scaling{}, errors.New("display backend unavailable")
	}
	if percent != 0 && (percent < 100 || percent > 300 || percent%25 != 0) {
		return Scaling{}, ErrScalingInvalid
	}
	if strings.HasPrefix(backend.DPR, "fixed-") && percent != 0 {
		return Scaling{}, ErrScalingInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.scaling[browserID]
	if current.Revision != expectedRev {
		return Scaling{}, ErrScalingConflict
	}
	current.Percent = percent
	current.Locked = strings.HasPrefix(backend.DPR, "fixed-")
	current.Revision++
	s.scaling[browserID] = current
	return current, nil
}

func isWebSocket(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && headerToken(r.Header.Get("Connection"), "upgrade")
}

func headerToken(value, wanted string) bool {
	for _, token := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), wanted) {
			return true
		}
	}
	return false
}

func cleanInternalHeaders(header http.Header) {
	for key := range header {
		if strings.EqualFold(key, "master-token") || strings.EqualFold(key, "x-master-token") || strings.EqualFold(key, "x-browser-id") || strings.EqualFold(key, "x-session-id") {
			header.Del(key)
		}
	}
}

func isHopHeader(name string) bool {
	switch textproto.CanonicalMIMEHeaderKey(name) {
	case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return true
	}
	return false
}

func randomHex(size int) string {
	bytes := make([]byte, size)
	if _, err := rand.Read(bytes); err != nil {
		panic(err)
	}
	return hex.EncodeToString(bytes)
}
