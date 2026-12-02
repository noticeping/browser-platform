package nodeweb

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/osutil"
)

var errTunnelAuthRejected = errors.New("center tunnel authentication rejected")

type registeredTunnelConn struct {
	net.Conn
	owner    *Server
	server   *http.Server
	listener *singleTunnelListener
	once     sync.Once
}

func (c *registeredTunnelConn) Close() error {
	var err error
	c.once.Do(func() {
		if c.listener != nil {
			c.listener.Close()
		}
		err = c.Conn.Close()
		c.owner.tunnelMu.Lock()
		delete(c.owner.tunnelConns, c)
		if c.server != nil {
			delete(c.owner.tunnelServers, c.server)
		}
		c.owner.tunnelMu.Unlock()
	})
	return err
}

type bufferedTunnelConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedTunnelConn) Read(buffer []byte) (int, error) { return c.reader.Read(buffer) }

type singleTunnelListener struct {
	conn     net.Conn
	accepted bool
	mu       sync.Mutex
	closed   chan struct{}
	once     sync.Once
}

func (l *singleTunnelListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.accepted {
		l.accepted = true
		l.mu.Unlock()
		return l.conn, nil
	}
	closed := l.closed
	l.mu.Unlock()
	<-closed
	return nil, net.ErrClosed
}

func (l *singleTunnelListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *singleTunnelListener) Addr() net.Addr { return l.conn.LocalAddr() }

func (s *Server) startCenterTunnelPool() {
	for workerIndex := range 6 {
		s.syncWG.Add(1)
		go func(workerIndex int) {
			defer s.syncWG.Done()
			s.centerTunnelLoop(workerIndex)
		}(workerIndex)
	}
}

func (s *Server) centerTunnelLoop(workerIndex int) {
	backoff := time.Duration(0)
	for s.syncCtx.Err() == nil {
		enrollmentJSON, err := s.store.GetSetting("enrollment_json")
		tunnelErr := err
		if err == nil {
			var enrollment centerEnrollment
			if json.Unmarshal([]byte(enrollmentJSON), &enrollment) == nil && enrollment.MTLSURL != "" {
				conn, reader, err := s.dialCenterTunnel(enrollment)
				tunnelErr = err
				if err != nil && !errors.Is(err, context.Canceled) {
					s.errLog.Printf("node: center tunnel dial failed err=%s", osutil.SanitizeErrorDetail(err.Error(), 180))
				}
				if err == nil {
					backoff = 0
					s.tunnelMu.Lock()
					if s.syncCtx.Err() != nil {
						s.tunnelMu.Unlock()
						conn.Close()
						continue
					}
					s.tunnelConns[conn] = struct{}{}
					s.tunnelMu.Unlock()
					if s.readCenterTunnel(conn, reader) {
						continue
					}
					conn.Close()
					tunnelErr = net.ErrClosed
				}
			}
		}
		retryDelay := nextTunnelBackoff(backoff, tunnelErr)
		backoff = retryDelay
		waitDuration := retryDelay + time.Duration(workerIndex)*200*time.Millisecond
		waitStart := time.Now()
		timer := time.NewTimer(min(waitDuration, 5*time.Second))
		for {
			select {
			case <-s.syncCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			remaining := waitDuration - time.Since(waitStart)
			if remaining <= 0 {
				break
			}
			currentEnrollment, settingErr := s.store.GetSetting("enrollment_json")
			if settingErr == nil && currentEnrollment != enrollmentJSON {
				backoff = 0
				break
			}
			timer.Reset(min(remaining, 5*time.Second))
		}
		timer.Stop()
	}
}

func nextTunnelBackoff(current time.Duration, err error) time.Duration {
	base := time.Second
	maximum := time.Minute
	if errors.Is(err, errTunnelAuthRejected) {
		base = 30 * time.Second
		maximum = 5 * time.Minute
	}
	if current < base {
		return base
	}
	if current >= maximum || current > maximum/2 {
		return maximum
	}
	return current * 2
}

func (s *Server) dialCenterTunnel(enrollment centerEnrollment) (*registeredTunnelConn, *bufio.Reader, error) {
	centerURL, err := url.Parse(enrollment.MTLSURL)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := s.store.OpenSecret(enrollment.KeyCipher)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := tls.X509KeyPair([]byte(enrollment.CertPEM), []byte(keyPEM))
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(enrollment.CACertPEM)) {
		return nil, nil, fmt.Errorf("center CA certificate is invalid")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(s.syncCtx, "tcp", centerURL.Host)
	if err != nil {
		return nil, nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "bp-center", Certificates: []tls.Certificate{certificate}, RootCAs: roots})
	if err := tlsConn.HandshakeContext(s.syncCtx); err != nil {
		rawConn.Close()
		var unknownAuthority x509.UnknownAuthorityError
		var invalidCertificate x509.CertificateInvalidError
		var hostname x509.HostnameError
		var alert tls.AlertError
		if errors.As(err, &unknownAuthority) || errors.As(err, &invalidCertificate) || errors.As(err, &hostname) || errors.As(err, &alert) {
			return nil, nil, fmt.Errorf("%w: %v", errTunnelAuthRejected, err)
		}
		return nil, nil, err
	}
	conn := &registeredTunnelConn{Conn: tlsConn, owner: s}
	path := "/api/v3/nodes/" + enrollment.NodeID + "/tunnel"
	if _, err := fmt.Fprintf(tlsConn, "POST %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: bp-node-tunnel\r\nContent-Length: 0\r\n\r\n", path, centerURL.Host); err != nil {
		conn.Close()
		return nil, nil, err
	}
	reader := bufio.NewReader(tlsConn)
	request, err := http.NewRequest(http.MethodPost, "https://"+centerURL.Host+path, nil)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if response.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(response.Header.Get("Upgrade"), "bp-node-tunnel") {
		response.Body.Close()
		conn.Close()
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			return nil, nil, fmt.Errorf("%w: HTTP %d", errTunnelAuthRejected, response.StatusCode)
		}
		return nil, nil, fmt.Errorf("center tunnel upgrade rejected with HTTP %d", response.StatusCode)
	}
	return conn, reader, nil
}

func (s *Server) readCenterTunnel(conn *registeredTunnelConn, reader *bufio.Reader) bool {
	for {
		if err := conn.SetReadDeadline(time.Now().Add(65 * time.Second)); err != nil {
			return false
		}
		command, err := reader.ReadByte()
		if err != nil {
			return false
		}
		if command == 0 {
			continue
		}
		if command != 1 {
			return false
		}
		s.syncWG.Add(1)
		go func() {
			defer s.syncWG.Done()
			s.serveClaimedTunnel(conn, reader)
		}()
		return true
	}
}

func (s *Server) serveClaimedTunnel(conn *registeredTunnelConn, reader *bufio.Reader) {
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		conn.Close()
		return
	}
	server := &http.Server{Handler: s.internalTunnelHandler()}
	conn.server = server
	s.tunnelMu.Lock()
	s.tunnelServers[server] = struct{}{}
	s.tunnelMu.Unlock()
	listener := &singleTunnelListener{conn: bufferedTunnelConn{Conn: conn, reader: reader}, closed: make(chan struct{})}
	conn.listener = listener
	_ = server.Serve(listener)
}

func (s *Server) closeCenterTunnels() {
	s.tunnelMu.Lock()
	connections := make([]*registeredTunnelConn, 0, len(s.tunnelConns))
	for conn := range s.tunnelConns {
		connections = append(connections, conn)
	}
	servers := make([]*http.Server, 0, len(s.tunnelServers))
	for server := range s.tunnelServers {
		servers = append(servers, server)
	}
	s.tunnelMu.Unlock()
	for _, server := range servers {
		server.Close()
	}
	for _, conn := range connections {
		conn.Close()
	}
}
