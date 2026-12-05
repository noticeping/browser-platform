package localrelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type upstreamTransport interface {
	Probe(ctx context.Context, username string) error
	Connect(ctx context.Context, target, username string) (net.Conn, error)
	Reset()
	Close() error
}

type UpstreamDialer struct {
	relay *Relay
}

func NewUpstreamDialer(config Config) (*UpstreamDialer, error) {
	if config.Mode == "" || config.Mode == ModeDirect {
		return nil, errors.New("upstream dialer requires a proxy mode")
	}
	relay, err := New(config)
	if err != nil {
		return nil, err
	}
	return &UpstreamDialer{relay: relay}, nil
}

func (d *UpstreamDialer) Connect(ctx context.Context, target, accountKey string) (net.Conn, error) {
	return d.relay.transport.Connect(ctx, target, d.relay.usernameFor(accountKey))
}

func (d *UpstreamDialer) Close() error {
	return d.relay.Close()
}

type warmConn struct {
	conn     net.Conn
	username string
	created  time.Time
}

type pooledProxyTransport struct {
	relay          *Relay
	cfg            Config
	tlsConfig      *tls.Config
	h2             *h2ConnectClient
	poolMu         sync.Mutex
	protoState     int
	gen            uint64
	activeUsername string
	idle           []warmConn
	inFlight       int
	closed         bool
	refillCancel   context.CancelFunc
	refillCtx      context.Context
	maxSize        int
}

const (
	maxConcurrentRefill = 2
	idleTTL             = 15 * time.Second
	protoUnknown        = 0
	protoH2             = 1
	protoH1             = -1
)

func newPooledProxyTransport(relay *Relay, config Config) (*pooledProxyTransport, error) {
	transport := &pooledProxyTransport{relay: relay, cfg: config, maxSize: config.WarmPoolSize}
	if config.Mode == ModeHTTPS {
		host, _, _ := net.SplitHostPort(config.UpstreamAddr)
		var roots *x509.CertPool
		if config.CAPEM != "" {
			var err error
			roots, err = x509.SystemCertPool()
			if err != nil || roots == nil {
				roots = x509.NewCertPool()
			}
			if !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
				return nil, errors.New("invalid upstream proxy CA certificate")
			}
		}
		transport.tlsConfig = &tls.Config{
			ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
			ClientSessionCache: tls.NewLRUClientSessionCache(32),
		}
		transport.h2 = newH2ConnectClient(relay, config, transport.tlsConfig)
	}
	transport.refillCtx, transport.refillCancel = context.WithCancel(context.Background())
	return transport, nil
}

func (p *pooledProxyTransport) protoMode() int {
	p.poolMu.Lock()
	mode := p.protoState
	p.poolMu.Unlock()
	return mode
}

func (p *pooledProxyTransport) markH2() {
	p.poolMu.Lock()
	p.protoState = protoH2
	p.gen++
	p.refillCancel()
	p.refillCtx, p.refillCancel = context.WithCancel(context.Background())
	idle := p.idle
	p.idle = nil
	p.poolMu.Unlock()
	for _, item := range idle {
		_ = item.conn.Close()
	}
}

func (p *pooledProxyTransport) markH1() {
	p.poolMu.Lock()
	if p.protoState == protoUnknown {
		p.protoState = protoH1
	}
	p.poolMu.Unlock()
}

func (p *pooledProxyTransport) Probe(ctx context.Context, username string) error {
	if p.h2 != nil && p.protoMode() == protoH2 {
		return p.h2.Probe(ctx, username)
	}
	conn, err := p.openProxy(ctx)
	if err != nil {
		return err
	}
	if p.h2 != nil {
		if tlsConn, ok := conn.(*tls.Conn); ok {
			if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
				_ = conn.Close()
				p.markH2()
				return p.h2.Probe(ctx, username)
			}
			p.markH1()
		}
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if p.cfg.Mode == ModeSOCKS5 {
		return p.relay.socksHandshake(conn, username)
	}
	_, err = fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n%s\r\n", p.relay.proxyAuthHeader(username))
	if err != nil {
		return err
	}
	statusLine, resinError, err := readHTTPConnectResponse(conn)
	if err != nil {
		return err
	}
	statusCode, detail := httpStatusDetail(statusLine, resinError)
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Errorf("HTTP proxy CONNECT probe failed (%s)", detail)
	}
	return nil
}

func (p *pooledProxyTransport) Connect(ctx context.Context, target, username string) (net.Conn, error) {
	if p.h2 != nil && p.protoMode() == protoH2 {
		return p.h2.Connect(ctx, target, username)
	}
	conn, fromPool := p.takeIdle(username)
	if p.cfg.Mode != ModeHTTPS || p.protoMode() == protoH1 {
		p.scheduleRefill(username)
	}
	if !fromPool {
		var err error
		conn, err = p.openPreparedProxy(ctx, username)
		if err != nil {
			return nil, err
		}
		if p.h2 != nil {
			if tlsConn, ok := conn.(*tls.Conn); ok {
				if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
					_ = conn.Close()
					p.markH2()
					return p.h2.Connect(ctx, target, username)
				}
				p.markH1()
				p.scheduleRefill(username)
			}
		}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	retryIdle, err := p.connectTarget(conn, target, username, ctx)
	if err != nil {
		conn.Close()
		if !fromPool || !retryIdle {
			return nil, err
		}
		conn, err = p.openPreparedProxy(ctx, username)
		if err != nil {
			return nil, err
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		_, err = p.connectTarget(conn, target, username, ctx)
		if err != nil {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (p *pooledProxyTransport) connectTarget(conn net.Conn, target, username string, ctx context.Context) (bool, error) {
	tracked := &countingConn{Conn: conn}
	if p.cfg.Mode == ModeSOCKS5 {
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			return false, err
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return false, err
		}
		request, err := buildSocksConnectRequest(host, port)
		if err != nil {
			return false, err
		}
		if _, err := conn.Write(request); err != nil {
			return isEarlyDisconnect(err, ctx), err
		}
		if err := readSocksReply(tracked); err != nil {
			return tracked.readBytes == 0 && isEarlyDisconnect(err, ctx), err
		}
		return false, nil
	}
	_, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, p.relay.proxyAuthHeader(username))
	if err != nil {
		return isEarlyDisconnect(err, ctx), err
	}
	statusLine, resinError, err := readHTTPConnectResponse(tracked)
	if err != nil {
		return tracked.readBytes == 0 && isEarlyDisconnect(err, ctx), err
	}
	statusCode, detail := httpStatusDetail(statusLine, resinError)
	if statusCode < 200 || statusCode >= 300 {
		return false, fmt.Errorf("upstream HTTP proxy CONNECT failed (%s)", detail)
	}
	return false, nil
}

func (p *pooledProxyTransport) openPreparedProxy(ctx context.Context, username string) (net.Conn, error) {
	conn, err := p.openProxy(ctx)
	if err != nil {
		return nil, err
	}
	if p.cfg.Mode == ModeSOCKS5 {
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
		if err := p.relay.socksHandshake(conn, username); err != nil {
			stopClose()
			conn.Close()
			return nil, err
		}
		if !stopClose() && ctx.Err() != nil {
			conn.Close()
			return nil, ctx.Err()
		}
		_ = conn.SetDeadline(time.Time{})
	}
	return conn, nil
}

func (p *pooledProxyTransport) openProxy(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: p.cfg.DialTimeout}).DialContext(ctx, "tcp", p.cfg.UpstreamAddr)
	if err != nil {
		return nil, err
	}
	if p.cfg.Mode != ModeHTTPS {
		return conn, nil
	}
	tlsCfg := p.tlsConfig.Clone()
	if p.protoMode() == protoH1 {
		tlsCfg.NextProtos = []string{"http/1.1"}
	}
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (p *pooledProxyTransport) scheduleRefill(username string) {
	if p.cfg.DisableWarmPool {
		return
	}
	p.poolMu.Lock()
	var stale []warmConn
	if p.closed || p.protoState == protoH2 {
		p.poolMu.Unlock()
		return
	}
	if p.activeUsername != username {
		p.gen++
		p.refillCancel()
		p.refillCtx, p.refillCancel = context.WithCancel(context.Background())
		p.activeUsername = username
		stale = p.idle
		p.idle = nil
	}
	dialGen := p.gen
	refillCtx := p.refillCtx
	var count int
	for len(p.idle)+p.inFlight < p.maxSize && p.inFlight < maxConcurrentRefill {
		p.inFlight++
		count++
	}
	p.poolMu.Unlock()
	for _, item := range stale {
		_ = item.conn.Close()
	}
	for range count {
		go p.refill(dialGen, username, refillCtx)
	}
}

func (p *pooledProxyTransport) refill(dialGen uint64, username string, refillCtx context.Context) {
	ctx, cancel := context.WithTimeout(refillCtx, p.cfg.DialTimeout)
	conn, err := p.openPreparedProxy(ctx, username)
	cancel()
	p.poolMu.Lock()
	p.inFlight--
	if err == nil && !p.closed && p.gen == dialGen && p.activeUsername == username && len(p.idle) < p.maxSize {
		p.idle = append(p.idle, warmConn{conn: conn, username: username, created: time.Now()})
		p.poolMu.Unlock()
		return
	}
	p.poolMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (p *pooledProxyTransport) takeIdle(username string) (net.Conn, bool) {
	p.poolMu.Lock()
	var stale []warmConn
	var conn net.Conn
	for len(p.idle) > 0 {
		index := len(p.idle) - 1
		item := p.idle[index]
		p.idle = p.idle[:index]
		if item.username != username || time.Since(item.created) >= idleTTL {
			stale = append(stale, item)
			continue
		}
		conn = item.conn
		break
	}
	p.poolMu.Unlock()
	for _, item := range stale {
		_ = item.conn.Close()
	}
	return conn, conn != nil
}

func (p *pooledProxyTransport) Reset() {
	p.poolMu.Lock()
	if p.closed {
		p.poolMu.Unlock()
		return
	}
	p.gen++
	p.refillCancel()
	p.refillCtx, p.refillCancel = context.WithCancel(context.Background())
	p.activeUsername = ""
	idle := p.idle
	p.idle = nil
	p.poolMu.Unlock()
	if p.h2 != nil {
		p.h2.Reset()
	}
	for _, item := range idle {
		_ = item.conn.Close()
	}
}

func (p *pooledProxyTransport) Close() error {
	p.poolMu.Lock()
	if p.closed {
		p.poolMu.Unlock()
		return nil
	}
	p.closed = true
	p.gen++
	p.refillCancel()
	idle := p.idle
	p.idle = nil
	p.poolMu.Unlock()
	if p.h2 != nil {
		_ = p.h2.Close()
	}
	for _, item := range idle {
		_ = item.conn.Close()
	}
	return nil
}

type countingConn struct {
	net.Conn
	readBytes int
}

func (c *countingConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	c.readBytes += n
	return n, err
}

func isEarlyDisconnect(err error, ctx context.Context) bool {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
