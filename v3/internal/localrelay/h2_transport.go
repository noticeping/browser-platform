package localrelay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type h2ConnectClient struct {
	relay     *Relay
	cfg       Config
	transport *http.Transport
	mu        sync.Mutex
	gen       uint64
	closed    bool
	conns     map[*trackedH2Conn]struct{}
}

func newH2ConnectClient(relay *Relay, cfg Config, baseTLS *tls.Config) *h2ConnectClient {
	h2TLS := baseTLS.Clone()
	h2TLS.NextProtos = []string{"h2"}
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	client := &h2ConnectClient{
		relay: relay,
		cfg:   cfg,
		conns: make(map[*trackedH2Conn]struct{}),
	}
	client.transport = &http.Transport{
		Protocols:       &protocols,
		TLSClientConfig: h2TLS,
		DialContext:     client.dialTCP,
		IdleConnTimeout: 90 * time.Second,
	}
	return client
}

func (h *h2ConnectClient) dialTCP(ctx context.Context, _, _ string) (net.Conn, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, errors.New("HTTP/2 proxy transport is closed")
	}
	dialGen := h.gen
	h.mu.Unlock()

	raw, err := (&net.Dialer{Timeout: h.cfg.DialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", h.cfg.UpstreamAddr)
	if err != nil {
		return nil, err
	}
	tracked := &trackedH2Conn{Conn: raw, owner: h}
	h.mu.Lock()
	if h.closed || h.gen != dialGen {
		h.mu.Unlock()
		_ = raw.Close()
		return nil, errors.New("HTTP/2 proxy transport reset")
	}
	h.conns[tracked] = struct{}{}
	h.mu.Unlock()
	return tracked, nil
}

func (h *h2ConnectClient) Probe(ctx context.Context, username string) error {
	conn, err := h.Connect(ctx, "example.com:443", username)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (h *h2ConnectClient) Connect(ctx context.Context, target, username string) (net.Conn, error) {
	h.mu.Lock()
	closed := h.closed
	h.mu.Unlock()
	if closed {
		return nil, errors.New("HTTP/2 proxy transport is closed")
	}
	streamCtx, streamCancel := context.WithCancel(context.Background())
	stopHandshakeCancel := context.AfterFunc(ctx, streamCancel)
	pipeReader, pipeWriter := io.Pipe()
	request, err := http.NewRequestWithContext(streamCtx, http.MethodConnect, "https://"+h.cfg.UpstreamAddr, pipeReader)
	if err != nil {
		stopHandshakeCancel()
		_ = pipeWriter.Close()
		streamCancel()
		return nil, err
	}
	request.Host = target
	request.ContentLength = -1
	if auth := h.relay.proxyAuthValue(username); auth != "" {
		request.Header.Set("Proxy-Authorization", auth)
	}
	response, err := h.transport.RoundTrip(request)
	if err != nil {
		stopHandshakeCancel()
		_ = pipeWriter.Close()
		streamCancel()
		return nil, err
	}
	if !stopHandshakeCancel() && ctx.Err() != nil {
		_ = response.Body.Close()
		_ = pipeWriter.Close()
		streamCancel()
		return nil, ctx.Err()
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		detail := strings.TrimSpace(response.Status)
		if detail == "" {
			detail = fmt.Sprintf("%d %s", response.StatusCode, http.StatusText(response.StatusCode))
		}
		if resinError := strings.TrimSpace(response.Header.Get("X-Resin-Error")); resinError != "" {
			detail += " · X-Resin-Error: " + resinError
		}
		_ = response.Body.Close()
		_ = pipeWriter.Close()
		streamCancel()
		return nil, fmt.Errorf("upstream HTTP/2 proxy CONNECT failed (%s)", detail)
	}
	return &h2TunnelConn{
		reader:     response.Body,
		writer:     pipeWriter,
		cancel:     streamCancel,
		remoteAddr: h2Addr(h.cfg.UpstreamAddr),
	}, nil
}

func (h *h2ConnectClient) Reset() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.gen++
	conns := h.takeConnsLocked()
	h.mu.Unlock()
	h.transport.CloseIdleConnections()
	for _, conn := range conns {
		_ = conn.Conn.Close()
	}
}

func (h *h2ConnectClient) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.gen++
	conns := h.takeConnsLocked()
	h.mu.Unlock()
	h.transport.CloseIdleConnections()
	for _, conn := range conns {
		_ = conn.Conn.Close()
	}
	return nil
}

func (h *h2ConnectClient) takeConnsLocked() []*trackedH2Conn {
	conns := make([]*trackedH2Conn, 0, len(h.conns))
	for conn := range h.conns {
		conns = append(conns, conn)
		delete(h.conns, conn)
	}
	return conns
}

type trackedH2Conn struct {
	net.Conn
	owner *h2ConnectClient
	once  sync.Once
}

func (t *trackedH2Conn) Close() error {
	var err error
	t.once.Do(func() {
		t.owner.mu.Lock()
		delete(t.owner.conns, t)
		t.owner.mu.Unlock()
		err = t.Conn.Close()
	})
	return err
}

type h2TunnelConn struct {
	reader     io.ReadCloser
	writer     *io.PipeWriter
	cancel     context.CancelFunc
	remoteAddr net.Addr
	closeOnce  sync.Once
}

func (c *h2TunnelConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *h2TunnelConn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *h2TunnelConn) CloseWrite() error           { return c.writer.Close() }

func (c *h2TunnelConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.cancel()
		if err := c.writer.Close(); err != nil {
			closeErr = err
		}
		if err := c.reader.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	})
	return closeErr
}

func (c *h2TunnelConn) LocalAddr() net.Addr                { return h2Addr("local") }
func (c *h2TunnelConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *h2TunnelConn) SetDeadline(time.Time) error        { return nil }
func (c *h2TunnelConn) SetReadDeadline(time.Time) error    { return nil }
func (c *h2TunnelConn) SetWriteDeadline(time.Time) error   { return nil }

type h2Addr string

func (a h2Addr) Network() string { return "tcp" }
func (a h2Addr) String() string  { return string(a) }
