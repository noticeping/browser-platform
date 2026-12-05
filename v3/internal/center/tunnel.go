package center

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type nodeTunnelConn struct {
	conn    net.Conn
	pool    *nodeTunnelPool
	mu      sync.Mutex
	claimed bool
	closed  bool
	done    chan struct{}
}

func (c *nodeTunnelConn) Read(buffer []byte) (int, error)      { return c.conn.Read(buffer) }
func (c *nodeTunnelConn) Write(buffer []byte) (int, error)     { return c.conn.Write(buffer) }
func (c *nodeTunnelConn) LocalAddr() net.Addr                  { return c.conn.LocalAddr() }
func (c *nodeTunnelConn) RemoteAddr() net.Addr                 { return c.conn.RemoteAddr() }
func (c *nodeTunnelConn) SetDeadline(deadline time.Time) error { return c.conn.SetDeadline(deadline) }
func (c *nodeTunnelConn) SetReadDeadline(deadline time.Time) error {
	return c.conn.SetReadDeadline(deadline)
}
func (c *nodeTunnelConn) SetWriteDeadline(deadline time.Time) error {
	return c.conn.SetWriteDeadline(deadline)
}

func (c *nodeTunnelConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	c.mu.Unlock()
	c.pool.remove(c)
	return c.conn.Close()
}

func (c *nodeTunnelConn) claim() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.claimed = true
	if err := c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err := c.conn.Write([]byte{1})
	c.conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *nodeTunnelConn) keepalive() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.claimed {
		return nil
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err := c.conn.Write([]byte{0})
	c.conn.SetWriteDeadline(time.Time{})
	return err
}

type nodeTunnelPool struct {
	mu          sync.Mutex
	connections []*nodeTunnelConn
	all         map[*nodeTunnelConn]struct{}
	notify      chan struct{}
	closed      bool
}

func newNodeTunnelPool() *nodeTunnelPool {
	return &nodeTunnelPool{all: make(map[*nodeTunnelConn]struct{}), notify: make(chan struct{}, 1)}
}

func (p *nodeTunnelPool) add(conn net.Conn) {
	tunnel := &nodeTunnelConn{conn: conn, pool: p, done: make(chan struct{})}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		conn.Close()
		return
	}
	var oldest *nodeTunnelConn
	if len(p.connections) == 12 {
		oldest = p.connections[0]
		p.connections = p.connections[1:]
	}
	p.connections = append(p.connections, tunnel)
	p.all[tunnel] = struct{}{}
	p.mu.Unlock()
	if oldest != nil {
		oldest.Close()
	}
	p.signal()
	go p.keepaliveLoop(tunnel)
}

func (p *nodeTunnelPool) keepaliveLoop(conn *nodeTunnelConn) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-conn.done:
			return
		case <-ticker.C:
			if err := conn.keepalive(); err != nil {
				conn.Close()
				return
			}
			conn.mu.Lock()
			claimed := conn.claimed || conn.closed
			conn.mu.Unlock()
			if claimed {
				return
			}
		}
	}
}

func (p *nodeTunnelPool) remove(conn *nodeTunnelConn) {
	p.mu.Lock()
	delete(p.all, conn)
	for index, standby := range p.connections {
		if standby == conn {
			p.connections = append(p.connections[:index], p.connections[index+1:]...)
			break
		}
	}
	p.mu.Unlock()
	p.signal()
}

func (p *nodeTunnelPool) signal() {
	select {
	case p.notify <- struct{}{}:
	default:
	}
}

func (p *nodeTunnelPool) claim(ctx context.Context) (net.Conn, error) {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		if len(p.connections) > 0 {
			conn := p.connections[0]
			p.connections = p.connections[1:]
			p.mu.Unlock()
			if err := conn.claim(); err != nil {
				conn.Close()
				continue
			}
			return conn, nil
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, errors.New("node tunnel unavailable")
		case <-p.notify:
		}
	}
}

func (p *nodeTunnelPool) online() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.all) != 0
}

func (p *nodeTunnelPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	connections := make([]*nodeTunnelConn, 0, len(p.all))
	for conn := range p.all {
		connections = append(connections, conn)
	}
	p.connections = nil
	p.mu.Unlock()
	p.signal()
	for _, conn := range connections {
		conn.Close()
	}
}

func (s *Server) tunnelPool(nodeID string) *nodeTunnelPool {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	pool := s.tunnelPools[nodeID]
	if pool == nil {
		pool = newNodeTunnelPool()
		s.tunnelPools[nodeID] = pool
	}
	return pool
}

func (s *Server) HasNodeTunnel(nodeID string) bool {
	s.tunnelMu.Lock()
	pool := s.tunnelPools[nodeID]
	s.tunnelMu.Unlock()
	return pool != nil && pool.online()
}

func (s *Server) nodeTunnelClient(nodeID string) *http.Client {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	client := s.tunnelClients[nodeID]
	if client != nil {
		return client
	}
	pool := s.tunnelPools[nodeID]
	if pool == nil {
		pool = newNodeTunnelPool()
		s.tunnelPools[nodeID] = pool
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return pool.claim(ctx)
		},
	}
	client = &http.Client{Transport: transport}
	s.tunnelClients[nodeID] = client
	return client
}

func (s *Server) handleNodeTunnel(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodPost || !strings.EqualFold(r.Header.Get("Connection"), "Upgrade") || !strings.EqualFold(r.Header.Get("Upgrade"), "bp-node-tunnel") {
		http.Error(w, "invalid tunnel upgrade", http.StatusBadRequest)
		return
	}
	if _, _, err := s.verifyNode(r, nodeID); err != nil {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "tunnel upgrade unavailable", http.StatusInternalServerError)
		return
	}
	conn, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	if _, err := fmt.Fprint(buffered, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: bp-node-tunnel\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	if err := buffered.Flush(); err != nil {
		conn.Close()
		return
	}
	s.tunnelPool(nodeID).add(conn)
	s.scheduleJumpGrantResync(nodeID)
}

func (s *Server) nodeTunnelRequest(ctx context.Context, nodeID, method, path string, body io.Reader, headers http.Header) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, "http://bp-node"+path, body)
	if err != nil {
		return nil, err
	}
	for name, values := range headers {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	return s.nodeTunnelClient(nodeID).Do(request)
}
