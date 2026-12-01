package localrelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeDirect Mode = "direct"
	ModeSOCKS5 Mode = "socks5"
	ModeHTTP   Mode = "http"
	ModeHTTPS  Mode = "https"
)

type Config struct {
	ListenAddr         string
	Mode               Mode
	UpstreamAddr       string
	Username           string
	Password           string
	UsernameSuffixMode string
	CAPEM              string
	DialTimeout        time.Duration
}

type Relay struct {
	cfg                Config
	tlsConfig          *tls.Config
	mu                 sync.Mutex
	listener           net.Listener
	conns              map[net.Conn]struct{}
	started            bool
	closed             bool
	active             bool
	seq                uint64
	roundID            string
	accountKey         string
	stateVersion       uint64
	strictLease        bool
	leaseDeadline      time.Time
	leaseExpired       chan struct{}
	leaseNotified      bool
	loopbackBypass     string
	loopbackUnixBypass func(string) string
	cancel             context.CancelFunc
}

func New(config Config) (*Relay, error) {
	if config.ListenAddr == "" {
		config.ListenAddr = "127.0.0.1:0"
	}
	if config.Mode == "" {
		config.Mode = ModeDirect
	}
	if config.Mode != ModeDirect && config.Mode != ModeSOCKS5 && config.Mode != ModeHTTP && config.Mode != ModeHTTPS {
		return nil, errors.New("invalid upstream mode")
	}
	var tlsConfig *tls.Config
	if config.Mode != ModeDirect {
		host, portText, err := net.SplitHostPort(config.UpstreamAddr)
		port, portErr := strconv.Atoi(portText)
		if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid upstream proxy address")
		}
		if config.Mode == ModeHTTPS {
			var roots *x509.CertPool
			if config.CAPEM != "" {
				var poolErr error
				roots, poolErr = x509.SystemCertPool()
				if poolErr != nil || roots == nil {
					roots = x509.NewCertPool()
				}
				if !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
					return nil, errors.New("invalid upstream proxy CA certificate")
				}
			}
			tlsConfig = &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
		}
	}
	if (config.Username == "") != (config.Password == "") || len(config.Username) > 255 || len(config.Password) > 255 {
		return nil, errors.New("invalid upstream credentials")
	}
	if config.UsernameSuffixMode != "" && config.UsernameSuffixMode != "dot" {
		return nil, errors.New("invalid username suffix mode")
	}
	if config.DialTimeout <= 0 {
		config.DialTimeout = 5 * time.Second
	}
	return &Relay{cfg: config, tlsConfig: tlsConfig, conns: make(map[net.Conn]struct{}), leaseExpired: make(chan struct{})}, nil
}

func (r *Relay) Start() error {
	r.mu.Lock()
	if r.closed || r.started {
		r.mu.Unlock()
		return errors.New("relay cannot be started")
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.DialTimeout)
	err := r.ProbeUpstream(ctx)
	cancel()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", r.cfg.ListenAddr)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		listener.Close()
		return errors.New("relay is closed")
	}
	r.listener = listener
	r.started = true
	monitorCtx, monitorCancel := context.WithCancel(context.Background())
	r.cancel = monitorCancel
	r.mu.Unlock()
	go r.acceptLoop(listener)
	go r.leaseLoop(monitorCtx)
	return nil
}

func (r *Relay) Addr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.listener == nil {
		return nil
	}
	return r.listener.Addr()
}

func (r *Relay) LeaseExpired() <-chan struct{} { return r.leaseExpired }

func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.active = false
	listener := r.listener
	cancel := r.cancel
	connections := r.takeConnectionsLocked()
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	closeConnections(connections)
	if listener != nil {
		return listener.Close()
	}
	return nil
}

func (r *Relay) ProbeUpstream(ctx context.Context) error {
	if r.cfg.Mode == ModeDirect {
		return nil
	}
	conn, err := r.dialUpstream(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if r.cfg.Mode == ModeSOCKS5 {
		return r.socksHandshake(conn, r.usernameFor(r.currentAccountKey()))
	}
	_, err = fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n%s\r\n", r.proxyAuthHeader())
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

func (r *Relay) dialUpstream(ctx context.Context) (net.Conn, error) {
	connection, err := (&net.Dialer{Timeout: r.cfg.DialTimeout}).DialContext(ctx, "tcp", r.cfg.UpstreamAddr)
	if err != nil {
		return nil, err
	}
	if r.cfg.Mode != ModeHTTPS {
		return connection, nil
	}
	tlsConnection := tls.Client(connection, r.tlsConfig.Clone())
	if err := tlsConnection.HandshakeContext(ctx); err != nil {
		connection.Close()
		return nil, err
	}
	return tlsConnection, nil
}

func (r *Relay) SetRound(seq uint64, active bool, roundID, accountKey string) {
	r.mu.Lock()
	changed := r.seq != seq || r.roundID != roundID || r.accountKey != accountKey || r.active != active
	r.seq, r.active, r.roundID, r.accountKey = seq, active, roundID, accountKey
	if changed || !active {
		r.stateVersion++
		connections := r.takeConnectionsLocked()
		r.mu.Unlock()
		closeConnections(connections)
		return
	}
	r.mu.Unlock()
}

func (r *Relay) EnableStrictLease(ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("lease TTL must be positive")
	}
	r.mu.Lock()
	r.strictLease = true
	r.leaseDeadline = time.Now().Add(ttl)
	r.mu.Unlock()
	return nil
}

func (r *Relay) RenewLease(ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("lease TTL must be positive")
	}
	r.mu.Lock()
	if !r.strictLease {
		r.mu.Unlock()
		return errors.New("strict lease is not enabled")
	}
	connections, _ := r.expireLeaseLocked()
	r.leaseDeadline = time.Now().Add(ttl)
	r.mu.Unlock()
	closeConnections(connections)
	return nil
}

func (r *Relay) acceptLoop(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		version, ok := r.acceptConnection(conn)
		if !ok {
			conn.Close()
			continue
		}
		go r.handleClient(conn, version)
	}
}

func (r *Relay) acceptConnection(conn net.Conn) (uint64, bool) {
	r.mu.Lock()
	connections, expired := r.expireLeaseLocked()
	if !r.active || r.closed || expired {
		r.mu.Unlock()
		closeConnections(connections)
		return 0, false
	}
	version := r.stateVersion
	r.conns[conn] = struct{}{}
	r.mu.Unlock()
	return version, true
}

func (r *Relay) handleClient(client net.Conn, version uint64) {
	defer r.dropConnection(client)
	client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := clientHandshake(client); err != nil {
		return
	}
	target, err := readConnectRequest(client)
	if err != nil {
		return
	}
	if !r.stateValid(version) {
		writeReply(client, 1)
		return
	}
	upstream, err := r.connectTarget(target, version)
	if err != nil {
		writeReply(client, 1)
		return
	}
	if !r.stateValid(version) {
		r.dropConnection(upstream)
		writeReply(client, 1)
		return
	}
	client.SetDeadline(time.Time{})
	if err := writeReply(client, 0); err != nil {
		r.dropConnection(upstream)
		return
	}
	r.tunnel(client, upstream)
}

func (r *Relay) SetLoopbackBypass(target string) {
	r.mu.Lock()
	r.loopbackBypass = strings.TrimSpace(target)
	r.mu.Unlock()
}

func (r *Relay) SetLoopbackUnixBypassResolver(resolver func(string) string) {
	r.mu.Lock()
	r.loopbackUnixBypass = resolver
	r.mu.Unlock()
}

func (r *Relay) isLoopbackBypass(target string) bool {
	r.mu.Lock()
	allowed := r.loopbackBypass
	r.mu.Unlock()
	if allowed == "" || target != allowed {
		return false
	}
	return isLoopbackTarget(target)
}

func isLoopbackTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (r *Relay) loopbackUnixSocket(target string) string {
	if !isLoopbackTarget(target) {
		return ""
	}
	r.mu.Lock()
	resolver := r.loopbackUnixBypass
	r.mu.Unlock()
	if resolver == nil {
		return ""
	}
	return resolver(target)
}

func (r *Relay) connectTarget(target string, version uint64) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.DialTimeout)
	defer cancel()
	if unixSocket := r.loopbackUnixSocket(target); unixSocket != "" {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", unixSocket)
		if err != nil {
			return nil, err
		}
		if !r.registerConnection(version, conn) {
			conn.Close()
			return nil, errors.New("relay round changed")
		}
		return conn, nil
	}
	if r.cfg.Mode == ModeDirect || r.isLoopbackBypass(target) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		if !r.registerConnection(version, conn) {
			conn.Close()
			return nil, errors.New("relay round changed")
		}
		return conn, nil
	}
	conn, err := r.dialUpstream(ctx)
	if err != nil {
		return nil, err
	}
	if !r.registerConnection(version, conn) {
		conn.Close()
		return nil, errors.New("relay round changed")
	}
	conn.SetDeadline(time.Now().Add(r.cfg.DialTimeout))
	if r.cfg.Mode == ModeSOCKS5 {
		err = r.socksConnect(conn, target, r.currentUsername())
	}
	if r.cfg.Mode == ModeHTTP || r.cfg.Mode == ModeHTTPS {
		err = r.httpConnect(conn, target)
	}
	if err != nil {
		r.dropConnection(conn)
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

func (r *Relay) socksConnect(conn net.Conn, target, username string) error {
	if err := r.socksHandshake(conn, username); err != nil {
		return err
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	request, err := buildSocksConnectRequest(host, port)
	if err != nil {
		return err
	}
	if _, err := conn.Write(request); err != nil {
		return err
	}
	return readSocksReply(conn)
}

func buildSocksConnectRequest(host string, port int) ([]byte, error) {
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 1)
			request = append(request, ip4...)
			return append(request, byte(port>>8), byte(port)), nil
		}
		request = append(request, 4)
		request = append(request, ip.To16()...)
		return append(request, byte(port>>8), byte(port)), nil
	}
	address := []byte(host)
	if len(address) == 0 || len(address) > 255 {
		return nil, errors.New("invalid SOCKS5 destination domain")
	}
	request = append(request, 3, byte(len(address)))
	request = append(request, address...)
	return append(request, byte(port>>8), byte(port)), nil
}

func (r *Relay) socksHandshake(conn net.Conn, username string) error {
	if username == "" {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return err
		}
		var response [2]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			return err
		}
		if response != [2]byte{5, 0} {
			return errors.New("upstream SOCKS5 rejected no-auth method")
		}
		return nil
	}
	if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
		return err
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	if response != [2]byte{5, 2} {
		return errors.New("upstream SOCKS5 rejected username/password method")
	}
	if len(username) > 255 || len(r.cfg.Password) > 255 {
		return errors.New("upstream SOCKS5 credentials are too long")
	}
	credentials := []byte{1, byte(len(username))}
	credentials = append(credentials, username...)
	credentials = append(credentials, byte(len(r.cfg.Password)))
	credentials = append(credentials, r.cfg.Password...)
	if _, err := conn.Write(credentials); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	if response != [2]byte{1, 0} {
		return errors.New("upstream SOCKS5 authentication failed")
	}
	return nil
}

func (r *Relay) httpConnect(conn net.Conn, target string) error {
	_, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, r.proxyAuthHeader())
	if err != nil {
		return err
	}
	statusLine, resinError, err := readHTTPConnectResponse(conn)
	if err != nil {
		return err
	}
	statusCode, detail := httpStatusDetail(statusLine, resinError)
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Errorf("upstream HTTP proxy CONNECT failed (%s)", detail)
	}
	return nil
}

func readHTTPConnectResponse(reader io.Reader) (string, string, error) {
	statusLine, err := readHTTPLine(reader)
	if err != nil {
		return "", "", err
	}
	resinError := ""
	for {
		line, err := readHTTPLine(reader)
		if errors.Is(err, io.EOF) {
			return strings.TrimSpace(statusLine), resinError, nil
		}
		if err != nil {
			return "", "", err
		}
		if line == "\r\n" || line == "\n" {
			return strings.TrimSpace(statusLine), resinError, nil
		}
		name, value, found := strings.Cut(line, ":")
		if found && strings.EqualFold(strings.TrimSpace(name), "X-Resin-Error") {
			resinError = strings.TrimSpace(value)
		}
	}
}

func httpStatusDetail(statusLine, resinError string) (int, string) {
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return 0, statusLine
	}
	statusCode, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, statusLine
	}
	detail := strings.Join(fields[1:], " ")
	if resinError != "" {
		detail += " · X-Resin-Error: " + resinError
	}
	return statusCode, detail
}

func (r *Relay) proxyAuthHeader() string {
	username := r.currentUsername()
	if username == "" {
		return ""
	}
	return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+r.cfg.Password)) + "\r\n"
}

func (r *Relay) tunnel(client, upstream net.Conn) {
	finished := make(chan struct{}, 2)
	go func() {
		io.Copy(upstream, client)
		finished <- struct{}{}
	}()
	go func() {
		io.Copy(client, upstream)
		finished <- struct{}{}
	}()
	<-finished
	r.dropConnection(client)
	r.dropConnection(upstream)
}

func (r *Relay) stateValid(version uint64) bool {
	r.mu.Lock()
	connections, expired := r.expireLeaseLocked()
	valid := r.active && !r.closed && r.stateVersion == version && !expired
	r.mu.Unlock()
	closeConnections(connections)
	return valid
}

func (r *Relay) registerConnection(version uint64, conn net.Conn) bool {
	r.mu.Lock()
	connections, expired := r.expireLeaseLocked()
	if !r.active || r.closed || r.stateVersion != version || expired {
		r.mu.Unlock()
		closeConnections(connections)
		return false
	}
	r.conns[conn] = struct{}{}
	r.mu.Unlock()
	return true
}

func (r *Relay) dropConnection(conn net.Conn) {
	r.mu.Lock()
	delete(r.conns, conn)
	r.mu.Unlock()
	conn.Close()
}

func (r *Relay) currentUsername() string {
	r.mu.Lock()
	accountKey := r.accountKey
	r.mu.Unlock()
	return r.usernameFor(accountKey)
}

func (r *Relay) currentAccountKey() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.accountKey
}

func (r *Relay) usernameFor(accountKey string) string {
	if r.cfg.UsernameSuffixMode == "dot" && accountKey != "" {
		return r.cfg.Username + "." + accountKey
	}
	return r.cfg.Username
}

func (r *Relay) leaseLoop(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.expireLease()
		}
	}
}

func (r *Relay) expireLease() {
	r.mu.Lock()
	connections, _ := r.expireLeaseLocked()
	r.mu.Unlock()
	closeConnections(connections)
}

func (r *Relay) expireLeaseLocked() ([]net.Conn, bool) {
	if !r.strictLease {
		return nil, false
	}
	if !r.leaseDeadline.IsZero() && time.Until(r.leaseDeadline) > 0 {
		return nil, false
	}
	r.leaseDeadline = time.Time{}
	if !r.leaseNotified {
		r.leaseNotified = true
		close(r.leaseExpired)
	}
	return r.takeConnectionsLocked(), true
}

func (r *Relay) takeConnectionsLocked() []net.Conn {
	connections := make([]net.Conn, 0, len(r.conns))
	for conn := range r.conns {
		connections = append(connections, conn)
		delete(r.conns, conn)
	}
	return connections
}

func closeConnections(connections []net.Conn) {
	for _, conn := range connections {
		conn.Close()
	}
}

func clientHandshake(client net.Conn) error {
	var header [2]byte
	if _, err := io.ReadFull(client, header[:]); err != nil || header[0] != 5 {
		return errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return err
	}
	for _, method := range methods {
		if method == 0 {
			_, err := client.Write([]byte{5, 0})
			return err
		}
	}
	client.Write([]byte{5, 255})
	return errors.New("SOCKS5 client offered no-auth method")
}

func readConnectRequest(reader io.Reader) (string, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil || header[0] != 5 || header[1] != 1 || header[2] != 0 {
		return "", errors.New("unsupported SOCKS5 request")
	}
	var host string
	switch header[3] {
	case 1:
		address := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(reader, address); err != nil {
			return "", err
		}
		host = net.IP(address).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil || length[0] == 0 {
			return "", errors.New("invalid SOCKS5 domain")
		}
		address := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, address); err != nil {
			return "", err
		}
		host = string(address)
	case 4:
		address := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(reader, address); err != nil {
			return "", err
		}
		host = net.IP(address).String()
	default:
		return "", errors.New("unsupported SOCKS5 address type")
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(reader, portBytes[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(portBytes[0])<<8|int(portBytes[1]))), nil
}

func readSocksReply(reader io.Reader) error {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return err
	}
	if header[0] != 5 || header[1] != 0 {
		return errors.New("upstream SOCKS5 CONNECT failed")
	}
	addressLength := 0
	switch header[3] {
	case 1:
		addressLength = net.IPv4len
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			return err
		}
		addressLength = int(length[0])
	case 4:
		addressLength = net.IPv6len
	default:
		return errors.New("invalid upstream SOCKS5 address type")
	}
	_, err := io.CopyN(io.Discard, reader, int64(addressLength+2))
	return err
}

func readHTTPLine(reader io.Reader) (string, error) {
	line := make([]byte, 0, 128)
	for len(line) < 8192 {
		var next [1]byte
		if _, err := io.ReadFull(reader, next[:]); err != nil {
			return "", err
		}
		line = append(line, next[0])
		if next[0] == '\n' {
			return string(line), nil
		}
	}
	return "", errors.New("HTTP proxy response line is too long")
}

func writeReply(conn net.Conn, status byte) error {
	_, err := conn.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
