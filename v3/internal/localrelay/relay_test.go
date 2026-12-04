package localrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPSRelayWithCustomCAAndResinSuffix(t *testing.T) {
	requests := make(chan string, 8)
	authorizations := make(chan string, 8)
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requests <- request.Host
		authorizations <- request.Header.Get("Proxy-Authorization")
		client, buffered, err := response.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		io.WriteString(buffered, "HTTP/1.1 200 Connection established\r\n\r\n")
		buffered.Flush()
		io.Copy(io.Discard, buffered)
	}))
	defer proxy.Close()
	proxyAddress := strings.TrimPrefix(proxy.URL, "https://")
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	relay, err := New(Config{Mode: ModeHTTPS, UpstreamAddr: proxyAddress, Username: "base-user", Password: "upstream-secret",
		UsernameSuffixMode: "dot", CAPEM: caPEM})
	if err != nil {
		t.Fatal(err)
	}
	relay.SetRound(1, true, "round-1", "account-a")
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	if target := <-requests; target != "example.com:443" {
		t.Fatalf("HTTPS probe CONNECT target = %q", target)
	}
	if authorization := <-authorizations; authorization != "Basic "+base64.StdEncoding.EncodeToString([]byte("base-user.account-a:upstream-secret")) {
		t.Fatalf("HTTPS probe authorization = %q", authorization)
	}
	client, err := net.Dial("tcp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("relay SOCKS greeting = %v, %v", greeting, err)
	}
	writeDomainRequest(t, client, 443)
	if target := <-requests; target != "echo.test:443" {
		t.Fatalf("runtime CONNECT target = %q", target)
	}
	if authorization := <-authorizations; authorization != "Basic "+base64.StdEncoding.EncodeToString([]byte("base-user.account-a:upstream-secret")) {
		t.Fatalf("runtime authorization = %q", authorization)
	}

	rejected := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		client, buffered, err := response.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		io.WriteString(buffered, "HTTP/1.1 403 Forbidden\r\nX-Resin-Error: AUTH_FAILED\r\n\r\n")
		buffered.Flush()
	}))
	defer rejected.Close()
	rejectedAddress := strings.TrimPrefix(rejected.URL, "https://")
	rejectedCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rejected.Certificate().Raw}))
	rejectedRelay, err := New(Config{Mode: ModeHTTPS, UpstreamAddr: rejectedAddress, CAPEM: rejectedCA})
	if err != nil {
		t.Fatal(err)
	}
	err = rejectedRelay.ProbeUpstream(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403 Forbidden") || !strings.Contains(err.Error(), "X-Resin-Error: AUTH_FAILED") {
		t.Fatalf("HTTPS rejection error = %v", err)
	}
}

type fakeSOCKS struct {
	listener             net.Listener
	target               string
	users                chan string
	requests             chan string
	stepDelay            time.Duration
	idleCloseAfterAuth   time.Duration
	authDelay            time.Duration
	connectResponseDelay time.Duration
	rejectConnect        byte
	authCount            atomic.Int32
	connectCount         atomic.Int32
	wg                   sync.WaitGroup
}

func startFakeSOCKS(t *testing.T, target string, options ...fakeSOCKSOptions) *fakeSOCKS {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeSOCKS{listener: listener, target: target, users: make(chan string, 32), requests: make(chan string, 32)}
	if len(options) > 0 {
		fake.stepDelay = options[0].stepDelay
		fake.idleCloseAfterAuth = options[0].idleCloseAfterAuth
		fake.authDelay = options[0].authDelay
		fake.connectResponseDelay = options[0].connectResponseDelay
		fake.rejectConnect = options[0].rejectConnect
	}
	fake.wg.Add(1)
	go func() {
		defer fake.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			fake.wg.Add(1)
			go func() {
				defer fake.wg.Done()
				fake.handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		fake.wg.Wait()
	})
	return fake
}

type fakeSOCKSOptions struct {
	stepDelay            time.Duration
	idleCloseAfterAuth   time.Duration
	authDelay            time.Duration
	connectResponseDelay time.Duration
	rejectConnect        byte
}

func (fake *fakeSOCKS) pause() {
	if fake.stepDelay > 0 {
		time.Sleep(fake.stepDelay)
	}
}

func (fake *fakeSOCKS) handle(conn net.Conn) {
	defer conn.Close()
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	fake.pause()
	if _, err := conn.Write([]byte{5, 2}); err != nil {
		return
	}
	var authHeader [2]byte
	if _, err := io.ReadFull(conn, authHeader[:]); err != nil || authHeader[0] != 1 {
		return
	}
	username := make([]byte, authHeader[1])
	if _, err := io.ReadFull(conn, username); err != nil {
		return
	}
	var passwordLength [1]byte
	if _, err := io.ReadFull(conn, passwordLength[:]); err != nil {
		return
	}
	password := make([]byte, passwordLength[0])
	if _, err := io.ReadFull(conn, password); err != nil {
		return
	}
	if fake.authDelay > 0 {
		time.Sleep(fake.authDelay)
	}
	fake.authCount.Add(1)
	fake.users <- string(username)
	if string(password) != "upstream-secret" {
		conn.Write([]byte{1, 1})
		return
	}
	fake.pause()
	if _, err := conn.Write([]byte{1, 0}); err != nil {
		return
	}
	if fake.idleCloseAfterAuth > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(fake.idleCloseAfterAuth))
	}
	var request [4]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	if request[3] != 3 {
		return
	}
	var length [1]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return
	}
	name := make([]byte, length[0])
	if _, err := io.ReadFull(conn, name); err != nil {
		return
	}
	host := string(name)
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	fake.connectCount.Add(1)
	fake.requests <- host
	fake.pause()
	if fake.connectResponseDelay > 0 {
		time.Sleep(fake.connectResponseDelay)
	}
	if fake.rejectConnect != 0 {
		_, _ = conn.Write([]byte{5, fake.rejectConnect, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if host != "echo.test" {
		conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := net.Dial("tcp", fake.target)
	if err != nil {
		conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	finished := make(chan struct{}, 2)
	go func() { io.Copy(target, conn); finished <- struct{}{} }()
	go func() { io.Copy(conn, target); finished <- struct{}{} }()
	<-finished
}

func startEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 1024)
				for {
					n, err := conn.Read(buffer)
					if err != nil {
						return
					}
					if _, err := conn.Write(buffer[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func startTestRelay(t *testing.T, fake *fakeSOCKS) *Relay {
	t.Helper()
	return startTestRelayWithConfig(t, fake, Config{
		Mode: ModeSOCKS5, UpstreamAddr: fake.listener.Addr().String(), Username: "base-user",
		Password: "upstream-secret", UsernameSuffixMode: "dot",
	})
}

func startTestRelayWithConfig(t *testing.T, fake *fakeSOCKS, config Config) *Relay {
	t.Helper()
	config.Mode = ModeSOCKS5
	config.UpstreamAddr = fake.listener.Addr().String()
	config.Username = "base-user"
	config.Password = "upstream-secret"
	config.UsernameSuffixMode = "dot"
	relay, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	relay.SetRound(1, true, "round-1", "account-a")
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	return relay
}

func writeDomainRequest(t *testing.T, conn net.Conn, port int) {
	t.Helper()
	request := []byte{5, 1, 0, 3, byte(len("echo.test"))}
	request = append(request, "echo.test"...)
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("SOCKS connect failed: %v %v", reply, err)
	}
	conn.SetDeadline(time.Time{})
}

func TestSOCKSRelayUsesAuthenticatedRemoteDNS(t *testing.T) {
	echoAddr := startEcho(t)
	fake := startFakeSOCKS(t, echoAddr)
	relay := startTestRelay(t, fake)
	_, portText, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	conn, err := net.Dial("tcp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting failed: %v %v", greeting, err)
	}
	writeDomainRequest(t, conn, port)
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, 5)
	if _, err := io.ReadFull(conn, echoed); err != nil || string(echoed) != "hello" {
		t.Fatalf("echo mismatch %q: %v", echoed, err)
	}
	if got := <-fake.requests; got != "echo.test" {
		t.Fatalf("upstream got destination %q", got)
	}
	if got := <-fake.users; got != "base-user.account-a" {
		t.Fatalf("upstream auth user %q", got)
	}
}

func TestSOCKSWarmPoolReusesAuthenticatedConnection(t *testing.T) {
	echoAddr := startPrefixedTCPEcho(t, "warm:")
	fake := startFakeSOCKS(t, echoAddr, fakeSOCKSOptions{stepDelay: 35 * time.Millisecond, authDelay: 120 * time.Millisecond})
	relay := startTestRelayWithConfig(t, fake, Config{DialTimeout: 2 * time.Second, WarmPoolSize: 1})
	target := net.JoinHostPort("echo.test", "443")
	started := time.Now()
	if got := socksRoundTrip(t, relay.Addr().String(), target, "cold\n"); got != "warm:cold\n" {
		t.Fatalf("cold round trip = %q", got)
	}
	coldDuration := time.Since(started)
	waitForIdlePool(t, relay, 1)
	baselineAuths := fake.authCount.Load()
	started = time.Now()
	if got := socksRoundTrip(t, relay.Addr().String(), target, "warm\n"); got != "warm:warm\n" {
		t.Fatalf("warm round trip = %q", got)
	}
	warmDuration := time.Since(started)
	if warmDuration >= coldDuration*3/4 {
		t.Fatalf("warm request was not materially faster: cold=%s warm=%s", coldDuration, warmDuration)
	}
	if got := fake.authCount.Load(); got != baselineAuths {
		t.Fatalf("warm request repeated SOCKS authentication: before=%d after=%d", baselineAuths, got)
	}
}

func TestSOCKSWarmPoolRetriesOnlyConfirmedIdleClose(t *testing.T) {
	echoAddr := startPrefixedTCPEcho(t, "retry")
	fake := startFakeSOCKS(t, echoAddr, fakeSOCKSOptions{idleCloseAfterAuth: 75 * time.Millisecond})
	relay := startTestRelayWithConfig(t, fake, Config{DialTimeout: 2 * time.Second, WarmPoolSize: 1})
	target := net.JoinHostPort("echo.test", "443")
	if got := socksRoundTrip(t, relay.Addr().String(), target, "first\n"); got != "retryfirst\n" {
		t.Fatalf("initial round trip = %q", got)
	}
	waitForIdlePool(t, relay, 1)
	time.Sleep(100 * time.Millisecond)
	before := fake.connectCount.Load()
	if got := socksRoundTrip(t, relay.Addr().String(), target, "fallback\n"); got != "retryfallback\n" {
		t.Fatalf("fallback round trip = %q", got)
	}
	if got := fake.connectCount.Load() - before; got != 1 {
		t.Fatalf("fresh CONNECT attempts after stale idle connection = %d, want 1", got)
	}
}

func TestSOCKSWarmPoolDoesNotRetryRejectionOrTimeout(t *testing.T) {
	t.Run("SOCKS rejection", func(t *testing.T) {
		fake := startFakeSOCKS(t, "", fakeSOCKSOptions{rejectConnect: 5})
		relay := startTestRelayWithConfig(t, fake, Config{DialTimeout: time.Second, WarmPoolSize: 1})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := relay.transport.Connect(ctx, "echo.test:443", "base-user.account-a")
		cancel()
		if err == nil {
			t.Fatal("SOCKS CONNECT rejection was accepted")
		}
		waitForIdlePool(t, relay, 1)
		before := fake.connectCount.Load()
		ctx, cancel = context.WithTimeout(context.Background(), time.Second)
		_, err = relay.transport.Connect(ctx, "echo.test:443", "base-user.account-a")
		cancel()
		if err == nil || fake.connectCount.Load()-before != 1 {
			t.Fatalf("SOCKS rejection retry count=%d err=%v", fake.connectCount.Load()-before, err)
		}
	})

	t.Run("HTTP 403", func(t *testing.T) {
		var requests atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			requests.Add(1)
			response.WriteHeader(http.StatusForbidden)
		}))
		defer proxy.Close()
		relay, err := New(Config{Mode: ModeHTTP, UpstreamAddr: strings.TrimPrefix(proxy.URL, "http://"), WarmPoolSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer relay.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err = relay.transport.Connect(ctx, "example.com:443", "")
		cancel()
		if err == nil {
			t.Fatal("HTTP 403 was accepted")
		}
		waitForIdlePool(t, relay, 1)
		before := requests.Load()
		ctx, cancel = context.WithTimeout(context.Background(), time.Second)
		_, err = relay.transport.Connect(ctx, "example.com:443", "")
		cancel()
		if err == nil || requests.Load()-before != 1 {
			t.Fatalf("HTTP 403 retry count=%d err=%v", requests.Load()-before, err)
		}
	})

	t.Run("response timeout", func(t *testing.T) {
		echoAddr := startEcho(t)
		fake := startFakeSOCKS(t, echoAddr, fakeSOCKSOptions{connectResponseDelay: 350 * time.Millisecond})
		relay := startTestRelayWithConfig(t, fake, Config{DialTimeout: time.Second, WarmPoolSize: 1})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := relay.transport.Connect(ctx, "echo.test:443", "base-user.account-a")
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		waitForIdlePool(t, relay, 1)
		before := fake.connectCount.Load()
		ctx, cancel = context.WithTimeout(context.Background(), 80*time.Millisecond)
		_, err = relay.transport.Connect(ctx, "echo.test:443", "base-user.account-a")
		cancel()
		if err == nil || fake.connectCount.Load()-before != 1 {
			t.Fatalf("timed out CONNECT retry count=%d err=%v", fake.connectCount.Load()-before, err)
		}
	})
}

func TestHTTPSWarmPoolUsesSessionCache(t *testing.T) {
	resumed := make(chan bool, 8)
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		resumed <- request.TLS.DidResume
		client, buffered, err := response.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(buffered, "HTTP/1.1 200 Connection established\r\n\r\n")
		_ = buffered.Flush()
		_, _ = io.Copy(io.Discard, buffered)
	}))
	proxy.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	proxy.StartTLS()
	defer proxy.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	relay, err := New(Config{Mode: ModeHTTPS, UpstreamAddr: strings.TrimPrefix(proxy.URL, "https://"), CAPEM: caPEM, WarmPoolSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	if err := relay.ProbeUpstream(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if relay.transport.(*pooledProxyTransport).tlsConfig.ClientSessionCache == nil {
		t.Fatal("HTTPS session cache was not configured")
	}
	<-resumed
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	conn, err := relay.transport.Connect(ctx, "example.com:443", "")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	firstResume := <-resumed
	waitForIdlePool(t, relay, 1)
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	conn, err = relay.transport.Connect(ctx, "example.com:443", "")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	secondResume := <-resumed
	if !firstResume && !secondResume {
		t.Fatal("HTTPS proxy connections did not resume a TLS session")
	}
}

func TestWarmPoolGenerationResetOnRoundAndLeaseExpiry(t *testing.T) {
	t.Run("round switch", func(t *testing.T) {
		echoAddr := startPrefixedTCPEcho(t, "new!!")
		fake := startFakeSOCKS(t, echoAddr, fakeSOCKSOptions{stepDelay: 80 * time.Millisecond})
		relay := startTestRelayWithConfig(t, fake, Config{DialTimeout: 3 * time.Second, WarmPoolSize: 1})
		relay.mu.Lock()
		version := relay.stateVersion
		relay.mu.Unlock()
		result := make(chan error, 1)
		go func() {
			conn, err := relay.connectTarget("echo.test:443", version)
			if conn != nil {
				relay.dropConnection(conn)
			}
			result <- err
		}()
		waitForInFlightPool(t, relay)
		relay.SetRound(2, true, "round-2", "account-b")
		if err := <-result; err == nil {
			t.Fatal("old-round connection was registered")
		}
		waitForInFlightPoolCount(t, relay, 0)
		if idle := idlePoolCount(relay); idle != 0 {
			t.Fatalf("old-round warm connections remained in pool: %d", idle)
		}
		if got := socksRoundTrip(t, relay.Addr().String(), net.JoinHostPort("echo.test", "443"), "new\n"); got != "new!!new\n" {
			t.Fatalf("new-round request = %q", got)
		}
		foundNewUser := false
		for len(fake.users) > 0 {
			if <-fake.users == "base-user.account-b" {
				foundNewUser = true
			}
		}
		if !foundNewUser {
			t.Fatal("new round did not authenticate with the new username suffix")
		}
	})

	t.Run("strict lease expiry", func(t *testing.T) {
		echoAddr := startEcho(t)
		fake := startFakeSOCKS(t, echoAddr, fakeSOCKSOptions{stepDelay: 150 * time.Millisecond})
		relay := startTestRelayWithConfig(t, fake, Config{DialTimeout: 3 * time.Second, WarmPoolSize: 1})
		if err := relay.EnableStrictLease(120 * time.Millisecond); err != nil {
			t.Fatal(err)
		}
		relay.mu.Lock()
		version := relay.stateVersion
		relay.mu.Unlock()
		result := make(chan error, 1)
		go func() {
			conn, err := relay.connectTarget("echo.test:443", version)
			if conn != nil {
				relay.dropConnection(conn)
			}
			result <- err
		}()
		waitForInFlightPool(t, relay)
		select {
		case <-relay.LeaseExpired():
		case <-time.After(time.Second):
			t.Fatal("strict lease did not expire")
		}
		if err := <-result; err == nil {
			t.Fatal("expired-lease connection was registered")
		}
		waitForInFlightPoolCount(t, relay, 0)
		if idle := idlePoolCount(relay); idle != 0 {
			t.Fatalf("expired-lease warm connections remained in pool: %d", idle)
		}
		if err := relay.RenewLease(time.Second); err != nil {
			t.Fatal(err)
		}
	})
}

func TestClientDeadlineCoversUpstreamDialBudget(t *testing.T) {
	echoAddr := startPrefixedTCPEcho(t, "time:")
	proxy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		time.Sleep(250 * time.Millisecond)
		if request.Host == "example.com:443" {
			response.WriteHeader(http.StatusOK)
			return
		}
		upstream, err := net.Dial("tcp", request.Host)
		if err != nil {
			http.Error(response, "target unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		client, buffered, err := response.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(buffered, "HTTP/1.1 200 Connection established\r\n\r\n")
		_ = buffered.Flush()
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, buffered)
			close(done)
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		_ = upstream.Close()
		<-done
	}))
	defer proxy.Close()
	relay, err := New(Config{Mode: ModeHTTP, UpstreamAddr: strings.TrimPrefix(proxy.URL, "http://"), DialTimeout: 400 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	relay.SetRound(1, true, "slow-upstream", "")
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	started := time.Now()
	if got := socksRoundTrip(t, relay.Addr().String(), echoAddr, "reply\n"); got != "time:reply\n" {
		t.Fatalf("slow-upstream response = %q", got)
	}
	if time.Since(started) < 250*time.Millisecond {
		t.Fatal("test proxy did not delay the upstream CONNECT")
	}
}

func TestConfigDefaultsAndWarmPoolDisable(t *testing.T) {
	relay, err := New(Config{Mode: ModeDirect})
	if err != nil {
		t.Fatal(err)
	}
	if relay.cfg.DialTimeout != 10*time.Second || relay.cfg.WarmPoolSize != 3 || relay.cfg.DisableWarmPool {
		t.Fatalf("default relay config = %#v", relay.cfg)
	}
	configured, err := New(Config{Mode: ModeDirect, DialTimeout: 350 * time.Millisecond, WarmPoolSize: -1, DisableWarmPool: true})
	if err != nil {
		t.Fatal(err)
	}
	if configured.cfg.DialTimeout != 350*time.Millisecond || configured.cfg.WarmPoolSize != 3 || !configured.cfg.DisableWarmPool {
		t.Fatalf("explicit relay config = %#v", configured.cfg)
	}
}

func waitForIdlePool(t *testing.T, relay *Relay, size int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if idlePoolCount(relay) >= size {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("warm pool did not reach %d idle connections; got %d", size, idlePoolCount(relay))
}

func waitForInFlightPool(t *testing.T, relay *Relay) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		relay.transport.(*pooledProxyTransport).poolMu.Lock()
		inFlight := relay.transport.(*pooledProxyTransport).inFlight
		relay.transport.(*pooledProxyTransport).poolMu.Unlock()
		if inFlight > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("warm refill did not enter flight")
}

func waitForInFlightPoolCount(t *testing.T, relay *Relay, count int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		relay.transport.(*pooledProxyTransport).poolMu.Lock()
		inFlight := relay.transport.(*pooledProxyTransport).inFlight
		relay.transport.(*pooledProxyTransport).poolMu.Unlock()
		if inFlight == count {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("warm refill count did not reach %d", count)
}

func idlePoolCount(relay *Relay) int {
	transport := relay.transport.(*pooledProxyTransport)
	transport.poolMu.Lock()
	defer transport.poolMu.Unlock()
	return len(transport.idle)
}

func TestSetRoundClosesExistingTunnel(t *testing.T) {
	echoAddr := startEcho(t)
	fake := startFakeSOCKS(t, echoAddr)
	relay := startTestRelay(t, fake)
	_, portText, _ := net.SplitHostPort(echoAddr)
	port, _ := strconv.Atoi(portText)
	conn, err := net.Dial("tcp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte{5, 1, 0})
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		t.Fatal(err)
	}
	writeDomainRequest(t, conn, port)
	conn.Write([]byte("open"))
	echoed := make([]byte, 4)
	if _, err := io.ReadFull(conn, echoed); err != nil || string(echoed) != "open" {
		t.Fatalf("tunnel was not established: %q %v", echoed, err)
	}
	relay.SetRound(2, true, "round-2", "account-b")
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var probe [1]byte
	if _, err := conn.Read(probe[:]); err == nil {
		t.Fatal("old tunnel remained open after round switch")
	}
}

func TestLoopbackUnixBypassRoutesOnlyMatchingTargets(t *testing.T) {
	for _, mode := range []Mode{ModeDirect, ModeSOCKS5} {
		t.Run(string(mode), func(t *testing.T) {
			probeSocket := startPrefixedUnixEcho(t, "unix:")
			matchedTarget := startPrefixedTCPEcho(t, "tcp::")
			unmatchedTarget := startPrefixedTCPEcho(t, "tcp::")
			config := Config{ListenAddr: "127.0.0.1:0", Mode: mode}
			if mode == ModeSOCKS5 {
				config.UpstreamAddr = startPassThroughSOCKS(t).String()
			}
			relay, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			relay.SetRound(1, true, "round", "")
			relay.SetLoopbackUnixBypassResolver(func(target string) string {
				if target == matchedTarget {
					return probeSocket
				}
				return ""
			})
			if err := relay.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = relay.Close() })
			if got := socksRoundTrip(t, relay.Addr().String(), matchedTarget, "matched\n"); got != "unix:matched\n" {
				t.Fatalf("matched loopback target response = %q", got)
			}
			if got := socksRoundTrip(t, relay.Addr().String(), unmatchedTarget, "unmatched\n"); got != "tcp::unmatched\n" {
				t.Fatalf("unmatched loopback target response = %q", got)
			}
		})
	}
}

func startPrefixedUnixEcho(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "probe.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go acceptPrefixedEcho(listener, prefix)
	return path
}

func startPrefixedTCPEcho(t *testing.T, prefix string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go acceptPrefixedEcho(listener, prefix)
	return listener.Addr().String()
}

func acceptPrefixedEcho(listener net.Listener, prefix string) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			reader := bufio.NewReader(connection)
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if _, err := io.WriteString(connection, prefix+line); err != nil {
					return
				}
			}
		}()
	}
}

func startPassThroughSOCKS(t *testing.T) net.Addr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go handlePassThroughSOCKS(connection)
		}
	}()
	return listener.Addr()
}

func handlePassThroughSOCKS(connection net.Conn) {
	defer connection.Close()
	var greeting [2]byte
	if _, err := io.ReadFull(connection, greeting[:]); err != nil {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(connection, methods); err != nil {
		return
	}
	if _, err := connection.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [4]byte
	if _, err := io.ReadFull(connection, request[:]); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	host := ""
	switch request[3] {
	case 1:
		var address [4]byte
		if _, err := io.ReadFull(connection, address[:]); err != nil {
			return
		}
		host = net.IP(address[:]).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			return
		}
		address := make([]byte, length[0])
		if _, err := io.ReadFull(connection, address); err != nil {
			return
		}
		host = string(address)
	case 4:
		var address [16]byte
		if _, err := io.ReadFull(connection, address[:]); err != nil {
			return
		}
		host = net.IP(address[:]).String()
	default:
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(connection, portBytes[:]); err != nil {
		return
	}
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBytes[:])))))
	if err != nil {
		_, _ = connection.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	if _, err := connection.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	finished := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, connection); finished <- struct{}{} }()
	go func() { _, _ = io.Copy(connection, target); finished <- struct{}{} }()
	<-finished
}

func socksRoundTrip(t *testing.T, relayAddr, targetAddr, payload string) string {
	t.Helper()
	connection, err := net.Dial("tcp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(connection, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("relay SOCKS greeting = %v, %v", greeting, err)
	}
	host, portText, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	request, err := buildSocksConnectRequest(host, port)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write(request); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("relay SOCKS CONNECT = %v, %v", reply, err)
	}
	if _, err := io.WriteString(connection, payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload)+len("unix:"))
	if _, err := io.ReadFull(connection, response); err != nil {
		t.Fatal(err)
	}
	return string(response)
}

func TestStrictLeaseExpiresClosesAndRenewRestoresRelay(t *testing.T) {
	echoAddr := startEcho(t)
	fake := startFakeSOCKS(t, echoAddr)
	relay := startTestRelay(t, fake)
	if err := relay.EnableStrictLease(300 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	_, portText, _ := net.SplitHostPort(echoAddr)
	port, _ := strconv.Atoi(portText)
	conn, err := net.Dial("tcp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte{5, 1, 0})
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		t.Fatal(err)
	}
	writeDomainRequest(t, conn, port)
	conn.Write([]byte("lease"))
	echoed := make([]byte, 5)
	if _, err := io.ReadFull(conn, echoed); err != nil || string(echoed) != "lease" {
		t.Fatalf("tunnel was not established: %q %v", echoed, err)
	}
	started := time.Now()
	conn.SetReadDeadline(started.Add(950 * time.Millisecond))
	var probe [1]byte
	if _, err := conn.Read(probe[:]); err == nil || time.Since(started) >= time.Second {
		t.Fatalf("expired lease did not promptly close tunnel: %v", err)
	}
	conn.Close()
	blocked, err := net.Dial("tcp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	blocked.SetDeadline(time.Now().Add(250 * time.Millisecond))
	blocked.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(blocked, greeting[:]); err == nil {
		t.Fatal("expired lease accepted a new SOCKS connection")
	}
	blocked.Close()
	if err := relay.RenewLease(time.Second); err != nil {
		t.Fatal(err)
	}
	restored, err := net.Dial("tcp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	restored.SetDeadline(time.Now().Add(time.Second))
	if _, err := restored.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(restored, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("renewed lease did not restore relay: %v %v", greeting, err)
	}
}

type countingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return conn, err
}

func startH2ConnectProxy(t *testing.T, rejectStatus int, resinError string) (*httptest.Server, *countingListener, chan string, chan string) {
	t.Helper()
	auths := make(chan string, 32)
	targets := make(chan string, 32)
	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	counted := &countingListener{Listener: rawListener}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodConnect || request.ProtoMajor != 2 {
			http.Error(response, "expected HTTP/2 CONNECT", http.StatusBadRequest)
			return
		}
		targets <- request.Host
		auths <- request.Header.Get("Proxy-Authorization")
		if rejectStatus != 0 {
			if resinError != "" {
				response.Header().Set("X-Resin-Error", resinError)
			}
			response.WriteHeader(rejectStatus)
			return
		}
		if request.Host == "example.com:443" {
			response.WriteHeader(http.StatusOK)
			return
		}
		upstream, err := net.Dial("tcp", request.Host)
		if err != nil {
			http.Error(response, "dial target failed", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		response.WriteHeader(http.StatusOK)
		controller := http.NewResponseController(response)
		_ = controller.Flush()
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, request.Body)
			_ = upstream.Close()
			close(done)
		}()
		buf := make([]byte, 4096)
		for {
			n, readErr := upstream.Read(buf)
			if n > 0 {
				if _, writeErr := response.Write(buf[:n]); writeErr != nil {
					break
				}
				_ = controller.Flush()
			}
			if readErr != nil {
				break
			}
		}
		_ = request.Body.Close()
		<-done
	}))
	server.Listener = counted
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(func() { server.Close() })
	return server, counted, targets, auths
}

func TestHTTPSRelayAutoNegotiatesHTTP2MultiplexingAndLifecycle(t *testing.T) {
	echoA := startPrefixedTCPEcho(t, "aa:::")
	echoB := startPrefixedTCPEcho(t, "bb:::")
	proxy, counted, targets, auths := startH2ConnectProxy(t, 0, "")
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	relay, err := New(Config{
		Mode: ModeHTTPS, UpstreamAddr: strings.TrimPrefix(proxy.URL, "https://"),
		Username: "resin", Password: "secret", UsernameSuffixMode: "dot", CAPEM: caPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	relay.SetRound(1, true, "r1", "acct-a")
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	if got := <-targets; got != "example.com:443" {
		t.Fatalf("H2 probe target = %q", got)
	}
	expectedAuthA := "Basic " + base64.StdEncoding.EncodeToString([]byte("resin.acct-a:secret"))
	if got := <-auths; got != expectedAuthA {
		t.Fatalf("H2 probe auth = %q, want %q", got, expectedAuthA)
	}
	transport := relay.transport.(*pooledProxyTransport)
	if transport.protoMode() != protoH2 {
		t.Fatalf("negotiated mode = %d, want protoH2", transport.protoMode())
	}
	acceptsAfterStart := counted.accepts.Load()

	if got := socksRoundTrip(t, relay.Addr().String(), echoA, "pingA\n"); got != "aa:::pingA\n" {
		t.Fatalf("H2 target A response = %q", got)
	}
	if got := socksRoundTrip(t, relay.Addr().String(), echoB, "pingB\n"); got != "bb:::pingB\n" {
		t.Fatalf("H2 target B response = %q", got)
	}
	if got := counted.accepts.Load(); got != acceptsAfterStart {
		t.Fatalf("H2 multiplexing opened extra TCP connections: before=%d after=%d", acceptsAfterStart, got)
	}
	if idle := idlePoolCount(relay); idle != 0 {
		t.Fatalf("H2 mode should not populate HTTP/1.1 warm pool: idle=%d", idle)
	}
	if got := <-targets; got != echoA {
		t.Fatalf("first target = %q", got)
	}
	if got := <-targets; got != echoB {
		t.Fatalf("second target = %q", got)
	}
	<-auths
	<-auths

	liveConn := openSOCKSTunnel(t, relay.Addr().String(), echoA)
	defer liveConn.Close()
	if _, err := io.WriteString(liveConn, "live\n"); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len("aa:::live\n"))
	if _, err := io.ReadFull(liveConn, reply); err != nil || string(reply) != "aa:::live\n" {
		t.Fatalf("live H2 stream echo = %q, %v", reply, err)
	}
	<-targets
	<-auths

	relay.SetRound(2, true, "r2", "acct-b")
	_ = liveConn.SetReadDeadline(time.Now().Add(time.Second))
	var probe [1]byte
	if _, err := liveConn.Read(probe[:]); err == nil {
		t.Fatal("active H2 tunnel remained open after SetRound")
	}
	if got := socksRoundTrip(t, relay.Addr().String(), echoB, "next\n"); got != "bb:::next\n" {
		t.Fatalf("post-round H2 response = %q", got)
	}
	expectedAuthB := "Basic " + base64.StdEncoding.EncodeToString([]byte("resin.acct-b:secret"))
	if got := <-auths; got != expectedAuthB {
		t.Fatalf("post-round H2 auth = %q, want %q", got, expectedAuthB)
	}

	if err := relay.EnableStrictLease(250 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	leaseConn := openSOCKSTunnel(t, relay.Addr().String(), echoA)
	defer leaseConn.Close()
	_ = leaseConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := leaseConn.Read(probe[:]); err == nil {
		t.Fatal("active H2 tunnel remained open after strict_lease expiry")
	}
	transport.h2.mu.Lock()
	remaining := len(transport.h2.conns)
	transport.h2.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("underlying H2 connections remained after lease expiry: %d", remaining)
	}

	rejectedProxy, _, rejectedTargets, _ := startH2ConnectProxy(t, http.StatusForbidden, "QUOTA_EXCEEDED")
	rejectedCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rejectedProxy.Certificate().Raw}))
	rejectedRelay, err := New(Config{
		Mode: ModeHTTPS, UpstreamAddr: strings.TrimPrefix(rejectedProxy.URL, "https://"), CAPEM: rejectedCA,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rejectedRelay.Close()
	err = rejectedRelay.ProbeUpstream(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "X-Resin-Error: QUOTA_EXCEEDED") {
		t.Fatalf("H2 rejection error = %v", err)
	}
	if len(rejectedTargets) != 1 {
		t.Fatalf("H2 rejection retried unexpectedly: attempts=%d", len(rejectedTargets))
	}
}

func openSOCKSTunnel(t *testing.T, relayAddr, targetAddr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		conn.Close()
		t.Fatalf("SOCKS greeting = %v, %v", greeting, err)
	}
	host, portText, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portText)
	request, err := buildSocksConnectRequest(host, port)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if _, err := conn.Write(request); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 {
		conn.Close()
		t.Fatalf("SOCKS CONNECT = %v, %v", reply, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}
