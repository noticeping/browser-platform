package localrelay

import (
	"bufio"
	"context"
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
	listener net.Listener
	target   string
	users    chan string
	requests chan string
	wg       sync.WaitGroup
}

func startFakeSOCKS(t *testing.T, target string) *fakeSOCKS {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeSOCKS{listener: listener, target: target, users: make(chan string, 16), requests: make(chan string, 16)}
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
	fake.users <- string(username)
	if string(password) != "upstream-secret" {
		conn.Write([]byte{1, 1})
		return
	}
	if _, err := conn.Write([]byte{1, 0}); err != nil {
		return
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
	fake.requests <- host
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
	relay, err := New(Config{
		Mode: ModeSOCKS5, UpstreamAddr: fake.listener.Addr().String(), Username: "base-user",
		Password: "upstream-secret", UsernameSuffixMode: "dot",
	})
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
