package nodeweb

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/localrelay"
)

func TestProxyJumpHTTP2ConnectStealthSuffixAndRevocation(t *testing.T) {
	node := startTestNode(t)
	tunnel := node.internalTunnelHandler()

	// Real echo target server behind a real upstream HTTP CONNECT proxy.
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetListener.Close()
	go func() {
		for {
			conn, acceptErr := targetListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	var authMu sync.Mutex
	var seenUpstreamUsers []string
	upstreamProxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamProxyListener.Close()
	go func() {
		for {
			conn, acceptErr := upstreamProxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				reader := bufio.NewReader(client)
				req, readErr := http.ReadRequest(reader)
				if readErr != nil || req.Method != http.MethodConnect {
					return
				}
				user, pass, ok := parseBasicProxyAuth(req.Header.Get("Proxy-Authorization"))
				if !ok || pass != "upstream-pass" {
					_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				authMu.Lock()
				seenUpstreamUsers = append(seenUpstreamUsers, user)
				authMu.Unlock()
				targetConn, dialErr := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if dialErr != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer targetConn.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(targetConn, reader)
				}()
				_, _ = io.Copy(client, targetConn)
				_ = targetConn.Close()
				_ = client.Close()
				<-done
			}(conn)
		}
	}()

	// Plaintext HTTP server MUST always return 404 for CONNECT (stealth).
	plainServer := httptest.NewServer(node)
	defer plainServer.Close()

	// Real HTTPS + HTTP/2 server serving nodeweb.Server (just like --tls-listen).
	tlsServer := httptest.NewUnstartedServer(node)
	tlsServer.EnableHTTP2 = true
	tlsServer.StartTLS()
	defer tlsServer.Close()

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw}))

	sendRawConnect := func(address string, useTLS bool, authHeader string) int {
		t.Helper()
		var conn net.Conn
		var dialErr error
		if useTLS {
			conn, dialErr = tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		}
		if !useTLS {
			conn, dialErr = net.Dial("tcp", address)
		}
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer conn.Close()
		authLine := ""
		if authHeader != "" {
			authLine = "Proxy-Authorization: " + authHeader + "\r\n"
		}
		_, writeErr := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", targetListener.Addr().String(), targetListener.Addr().String(), authLine)
		if writeErr != nil {
			t.Fatal(writeErr)
		}
		resp, readErr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if readErr != nil {
			t.Fatal(readErr)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	plainAddr := strings.TrimPrefix(plainServer.URL, "http://")
	tlsAddr := strings.TrimPrefix(tlsServer.URL, "https://")
	if code := sendRawConnect(plainAddr, false, "Basic "+base64.StdEncoding.EncodeToString([]byte("jp0123456789:0123456789abcdef"))); code != http.StatusNotFound {
		t.Fatalf("plaintext CONNECT returned %d, want 404", code)
	}
	if code := sendRawConnect(tlsAddr, true, "Basic "+base64.StdEncoding.EncodeToString([]byte("jp0123456789:0123456789abcdef"))); code != http.StatusNotFound {
		t.Fatalf("disabled TLS CONNECT returned %d, want 404", code)
	}

	// Enable proxy jump via internal mTLS control endpoint.
	enableRec := httptest.NewRecorder()
	tunnel.ServeHTTP(enableRec, httptest.NewRequest(http.MethodPost, "/_center/jump/config", strings.NewReader(`{"allow_proxy_jump":true}`)))
	if enableRec.Code != http.StatusNoContent {
		t.Fatalf("enable jump config = %d %s", enableRec.Code, enableRec.Body.String())
	}
	if code := sendRawConnect(tlsAddr, true, ""); code != http.StatusNotFound {
		t.Fatalf("unauthenticated enabled TLS CONNECT returned %d, want 404", code)
	}
	if code := sendRawConnect(tlsAddr, true, "Basic "+base64.StdEncoding.EncodeToString([]byte("jp0123456789:wrong-secret-value"))); code != http.StatusProxyAuthRequired {
		t.Fatalf("bad secret TLS CONNECT returned %d, want 407", code)
	}

	// Upsert a grant pointing to our real upstream HTTP proxy with Resin "dot" suffix mode.
	upHost, upPortText, err := net.SplitHostPort(upstreamProxyListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var upPort int
	fmt.Sscanf(upPortText, "%d", &upPort)
	grantReq := jumpGrantRequest{
		GrantID:   "jp1122334455667788",
		Secret:    "super-secret-jump-token-1234",
		BrowserID: "br-slow-1",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
		Upstream: jumpUpstreamSpec{
			Protocol:           "http",
			Host:               upHost,
			Port:               upPort,
			Username:           "resinbase",
			Password:           "upstream-pass",
			UsernameSuffixMode: "dot",
		},
	}
	grantJSON, _ := json.Marshal(grantReq)
	grantRec := httptest.NewRecorder()
	tunnel.ServeHTTP(grantRec, httptest.NewRequest(http.MethodPut, "/_center/jump/grants", strings.NewReader(string(grantJSON))))
	if grantRec.Code != http.StatusNoContent {
		t.Fatalf("upsert jump grant = %d %s", grantRec.Code, grantRec.Body.String())
	}

	// Connect through the jump node using real localrelay.NewUpstreamDialer (ModeHTTPS -> HTTP/2 CONNECT!).
	dialer, err := localrelay.NewUpstreamDialer(localrelay.Config{
		Mode:               localrelay.ModeHTTPS,
		UpstreamAddr:       tlsAddr,
		Username:           grantReq.GrantID,
		Password:           grantReq.Secret,
		UsernameSuffixMode: "dot",
		CAPEM:              certPEM,
		DialTimeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	// Run 4 concurrent streams over HTTP/2 CONNECT with Resin account suffix.
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, dialErr := dialer.Connect(ctx, targetListener.Addr().String(), fmt.Sprintf("acct%d", idx))
			if dialErr != nil {
				errCh <- dialErr
				return
			}
			defer conn.Close()
			payload := fmt.Sprintf("hello-jump-stream-%d", idx)
			if _, wErr := io.WriteString(conn, payload); wErr != nil {
				errCh <- wErr
				return
			}
			buf := make([]byte, len(payload))
			if _, rErr := io.ReadFull(conn, buf); rErr != nil {
				errCh <- rErr
				return
			}
			if string(buf) != payload {
				errCh <- fmt.Errorf("echo mismatch: got %q want %q", string(buf), payload)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for streamErr := range errCh {
		t.Fatal(streamErr)
	}

	authMu.Lock()
	usersCopy := append([]string(nil), seenUpstreamUsers...)
	authMu.Unlock()
	if len(usersCopy) < 4 {
		t.Fatalf("expected 4 upstream proxy connects, got %v", usersCopy)
	}
	for _, u := range usersCopy {
		if !strings.HasPrefix(u, "resinbase.acct") {
			t.Fatalf("resin suffix was not forwarded to upstream proxy: %q", u)
		}
	}

	// Open a long-lived stream, renew the grant idempotently, verify it stays alive, then revoke and verify instant teardown.
	liveConn, err := dialer.Connect(context.Background(), targetListener.Addr().String(), "keepalive")
	if err != nil {
		t.Fatal(err)
	}
	defer liveConn.Close()
	grantReq.ExpiresAt = time.Now().Add(2 * time.Hour).Unix()
	renewJSON, _ := json.Marshal(grantReq)
	renewRec := httptest.NewRecorder()
	tunnel.ServeHTTP(renewRec, httptest.NewRequest(http.MethodPut, "/_center/jump/grants", strings.NewReader(string(renewJSON))))
	if renewRec.Code != http.StatusNoContent {
		t.Fatalf("renew jump grant = %d", renewRec.Code)
	}
	if _, err := io.WriteString(liveConn, "still-alive"); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len("still-alive"))
	if _, err := io.ReadFull(liveConn, reply); err != nil || string(reply) != "still-alive" {
		t.Fatalf("renewed stream failed: %q %v", reply, err)
	}

	revokeRec := httptest.NewRecorder()
	tunnel.ServeHTTP(revokeRec, httptest.NewRequest(http.MethodDelete, "/_center/jump/grants/"+grantReq.GrantID, nil))
	if revokeRec.Code != http.StatusNoContent {
		t.Fatalf("revoke jump grant = %d", revokeRec.Code)
	}
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rErr := liveConn.Read(buf)
		readDone <- rErr
	}()
	select {
	case rErr := <-readDone:
		if rErr == nil {
			t.Fatal("revoked jump stream stayed open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revoked jump stream did not terminate promptly")
	}

	// Verify /_center/probe-tcp works on open and closed ports.
	probeOpen := httptest.NewRecorder()
	tunnel.ServeHTTP(probeOpen, httptest.NewRequest(http.MethodPost, "/_center/probe-tcp",
		strings.NewReader(`{"address":"`+targetListener.Addr().String()+`"}`)))
	if probeOpen.Code != http.StatusOK {
		t.Fatalf("probe-tcp open = %d %s", probeOpen.Code, probeOpen.Body.String())
	}
	var probeResult struct {
		OK     bool   `json:"ok"`
		DialMs int64  `json:"dial_ms"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(probeOpen.Body.Bytes(), &probeResult); err != nil || !probeResult.OK || probeResult.DialMs < 1 {
		t.Fatalf("probe-tcp open result = %+v %v", probeResult, err)
	}
	probeBad := httptest.NewRecorder()
	tunnel.ServeHTTP(probeBad, httptest.NewRequest(http.MethodPost, "/_center/probe-tcp", strings.NewReader(`{"address":"not-a-hostport"}`)))
	if probeBad.Code != http.StatusBadRequest {
		t.Fatalf("probe-tcp bad address = %d", probeBad.Code)
	}
}
