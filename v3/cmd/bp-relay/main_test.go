package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/localrelay"
)

func TestRelayConfigAndControlStateSync(t *testing.T) {
	controlDir := t.TempDir()
	config, err := loadRelayConfig(controlDir, "127.0.0.1:0")
	if err != nil || config.Mode != "direct" || config.ListenAddr != "127.0.0.1:0" {
		t.Fatalf("default relay config = %#v, %v", config, err)
	}
	encoded, err := json.Marshal(struct {
		Mode string `json:"mode"`
	}{Mode: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(controlDir, "relay-config.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err = loadRelayConfig(controlDir, "127.0.0.1:0")
	if err != nil || config.Mode != "direct" {
		t.Fatalf("loaded relay config = %#v, %v", config, err)
	}
	if err := os.WriteFile(filepath.Join(controlDir, "resin-state.json"), []byte(`{"sequence":3,"active":true,"round_id":"round-a","account_key":"account-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		connection, err := target.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = io.Copy(connection, connection)
	}()
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddress := listen.Addr().String()
	listen.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runRelay(ctx, listenAddress, controlDir, "") }()
	connection := waitRelay(t, listenAddress)
	defer connection.Close()
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(connection, response); err != nil || response[0] != 5 || response[1] != 0 {
		t.Fatalf("SOCKS greeting = %v, %v", response, err)
	}
	_, portText, err := net.SplitHostPort(target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := connection.Write(request); err != nil {
		t.Fatal(err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(connection, connectReply); err != nil || connectReply[1] != 0 {
		t.Fatalf("SOCKS connect reply = %v, %v", connectReply, err)
	}
	if _, err := connection.Write([]byte("round-sync")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("round-sync"))
	if _, err := io.ReadFull(connection, echo); err != nil || string(echo) != "round-sync" {
		t.Fatalf("relay echo = %q, %v", echo, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not stop after context cancellation")
	}
}

func TestRelayControlProbeSocketRoutesSOCKSConnectAndStopsAfterAddressRemoval(t *testing.T) {
	dir, err := os.MkdirTemp("", "bp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	controlDir := filepath.Join(dir, "control")
	if err := os.MkdirAll(controlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	probeSocket := filepath.Join(controlDir, "fp5-probe.sock")
	probeListener, err := net.Listen("unix", probeSocket)
	if err != nil {
		t.Fatal(err)
	}
	probeServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "unix-probe:"+r.URL.Path)
	})}
	go func() { _ = probeServer.Serve(probeListener) }()
	t.Cleanup(func() { _ = probeServer.Close() })
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targetAddress := targetListener.Addr().String()
	directServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tcp-direct:"+r.URL.Path)
	})}
	go func() { _ = directServer.Serve(targetListener) }()
	t.Cleanup(func() { _ = directServer.Close() })
	if err := os.WriteFile(filepath.Join(controlDir, "fp5-probe.addr"), []byte(targetAddress), 0o600); err != nil {
		t.Fatal(err)
	}
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddress := listen.Addr().String()
	listen.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runRelay(ctx, listenAddress, controlDir, "") }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("stop probe relay: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("probe relay did not stop")
		}
	})

	ready := waitRelay(t, listenAddress)
	ready.Close()
	connection := connectSOCKSTarget(t, listenAddress, targetAddress)
	if _, err := io.WriteString(connection, "GET /probe HTTP/1.1\r\nHost: fp5-probe\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(connection)
	connection.Close()
	if err != nil || !strings.Contains(string(response), "unix-probe:/probe") {
		t.Fatalf("probe socket HTTP response = %q, %v", response, err)
	}
	if err := os.Remove(filepath.Join(controlDir, "fp5-probe.addr")); err != nil {
		t.Fatal(err)
	}
	directConn := connectSOCKSTarget(t, listenAddress, targetAddress)
	if _, err := io.WriteString(directConn, "GET /probe HTTP/1.1\r\nHost: fp5-probe\r\nConnection: close\r\n\r\n"); err != nil {
		directConn.Close()
		t.Fatal(err)
	}
	directResponse, err := io.ReadAll(directConn)
	directConn.Close()
	if err != nil || !strings.Contains(string(directResponse), "tcp-direct:/probe") {
		t.Fatalf("post-removal HTTP response = %q, %v", directResponse, err)
	}
}

func connectSOCKSTarget(t *testing.T, relayAddress, targetAddress string) net.Conn {
	t.Helper()
	connection, err := connectSOCKSTargetResult(relayAddress, targetAddress)
	if err != nil {
		t.Fatal(err)
	}
	return connection
}

func connectSOCKSTargetResult(relayAddress, targetAddress string) (net.Conn, error) {
	connection, err := net.DialTimeout("tcp", relayAddress, time.Second)
	if err != nil {
		return nil, err
	}
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		connection.Close()
		return nil, err
	}
	var greeting [2]byte
	if _, err := io.ReadFull(connection, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		connection.Close()
		return nil, errors.New("SOCKS greeting failed")
	}
	host, portText, err := net.SplitHostPort(targetAddress)
	if err != nil {
		connection.Close()
		return nil, err
	}
	address := net.ParseIP(host).To4()
	port, err := strconv.Atoi(portText)
	if err != nil || address == nil {
		connection.Close()
		return nil, errors.New("test target must be an IPv4 address")
	}
	request := []byte{5, 1, 0, 1}
	request = append(request, address...)
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	if _, err := connection.Write(request); err != nil {
		connection.Close()
		return nil, err
	}
	var reply [10]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil {
		connection.Close()
		return nil, err
	}
	if reply[1] != 0 {
		connection.Close()
		return nil, errors.New("SOCKS CONNECT was rejected")
	}
	_ = connection.SetDeadline(time.Time{})
	return connection, nil
}

func TestRelayDefaultsActiveWhenResinStateOmitsActiveAndBlocksExplicitFalse(t *testing.T) {
	controlDir := t.TempDir()
	resinPath := filepath.Join(controlDir, "resin-state.json")
	if err := os.WriteFile(resinPath, []byte(`{"round_id":"","account_key":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	relay, err := localrelay.New(localrelay.Config{ListenAddr: "127.0.0.1:0", Mode: localrelay.ModeDirect})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	state := relaySyncState{}
	if expired, err := syncRelayFiles(relay, controlDir, "", &state); err != nil || expired {
		t.Fatalf("default resin sync = %v, %v", expired, err)
	}
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		connection, err := target.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = io.Copy(connection, connection)
	}()

	connection := waitRelay(t, relay.Addr().String())
	defer connection.Close()
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(connection, response); err != nil || response[0] != 5 || response[1] != 0 {
		t.Fatalf("SOCKS greeting = %v, %v", response, err)
	}
	targetHost, targetPort, err := net.SplitHostPort(target.Addr().String())
	if err != nil || targetHost != "127.0.0.1" {
		t.Fatalf("target address = %q, %v", target.Addr(), err)
	}
	port, err := net.LookupPort("tcp", targetPort)
	if err != nil {
		t.Fatal(err)
	}
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := connection.Write(request); err != nil {
		t.Fatal(err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(connection, connectReply); err != nil || connectReply[1] != 0 {
		t.Fatalf("SOCKS connect reply = %v, %v", connectReply, err)
	}
	if _, err := connection.Write([]byte("resin-default")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("resin-default"))
	if _, err := io.ReadFull(connection, echo); err != nil || string(echo) != "resin-default" {
		t.Fatalf("relay echo = %q, %v", echo, err)
	}
	connection.Close()

	if err := os.WriteFile(resinPath, []byte(`{"sequence":2,"active":false,"round_id":"","account_key":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if expired, err := syncRelayFiles(relay, controlDir, "", &state); err != nil || expired {
		t.Fatalf("inactive resin sync = %v, %v", expired, err)
	}
	denied := waitRelay(t, relay.Addr().String())
	defer denied.Close()
	denied.SetDeadline(time.Now().Add(time.Second))
	if _, err := denied.Write([]byte{5, 1, 0}); err == nil {
		response := make([]byte, 2)
		_, err := io.ReadFull(denied, response)
		if err == nil {
			t.Fatalf("inactive relay accepted SOCKS greeting %v", response)
		}
		if networkError, ok := err.(net.Error); ok && networkError.Timeout() {
			t.Fatalf("inactive relay left SOCKS connection open: %v", err)
		}
	}
}

func TestRelayExpiredInitialLeaseClosesListener(t *testing.T) {
	controlDir := t.TempDir()
	err := runRelay(context.Background(), "127.0.0.1:0", controlDir, time.Now().Add(-time.Second).Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayLeaseFileTakesPriorityAndRenews(t *testing.T) {
	controlDir := t.TempDir()
	relay, err := localrelay.New(localrelay.Config{ListenAddr: "127.0.0.1:0", Mode: localrelay.ModeDirect})
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	initialDeadline := time.Now().Add(300 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(controlDir, "lease-deadline"), []byte(initialDeadline.Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
	state := relaySyncState{}
	if expired, err := syncRelayFiles(relay, controlDir, time.Now().Add(-time.Second).Format(time.RFC3339Nano), &state); err != nil || expired {
		t.Fatalf("initial lease sync = %v, %v", expired, err)
	}
	if !state.leaseEnabled || !state.deadline.Equal(initialDeadline) {
		t.Fatalf("initial lease state = %#v", state)
	}
	renewedDeadline := time.Now().Add(900 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(controlDir, "lease-deadline"), []byte(renewedDeadline.Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
	if expired, err := syncRelayFiles(relay, controlDir, "", &state); err != nil || expired {
		t.Fatalf("renewed lease sync = %v, %v", expired, err)
	}
	time.Sleep(350 * time.Millisecond)
	select {
	case <-relay.LeaseExpired():
		t.Fatal("relay lease expired before its renewed deadline")
	default:
	}
	select {
	case <-relay.LeaseExpired():
	case <-time.After(time.Until(renewedDeadline) + time.Second):
		t.Fatal("relay did not expire at the renewed deadline")
	}
}

func waitRelay(t *testing.T, address string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		connection, err := net.DialTimeout("tcp", address, 50*time.Millisecond)
		if err == nil {
			return connection
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("relay did not listen at %s", address)
	return nil
}
