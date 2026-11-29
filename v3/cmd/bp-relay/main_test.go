package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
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
