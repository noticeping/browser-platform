package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"browser-platform/v3/internal/localrelay"
)

func main() {
	listenDefault := os.Getenv("BP_RELAY_LISTEN")
	if listenDefault == "" {
		listenDefault = "0.0.0.0:1080"
	}
	listen := flag.String("listen", listenDefault, "relay listen address")
	controlDir := flag.String("control-dir", "/run/bp-control", "relay control directory")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runRelay(ctx, *listen, *controlDir, os.Getenv("BP_STRICT_LEASE_DEADLINE")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func loadRelayConfig(controlDir, listen string) (localrelay.Config, error) {
	config := localrelay.Config{Mode: localrelay.ModeDirect}
	encoded, err := os.ReadFile(filepath.Join(controlDir, "relay-config.json"))
	if err == nil {
		if err := json.Unmarshal(encoded, &config); err != nil {
			return localrelay.Config{}, err
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return localrelay.Config{}, err
	}
	config.ListenAddr = listen
	return config, nil
}

func runRelay(ctx context.Context, listen, controlDir, initialDeadline string) error {
	config, err := loadRelayConfig(controlDir, listen)
	if err != nil {
		return err
	}
	relay, err := localrelay.New(config)
	if err != nil {
		return err
	}
	relay.SetLoopbackUnixBypassResolver(controlProbeSocket(controlDir))
	state := relaySyncState{}
	if expired, err := syncRelayFiles(relay, controlDir, initialDeadline, &state); err != nil || expired {
		return err
	}
	if err := relay.Start(); err != nil {
		return err
	}
	defer relay.Close()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-relay.LeaseExpired():
			return nil
		case <-ticker.C:
			expired, err := syncRelayFiles(relay, controlDir, "", &state)
			if err != nil || expired {
				return err
			}
		}
	}
}

func controlProbeSocket(controlDir string) func(string) string {
	return func(target string) string {
		address, err := os.ReadFile(filepath.Join(controlDir, "fp5-probe.addr"))
		if err != nil || strings.TrimSpace(string(address)) != target {
			return ""
		}
		socketPath := filepath.Join(controlDir, "fp5-probe.sock")
		if _, err := os.Stat(socketPath); err != nil {
			return ""
		}
		return socketPath
	}
}

type relaySyncState struct {
	leaseEnabled bool
	deadline     time.Time
}

func syncRelayFiles(relay *localrelay.Relay, controlDir, initialDeadline string, state *relaySyncState) (bool, error) {
	resinPath := filepath.Join(controlDir, "resin-state.json")
	encodedResin, err := os.ReadFile(resinPath)
	if err == nil {
		resin := struct {
			Sequence   uint64 `json:"sequence"`
			Active     bool   `json:"active"`
			RoundID    string `json:"round_id"`
			AccountKey string `json:"account_key"`
		}{Sequence: 1, Active: true}
		if json.Unmarshal(encodedResin, &resin) == nil {
			if resin.Sequence == 0 {
				resin.Sequence = 1
			}
			relay.SetRound(resin.Sequence, resin.Active, resin.RoundID, resin.AccountKey)
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		relay.SetRound(1, true, "", "")
	}
	deadlineText := ""
	encodedDeadline, err := os.ReadFile(filepath.Join(controlDir, "lease-deadline"))
	if err == nil {
		deadlineText = strings.TrimSpace(string(encodedDeadline))
	}
	if !state.leaseEnabled && deadlineText == "" {
		deadlineText = initialDeadline
	}
	if deadlineText == "" {
		return false, nil
	}
	deadline, err := time.Parse(time.RFC3339Nano, deadlineText)
	if err != nil {
		return false, nil
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		_ = relay.Close()
		return true, nil
	}
	if !state.leaseEnabled {
		if err := relay.EnableStrictLease(remaining); err != nil {
			return false, err
		}
		state.leaseEnabled = true
		state.deadline = deadline
		return false, nil
	}
	if deadline.After(state.deadline) {
		if err := relay.RenewLease(remaining); err != nil {
			return false, err
		}
		state.deadline = deadline
	}
	return false, nil
}
