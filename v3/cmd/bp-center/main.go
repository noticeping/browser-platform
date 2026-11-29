package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"browser-platform/v3/internal/center"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	flags := flag.NewFlagSet("bp-center", flag.ExitOnError)
	dir := flags.String("dir", "./bp-center-data", "center data directory")
	listen := flags.String("listen", "127.0.0.1:17990", "HTTP listen address")
	mtlsListen := flags.String("mtls-listen", "", "node mTLS listen address")
	origin := flags.String("origin", "", "public center origin")
	adminPassword := flags.String("admin-password", "", "initial administrator password")
	passphrase := flags.String("passphrase", "", "capsule recovery passphrase")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	panelOrigin := *origin
	if panelOrigin == "" {
		panelOrigin = "http://" + *listen
	}
	service, err := center.New(center.Config{Dir: *dir, PanelOrigin: panelOrigin, ListenPort: portOf(*listen), AdminPassword: *adminPassword, RecoveryPassphrase: *passphrase})
	if err != nil {
		return err
	}
	defer service.Close()
	if password := service.InitialPassword(); password != "" {
		fmt.Fprintln(os.Stderr, "Initial center administrator password:", password)
	}
	servers := []*http.Server{{Addr: *listen, Handler: service, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}}
	if *mtlsListen != "" {
		tlsConfig, err := service.NodeTLSConfig()
		if err != nil {
			return err
		}
		servers = append(servers, &http.Server{Addr: *mtlsListen, Handler: service, TLSConfig: tlsConfig,
			ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 6 * time.Minute})
	}
	shutdownContext, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	serveErrors := make(chan error, len(servers))
	for index, server := range servers {
		if index == 0 {
			go func() { serveErrors <- server.ListenAndServe() }()
			continue
		}
		go func() { serveErrors <- server.ListenAndServeTLS("", "") }()
	}
	select {
	case <-shutdownContext.Done():
	case err := <-serveErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			shutdownServers(servers)
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			return err
		}
	}
	return nil
}

func shutdownServers(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("center shutdown failed: %v", err)
		}
	}
}

func portOf(address string) string {
	index := strings.LastIndex(address, ":")
	if index < 0 {
		return address
	}
	return address[index+1:]
}
