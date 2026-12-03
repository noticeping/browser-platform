package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/center"
	"browser-platform/v3/internal/centerbackup"
	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/selfupdate"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		if len(args) != 1 {
			return fmt.Errorf("unexpected arguments: %s", strings.Join(args[1:], " "))
		}
		_, err := fmt.Fprintf(stdout, "bp-center %s\n", buildinfo.Full())
		return err
	}
	if len(args) > 0 && args[0] == "restore" {
		return runRestore(args[1:], stdout)
	}
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	flags := flag.NewFlagSet("bp-center", flag.ExitOnError)
	dir := flags.String("dir", "./bp-center-data", "center data directory")
	listen := flags.String("listen", "127.0.0.1:17990", "HTTP listen address")
	mtlsListen := flags.String("mtls-listen", "", "node mTLS listen address")
	dnsListen := flags.String("dns-listen", "", "authoritative node DNS UDP/TCP listen address (empty disables DNS)")
	origin := flags.String("origin", "", "public center origin")
	adminPassword := flags.String("admin-password", "", "initial administrator password")
	passphrase := flags.String("passphrase", "", "capsule recovery passphrase")
	detach := flags.Bool("detach", false, "start as a background daemon")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if detached, err := osutil.MaybeDetachDaemon(*dir, *detach, stdout); err != nil || detached {
		return err
	}
	panelOrigin := *origin
	if panelOrigin == "" {
		panelOrigin = "http://" + *listen
	}
	restartCh := make(chan string, 1)
	service, err := center.New(center.Config{Dir: *dir, PanelOrigin: panelOrigin, ListenPort: portOf(*listen), DNSListen: *dnsListen, AdminPassword: *adminPassword,
		RecoveryPassphrase: *passphrase, OnSelfRestart: func(exePath string) {
			select {
			case restartCh <- exePath:
			default:
			}
		}})
	if err != nil {
		return err
	}
	serviceClosed := false
	defer func() {
		if !serviceClosed {
			service.Close()
		}
	}()
	if password := service.InitialPassword(); password != "" {
		fmt.Fprintln(os.Stderr, "Initial center administrator password:", password)
	}
	errorLog := osutil.NewRateLimitedErrorLog(os.Stderr, time.Minute, 1024)
	servers := []*http.Server{{Addr: *listen, Handler: service, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 64 << 10, ErrorLog: errorLog}}
	if *mtlsListen != "" {
		tlsConfig, err := service.NodeTLSConfig()
		if err != nil {
			return err
		}
		servers = append(servers, &http.Server{Addr: *mtlsListen, Handler: service.NodeMTLSHandler(), TLSConfig: tlsConfig,
			ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 6 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: errorLog})
	}
	serveErrors := make(chan error, len(servers)+1)
	shutdownContext, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for index, server := range servers {
		if index == 0 {
			go func() { serveErrors <- server.ListenAndServe() }()
			continue
		}
		go func() { serveErrors <- server.ListenAndServeTLS("", "") }()
	}
	var dnsDone chan struct{}
	if *dnsListen != "" {
		dnsDone = make(chan struct{})
		go func() {
			serveErrors <- nodedns.NewServer(service.DNSProvider()).Serve(shutdownContext, *dnsListen)
			close(dnsDone)
		}()
	}
	restartPath := ""
	select {
	case restartPath = <-restartCh:
	case <-shutdownContext.Done():
	case err := <-serveErrors:
		stop()
		if !errors.Is(err, http.ErrServerClosed) {
			shutdownServers(servers)
			if dnsDone != nil {
				<-dnsDone
			}
			return err
		}
	}
	if restartPath != "" {
		stop()
		shutdownServersForRestart(servers)
		if dnsDone != nil {
			<-dnsDone
		}
		if err := service.Close(); err != nil {
			serviceClosed = true
			return err
		}
		serviceClosed = true
		return selfupdate.ExecSelf(restartPath)
	}
	stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			return err
		}
	}
	if dnsDone != nil {
		<-dnsDone
	}
	return nil
}

func runRestore(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("bp-center restore", flag.ContinueOnError)
	dir := flags.String("dir", "./bp-center-data", "center data directory")
	file := flags.String("file", "", "path to an encrypted .bpcenter file")
	localDir := flags.String("local-dir", "", "local backup archive directory")
	endpoint := flags.String("s3-endpoint", "", "S3 endpoint URL")
	region := flags.String("s3-region", "auto", "S3 signing region")
	bucket := flags.String("s3-bucket", "", "S3 bucket")
	prefix := flags.String("s3-prefix", "", "S3 object prefix")
	accessKey := flags.String("s3-access-key", "", "S3 access key")
	secretKey := flags.String("s3-secret-key", "", "S3 secret key (defaults to BP_S3_SECRET_KEY)")
	seq := flags.Uint64("seq", 0, "archive sequence (0 selects the latest)")
	passphrase := flags.String("passphrase", "", "recovery passphrase (defaults to BP_RECOVERY_PASSPHRASE)")
	force := flags.Bool("force", false, "replace existing center state")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	s3Source := false
	flags.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "s3-") {
			s3Source = true
		}
	})
	sources := 0
	if *file != "" {
		sources++
	}
	if *localDir != "" {
		sources++
	}
	if s3Source && *endpoint != "" && *bucket != "" {
		sources++
	}
	if sources != 1 || (s3Source && (*endpoint == "" || *bucket == "")) {
		return errors.New("specify exactly one backup source: --file, --local-dir, or --s3-endpoint with --s3-bucket")
	}
	password := cmp.Or(*passphrase, os.Getenv("BP_RECOVERY_PASSPHRASE"))
	if password == "" {
		return errors.New("recovery passphrase required via --passphrase or BP_RECOVERY_PASSPHRASE")
	}
	var archive *os.File
	var err error
	source := fmt.Sprintf("file %q", *file)
	switch {
	case *file != "":
		archive, err = os.Open(*file)
		if err != nil {
			return err
		}
		defer archive.Close()
	default:
		var sink interface {
			backupsink.Sink
			backupsink.SeqLister
		}
		if *localDir != "" {
			sink = backupsink.NewLocalSink(*localDir)
		}
		if s3Source {
			s3, err := backupsink.NewS3Sink(backupsink.S3Config{
				Endpoint: *endpoint, Region: *region, Bucket: *bucket, Prefix: *prefix, AccessKey: *accessKey,
				SecretKey: cmp.Or(*secretKey, os.Getenv("BP_S3_SECRET_KEY")),
			})
			if err != nil {
				return err
			}
			sink = s3
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		const scopeID = "_center"
		selected := *seq
		if selected == 0 {
			seqs, err := sink.ListSeqs(ctx, scopeID)
			if err != nil {
				return err
			}
			if len(seqs) == 0 {
				return errors.New("no center backups found")
			}
			for _, seq := range seqs {
				selected = max(selected, seq)
			}
		}
		archive, err = os.CreateTemp("", "bp-center-restore-*.bpcenter")
		if err != nil {
			return err
		}
		defer os.Remove(archive.Name())
		defer archive.Close()
		if err := sink.Get(ctx, scopeID, selected, archive); err != nil {
			return err
		}
		if _, err := archive.Seek(0, io.SeekStart); err != nil {
			return err
		}
		source = fmt.Sprintf("seq %d", selected)
	}
	meta, err := centerbackup.Restore(archive, password, *dir, *force)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Restored %s (center version %s) to %s\n", source, meta.CenterVersion, *dir)
	return err
}

func shutdownServersForRestart(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
		}
	}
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
