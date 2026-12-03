package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/nodeweb"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
)

const defaultListen = "127.0.0.1:17980"

type identityFile struct {
	ID         string `json:"id"`
	PrivateKey []byte `json:"private_key"`
}

type vaultFile struct {
	EncKeyID  string `json:"enc_key_id"`
	PublicKey []byte `json:"public_key"`
}

type enrollment struct {
	CenterURL      string `json:"center_url"`
	NodeID         string `json:"node_id"`
	SigPubKey      string `json:"sig_public_key"`
	Enrolled       int64  `json:"enrolled_at"`
	MTLSURL        string `json:"mtls_url,omitempty"`
	CertSerial     string `json:"cert_serial,omitempty"`
	CertPEM        string `json:"cert_pem,omitempty"`
	KeyCipher      []byte `json:"key_cipher,omitempty"`
	CACertPEM      string `json:"ca_cert_pem,omitempty"`
	CenterVaultPub string `json:"center_vault_pub_hex,omitempty"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		if len(args) != 1 {
			return errors.New("version command does not accept arguments")
		}
		_, err := fmt.Fprintf(stdout, "bp-node %s\n", buildinfo.Full())
		return err
	}
	command := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}
	var err error
	if command == "serve" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = serve(ctx, args, stdout)
		stop()
	}
	if command == "enroll" {
		err = enroll(args)
	}
	if command != "serve" && command != "enroll" {
		err = fmt.Errorf("unknown command %q", command)
	}
	return err
}

func serve(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("bp-node serve", flag.ContinueOnError)
	dir := flags.String("dir", "./bp-node-data", "node data directory")
	listen := flags.String("listen", defaultListen, "direct viewer HTTP listen address (empty disables HTTP)")
	tlsListen := flags.String("tls-listen", "", "optional built-in direct viewer HTTPS listen address (e.g. :28443; empty disables built-in TLS)")
	origin := flags.String("origin", "", "allowed direct viewer origin")
	backend := flags.String("backend", "native", "runtime backend: native or docker")
	passphrase := flags.String("passphrase", "", "capsule recovery passphrase")
	detach := flags.Bool("detach", false, "start as a background daemon")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if detached, err := osutil.MaybeDetachDaemon(*dir, *detach, stdout); err != nil || detached {
		return err
	}
	viewerOrigin, err := resolveOrigin(*origin, *listen)
	if err != nil {
		return err
	}
	restartCh := make(chan string, 1)
	server, err := nodeweb.New(nodeweb.Config{Dir: *dir, PanelOrigin: viewerOrigin, Backend: *backend,
		RecoveryPassphrase: *passphrase, TLSListen: *tlsListen, OnSelfRestart: func(exePath string) {
			select {
			case restartCh <- exePath:
			default:
			}
		}})
	if err != nil {
		return err
	}
	activeServers := make([]*http.Server, 0, 2)
	serveResults := make(chan error, 2)
	errorLog := osutil.NewRateLimitedErrorLog(os.Stderr, time.Minute, 1024)
	if *listen != "" {
		httpServer := &http.Server{Addr: *listen, Handler: server, ReadHeaderTimeout: 10 * time.Second, ErrorLog: errorLog}
		activeServers = append(activeServers, httpServer)
		go func() { serveResults <- httpServer.ListenAndServe() }()
	}
	if *tlsListen != "" {
		tlsServer := &http.Server{Addr: *tlsListen, Handler: server, TLSConfig: server.TLSConfig(),
			ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: errorLog}
		activeServers = append(activeServers, tlsServer)
		go func() { serveResults <- tlsServer.ListenAndServeTLS("", "") }()
	}
	if len(activeServers) == 0 {
		select {
		case <-ctx.Done():
			return server.Close()
		case exePath := <-restartCh:
			if err := server.Close(); err != nil {
				return err
			}
			return selfupdate.ExecSelf(exePath)
		}
	}
	var restartPath string
	var serveErr error
	select {
	case restartPath = <-restartCh:
	case serveErr = <-serveResults:
	case <-ctx.Done():
	}
	timeout := 15 * time.Second
	if restartPath != "" {
		timeout = 3 * time.Second
	}
	shutdownErr := shutdownHTTPServers(activeServers, timeout)
	closeErr := server.Close()
	if restartPath != "" {
		if closeErr != nil {
			return closeErr
		}
		return selfupdate.ExecSelf(restartPath)
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return errors.Join(serveErr, shutdownErr, closeErr)
	}
	return errors.Join(shutdownErr, closeErr)
}

func shutdownHTTPServers(servers []*http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var shutdownErr error
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			shutdownErr = errors.Join(shutdownErr, err)
			_ = server.Close()
		}
	}
	return shutdownErr
}

func resolveOrigin(origin, listen string) (string, error) {
	if origin != "" {
		return origin, nil
	}
	if listen == "" {
		return "http://" + defaultListen, nil
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return "", fmt.Errorf("invalid HTTP listen address %q", listen)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func enroll(args []string) error {
	flags := flag.NewFlagSet("bp-node enroll", flag.ContinueOnError)
	dir := flags.String("dir", "./bp-node-data", "node data directory")
	center := flags.String("center", "", "management center URL")
	name := flags.String("name", "", "node display name")
	mtlsURL := flags.String("mtls-url", "", "center mTLS URL")
	token := flags.String("token", "", "one-time enrollment token")
	replaceCenter := flags.Bool("replace-center", false, "explicitly replace a previously bound center")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *center == "" || *token == "" {
		return errors.New("enroll requires --center and --token")
	}
	centerURL, err := url.Parse(strings.TrimRight(*center, "/"))
	if err != nil || centerURL.Scheme == "" || centerURL.Host == "" || centerURL.RawQuery != "" || centerURL.Fragment != "" {
		return errors.New("center must be an absolute URL without query or fragment")
	}
	if *mtlsURL == "" {
		*mtlsURL = centerURL.String()
	}
	mtlsOrigin, err := url.Parse(strings.TrimRight(*mtlsURL, "/"))
	if err != nil || mtlsOrigin.Scheme == "" || mtlsOrigin.Host == "" || mtlsOrigin.RawQuery != "" || mtlsOrigin.Fragment != "" {
		return errors.New("mTLS center must be an absolute URL without query or fragment")
	}
	store, err := sqlstore.OpenNodeStore(*dir)
	if err != nil {
		return err
	}
	defer store.Close()
	current, err := store.GetSetting("enrollment_json")
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		var previous enrollment
		if json.Unmarshal([]byte(current), &previous) == nil && previous.CenterURL != centerURL.String() && !*replaceCenter {
			return errors.New("node is already bound to a different center, pass --replace-center to replace it")
		}
	}
	var signer identityFile
	signerBytes, err := os.ReadFile(filepath.Join(*dir, "signer.json"))
	if err != nil {
		return errors.New("node signer is not initialized, run bp-node serve first")
	}
	if err := json.Unmarshal(signerBytes, &signer); err != nil {
		return err
	}
	privateKey := ed25519.PrivateKey(signer.PrivateKey)
	if len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("node signer is invalid")
	}
	var vault vaultFile
	vaultBytes, err := os.ReadFile(filepath.Join(*dir, "vault_key.json"))
	if err != nil {
		return errors.New("node vault key is not initialized, run bp-node serve first")
	}
	if err := json.Unmarshal(vaultBytes, &vault); err != nil {
		return err
	}
	record := enrollment{CenterURL: centerURL.String(), MTLSURL: mtlsOrigin.String(), NodeID: signer.ID,
		SigPubKey: hex.EncodeToString(privateKey.Public().(ed25519.PublicKey)), Enrolled: time.Now().Unix()}
	endpoint := *centerURL
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/api/v3/enroll"
	requestBody, err := json.Marshal(struct {
		NodeID    string `json:"node_id"`
		Name      string `json:"name,omitempty"`
		SigPubKey string `json:"sig_public_key"`
		EncKeyID  string `json:"enc_key_id"`
		VaultPub  string `json:"vault_public_key"`
	}{NodeID: record.NodeID, Name: *name, SigPubKey: record.SigPubKey, EncKeyID: vault.EncKeyID, VaultPub: hex.EncodeToString(vault.PublicKey)})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, endpoint.String(), bytes.NewReader(requestBody))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+*token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	fallbackLocal := response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusMethodNotAllowed
	if fallbackLocal {
		responseBody = nil
	}
	if !fallbackLocal && (response.StatusCode < 200 || response.StatusCode >= 300) {
		return fmt.Errorf("center enrollment returned HTTP %d", response.StatusCode)
	}
	if len(responseBody) > 0 {
		var responseData struct {
			NodeID         string `json:"node_id"`
			CertSerial     string `json:"cert_serial"`
			CertPEM        string `json:"cert_pem"`
			KeyPEM         string `json:"key_pem"`
			CACertPEM      string `json:"ca_cert_pem"`
			CenterVaultPub string `json:"center_vault_pub_hex"`
		}
		if err := json.Unmarshal(responseBody, &responseData); err != nil {
			return err
		}
		if responseData.NodeID != "" {
			record.NodeID = responseData.NodeID
		}
		record.CertSerial = responseData.CertSerial
		record.CertPEM = responseData.CertPEM
		record.CACertPEM = responseData.CACertPEM
		record.CenterVaultPub = responseData.CenterVaultPub
		if responseData.KeyPEM != "" {
			record.KeyCipher, err = store.SealSecret(responseData.KeyPEM)
			if err != nil {
				return err
			}
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := store.SetSetting("enrollment_json", string(encoded)); err != nil {
		return err
	}
	if err := osutil.EnsurePrivateDir(*dir); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "Node enrollment metadata saved for", record.CenterURL)
	return nil
}
