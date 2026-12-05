package nodeweb

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
)

type dispatchedBrowser struct {
	BrowserID            string                       `json:"browser_id"`
	OwnerEpoch           uint64                       `json:"owner_epoch"`
	Name                 string                       `json:"name"`
	Engine               string                       `json:"engine"`
	OSPersona            string                       `json:"os_persona"`
	DisplayDriver        string                       `json:"display_driver"`
	RegionID             string                       `json:"region_id"`
	DisplayID            string                       `json:"display_id"`
	FingerprintJSON      string                       `json:"fingerprint_json"`
	PolicyJSON           string                       `json:"policy_json"`
	StartURL             string                       `json:"start_url"`
	SessionMode          string                       `json:"session_mode"`
	IdleMode             string                       `json:"idle_mode"`
	IdleMinutes          int                          `json:"idle_minutes"`
	CacheLimitMode       string                       `json:"cache_limit_mode"`
	CacheLimitMiB        int                          `json:"cache_limit_mib"`
	DiskWarnMode         string                       `json:"disk_warn_mode,omitempty"`
	DiskWarnMiB          int                          `json:"disk_warn_mib,omitempty"`
	AccountPoolFolder    string                       `json:"account_pool_folder"`
	Accounts             []noderuntime.BrowserAccount `json:"accounts"`
	ProfileDiskMiB       uint64                       `json:"profile_disk_mib"`
	ProcessMemMiB        uint64                       `json:"process_mem_mib"`
	ActiveRound          bool                         `json:"active_round"`
	PinnedSnapshotsCount int                          `json:"pinned_snapshots_count"`
	ProxyURL             string                       `json:"proxy_url"`
	ProxySuffixMode      string                       `json:"proxy_suffix_mode"`
	ProxyCAPEM           string                       `json:"proxy_ca_pem"`
	CacheMode            string                       `json:"cache_mode"`
	LeasePolicy          string                       `json:"lease_policy"`
	Tags                 []string                     `json:"tags"`
	Notes                string                       `json:"notes"`
	ConfigRev            uint64                       `json:"config_rev"`
}

func (s *Server) writeNodeActionError(w http.ResponseWriter, status int, prefix, action, browserID string, err error) {
	detail := ""
	if err != nil {
		detail = osutil.SanitizeErrorDetail(err.Error(), 180)
	}
	if s.errLog != nil && detail != "" {
		s.errLog.Printf("node: %s browser=%s err=%s", action, browserID, detail)
	}
	message := prefix
	if detail != "" {
		message += ": " + detail
	}
	http.Error(w, message, status)
}

var (
	probeExitTarget     = "api.ipify.org:443"
	probeExitServerName = "api.ipify.org"
	probeExitRoots      *x509.CertPool
)

type managedBrowserState struct {
	BrowserID    string `json:"browser_id"`
	OwnerEpoch   uint64 `json:"owner_epoch"`
	StateSeq     uint64 `json:"state_seq"`
	ConfigRev    uint64 `json:"config_rev"`
	RunState     string `json:"run_state"`
	SnapshotJSON string `json:"snapshot_json"`
}

func (s *Server) internalTunnelHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_center/upgrade":
			s.centerUpgrade(w, r)
			return
		case "/_center/docker/pull-images":
			s.centerPullDockerImages(w, r)
			return
		case "/_center/engines", "/_center/engines/delete":
			s.centerEngines(w, r)
			return
		case "/_center/engines/install":
			s.centerStartEngineInstall(w, r)
			return
		case "/_center/engines/install/cancel":
			s.centerCancelEngineInstall(w, r)
			return
		case "/_center/engines/install-status":
			s.centerEngineInstallStatus(w, r)
			return
		case "/_center/backup", "/_center/passphrase", "/_center/report-now":
			s.centerNodeSettings(w, r)
			return
		case "/_center/policies/defaults":
			s.centerBrowserDefaults(w, r)
			return
		case "/_center/direct-origin":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var request struct {
				DirectOrigin *string           `json:"direct_origin"`
				ManagedTLS   *ManagedTLSConfig `json:"managed_tls,omitempty"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil || request.DirectOrigin == nil {
				http.Error(w, "invalid direct origin request", http.StatusBadRequest)
				return
			}
			if err := s.applyDirectOrigin(*request.DirectOrigin); err != nil {
				http.Error(w, "invalid direct origin", http.StatusBadRequest)
				return
			}
			if request.ManagedTLS != nil {
				if err := s.applyManagedTLS(*request.ManagedTLS); err != nil {
					http.Error(w, "invalid managed TLS settings", http.StatusInternalServerError)
					return
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/_center/proxies/test" && r.Method == http.MethodPost {
			s.centerTestProxy(w, r)
			return
		}
		if r.URL.Path == "/_center/probe-tcp" {
			s.centerProbeTCP(w, r)
			return
		}
		if r.URL.Path == "/_center/jump/config" {
			s.centerJumpConfig(w, r)
			return
		}
		if r.URL.Path == "/_center/jump/grants" || strings.HasPrefix(r.URL.Path, "/_center/jump/grants/") {
			s.centerJumpGrants(w, r)
			return
		}
		if r.URL.Path == "/_center/browsers" && r.Method == http.MethodPost {
			s.centerCreateBrowser(w, r)
			return
		}
		if r.URL.Path == "/_center/sessions" || strings.HasPrefix(r.URL.Path, "/_center/sessions/") {
			s.centerSessions(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/_center/view/") {
			parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/_center/view/"), "/", 2)
			if parts[0] == "" {
				http.NotFound(w, r)
				return
			}
			r.URL.Path = "/"
			if len(parts) == 2 {
				r.URL.Path += parts[1]
			}
			r.URL.RawPath = ""
			s.display.DirectProxyHandler(parts[0]).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/_center/mcp" && r.Method == http.MethodPost {
			r.URL.Path = "/mcp"
			panelOrigin, _ := url.Parse(s.cfg.PanelOrigin)
			r.Host = panelOrigin.Host
			if len(r.Header.Values("Origin")) == 0 {
				r.Header.Set("Origin", s.cfg.PanelOrigin)
			}
			if s.tunnelMCPToken != "" {
				r.Header.Set("Authorization", "Bearer "+s.tunnelMCPToken)
			}
			s.mcp.ServeHTTP(w, r)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_center/browsers/"), "/")
		if len(parts) < 2 || parts[0] == "" {
			http.NotFound(w, r)
			return
		}
		browserID, action := parts[0], parts[1]
		if len(parts) > 2 {
			s.centerAdvancedBrowser(w, r, browserID, parts[1:])
			return
		}
		switch action {
		case "collab":
			s.centerCollab(w, r, browserID)
		case "scaling":
			s.centerScaling(w, r, browserID)
		case "ime":
			s.proxyDisplayInternal(w, r, browserID, "/_internal/ime", 1<<16)
		case "clipboard":
			s.proxyDisplayInternal(w, r, browserID, "/_internal/clipboard", 16<<20)
		case "type-secret":
			s.centerTypeSecret(w, r, browserID)
		case "fingerprint-check":
			s.centerFingerprintCheck(w, r, browserID)
		case "start":
			s.centerStartBrowser(w, r, browserID)
		case "stop":
			s.centerStopBrowser(w, r, browserID)
		case "config":
			s.centerUpdateBrowserConfig(w, r, browserID)
		case "policy", "clean-cache", "snapshots", "round", "tags":
			s.centerAdvancedBrowser(w, r, browserID, []string{action})
		case "delete":
			s.centerDeleteBrowser(w, r, browserID)
		case "seal-for-move":
			s.centerSealForMove(w, r, browserID)
		case "activate-capsule":
			s.centerActivateCapsule(w, r, browserID)
		default:
			http.NotFound(w, r)
		}
	})
}

func (s *Server) centerUpgrade(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeNodeJSON(w, http.StatusOK, struct {
			Capabilities selfupdate.Capabilities  `json:"capabilities"`
			Status       selfupdate.UpgradeStatus `json:"status"`
		}{s.updater.Capabilities(), s.updater.Status()})
	case http.MethodPost:
		var req selfupdate.UpgradeRequest
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil || json.Unmarshal(body, &req) != nil {
			http.Error(w, "invalid upgrade request", http.StatusBadRequest)
			return
		}
		status, err := s.updater.Start(req)
		if errors.Is(err, selfupdate.ErrUpgradeInProgress) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeNodeJSON(w, http.StatusAccepted, status)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) centerPullDockerImages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	puller, ok := s.cfg.RuntimeBackend.(interface {
		PullConfiguredImages(context.Context) ([]string, error)
	})
	if !ok {
		http.Error(w, "docker backend is not enabled on this node", http.StatusBadRequest)
		return
	}
	pulled, err := puller.PullConfiguredImages(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	s.notifyCenterSync()
	writeNodeJSON(w, http.StatusOK, struct {
		Pulled []string `json:"pulled"`
	}{pulled})
}

func (s *Server) applyDirectOrigin(raw string) error {
	s.directOriginMu.Lock()
	defer s.directOriginMu.Unlock()
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		if err := s.store.SetSetting("direct_origin", ""); err != nil {
			return err
		}
		return s.display.SetAllowedOrigin(s.defaultOrigin)
	}
	if err := s.display.SetAllowedOrigin(raw); err != nil {
		return err
	}
	return s.store.SetSetting("direct_origin", raw)
}

func (s *Server) centerStartEngineInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request engines.InstallRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid engine install request", http.StatusBadRequest)
		return
	}
	progress, err := s.engineInstaller.Start(request)
	if errors.Is(err, engines.ErrInstallInProgress) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeNodeJSON(w, http.StatusAccepted, progress)
}

func (s *Server) centerCancelEngineInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Engine string `json:"engine"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid engine cancellation request", http.StatusBadRequest)
		return
	}
	progress, found := s.engineInstaller.Cancel(request.Engine)
	if !found {
		http.NotFound(w, r)
		return
	}
	writeNodeJSON(w, http.StatusOK, progress)
}

func (s *Server) centerEngineInstallStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	installed, err := s.store.ListEngines()
	if err != nil {
		http.Error(w, "engine listing failed", http.StatusInternalServerError)
		return
	}
	if installed == nil {
		installed = []sqlstore.EngineRecord{}
	}
	writeNodeJSON(w, http.StatusOK, struct {
		GOOS       string                             `json:"goos"`
		GOARCH     string                             `json:"goarch"`
		EngineRoot string                             `json:"engine_root"`
		Catalog    []engines.CatalogEntry             `json:"catalog"`
		Jobs       map[string]engines.InstallProgress `json:"jobs"`
		Engines    []sqlstore.EngineRecord            `json:"engines"`
	}{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, EngineRoot: s.cfg.EngineRoot,
		Catalog: engines.CatalogForPlatform(runtime.GOOS, runtime.GOARCH), Jobs: s.engineInstaller.Status(), Engines: installed,
	})
}

func (s *Server) centerEngines(w http.ResponseWriter, r *http.Request) {
	deleting := r.URL.Path == "/_center/engines/delete"
	if r.Method != http.MethodPost && (deleting || r.Method != http.MethodGet) {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		var request struct {
			Engine     string `json:"engine"`
			Version    string `json:"version"`
			GOOS       string `json:"goos"`
			GOARCH     string `json:"goarch"`
			InstallDir string `json:"install_dir"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil ||
			(request.Engine != "chromix" && request.Engine != "camoufox") || strings.TrimSpace(request.Version) == "" {
			http.Error(w, "invalid engine request", http.StatusBadRequest)
			return
		}
		if request.GOOS == "" {
			request.GOOS = runtime.GOOS
		}
		if request.GOARCH == "" {
			request.GOARCH = runtime.GOARCH
		}
		if deleting {
			if err := s.store.DeleteEngine(request.Engine, request.Version, request.GOOS, request.GOARCH); err != nil {
				http.Error(w, "engine deletion failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if request.InstallDir == "" {
			request.InstallDir = filepath.Join(s.cfg.EngineRoot, request.Engine)
		}
		if err := s.store.SaveEngine(sqlstore.EngineRecord{Engine: request.Engine, Version: request.Version,
			GOOS: request.GOOS, GOARCH: request.GOARCH, InstallDir: request.InstallDir, InstalledAt: time.Now().Unix()}); err != nil {
			http.Error(w, "engine save failed", http.StatusInternalServerError)
			return
		}
	}
	engines, err := s.store.ListEngines()
	if err != nil {
		http.Error(w, "engine listing failed", http.StatusInternalServerError)
		return
	}
	if engines == nil {
		engines = []sqlstore.EngineRecord{}
	}
	writeNodeJSON(w, http.StatusOK, struct {
		GOOS       string                  `json:"goos"`
		GOARCH     string                  `json:"goarch"`
		EngineRoot string                  `json:"engine_root"`
		Engines    []sqlstore.EngineRecord `json:"engines"`
	}{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, EngineRoot: s.cfg.EngineRoot, Engines: engines})
}

func (s *Server) centerNodeSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/_center/backup":
		var request struct {
			backupConfig
			SecretKey string `json:"secret_key"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
			http.Error(w, "invalid backup settings", http.StatusBadRequest)
			return
		}
		if err := s.updateBackupSettings(request.backupConfig, request.SecretKey); err != nil {
			http.Error(w, "backup settings save failed", http.StatusBadRequest)
			return
		}
	case "/_center/passphrase":
		var request struct {
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil || utf8.RuneCountInString(request.Passphrase) < 12 {
			http.Error(w, "invalid recovery passphrase", http.StatusBadRequest)
			return
		}
		if err := s.updateRecoveryPassphrase(request.Passphrase); err != nil {
			http.Error(w, "recovery passphrase update failed", http.StatusInternalServerError)
			return
		}
	case "/_center/report-now":
		if err := s.syncCenterOnce(); err != nil {
			http.Error(w, "center synchronization failed", http.StatusBadGateway)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) centerCreateBrowser(w http.ResponseWriter, r *http.Request) {
	var request dispatchedBrowser
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid browser request", http.StatusBadRequest)
		return
	}
	if _, err := s.createDispatchedBrowser(request); err != nil {
		http.Error(w, "browser creation failed", http.StatusConflict)
		return
	}
	writeManagedBrowserState(w, s, request.BrowserID)
}

func (s *Server) createDispatchedBrowser(request dispatchedBrowser) (sqlstore.NodeBrowser, error) {
	s.dispatchedCreateMu.Lock()
	defer s.dispatchedCreateMu.Unlock()
	browser, err := s.store.LoadBrowser(request.BrowserID)
	if err == nil {
		return browser, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return sqlstore.NodeBrowser{}, err
	}
	config, err := s.dispatchedConfig(request)
	if err != nil {
		return sqlstore.NodeBrowser{}, err
	}
	if err := s.store.CreateBrowser(request.BrowserID, request.OwnerEpoch); err != nil {
		return sqlstore.NodeBrowser{}, err
	}
	if err := s.store.UpdateBrowserConfig(request.BrowserID, func(current *sqlstore.BrowserConfig) error { *current = config; return nil }); err != nil {
		return sqlstore.NodeBrowser{}, err
	}
	return s.store.LoadBrowser(request.BrowserID)
}

func (s *Server) dispatchedConfig(request dispatchedBrowser) (sqlstore.BrowserConfig, error) {
	if request.Engine != "chromix" && request.Engine != "camoufox" {
		return sqlstore.BrowserConfig{}, fmt.Errorf("invalid browser engine")
	}
	var fingerprint noderuntime.FingerprintConfig
	if request.FingerprintJSON != "" {
		if err := json.Unmarshal([]byte(request.FingerprintJSON), &fingerprint); err != nil {
			return sqlstore.BrowserConfig{}, err
		}
		if fingerprint.Seed == 0 {
			fingerprint.Seed = deterministicSeed(request.BrowserID)
		}
		if fingerprint.Persona.Engine == "" {
			fingerprint.Persona = fptemplates.DeriveRoundPersona(request.BrowserID, request.Engine, "round-1", "")
			if request.Engine == "chromix" {
				fingerprint.Persona.FingerprintSeed = fingerprint.Seed
			}
		}
	}
	if request.FingerprintJSON == "" {
		region, ok := findRegion(request.RegionID)
		if !ok {
			return sqlstore.BrowserConfig{}, fmt.Errorf("invalid region")
		}
		display, ok := findDisplay(request.DisplayID)
		if !ok {
			return sqlstore.BrowserConfig{}, fmt.Errorf("invalid display")
		}
		fingerprint = noderuntime.FingerprintConfig{Seed: deterministicSeed(request.BrowserID), Region: region, Display: display, OSPersona: request.OSPersona}
		fingerprint.Persona = fptemplates.DeriveRoundPersona(request.BrowserID, request.Engine, "round-1", "")
		if request.Engine == "chromix" {
			fingerprint.Persona.FingerprintSeed = fingerprint.Seed
		}
	}
	encodedFingerprint, err := json.Marshal(fingerprint)
	if err != nil {
		return sqlstore.BrowserConfig{}, err
	}
	proxyCipher, err := s.sealProxyURL(request.ProxyURL, request.ProxySuffixMode, request.ProxyCAPEM)
	if err != nil {
		return sqlstore.BrowserConfig{}, err
	}
	cacheMode := request.CacheMode
	if cacheMode != "ephemeral_cache" {
		cacheMode = "local_cached"
	}
	leasePolicy := request.LeasePolicy
	if leasePolicy != "strict_lease" {
		leasePolicy = "offline_autonomous"
	}
	displayDriver := request.DisplayDriver
	if displayDriver == "" {
		available := s.availableDisplayDrivers()
		if len(available) > 0 {
			displayDriver = available[0]
		}
	}
	if displayDriver == "" {
		displayDriver = "selkies"
	}
	if displayDriver != "xvnc" && displayDriver != "selkies" && displayDriver != "direct" {
		return sqlstore.BrowserConfig{}, fmt.Errorf("invalid display driver")
	}
	tagsJSON, err := json.Marshal(request.Tags)
	if err != nil {
		return sqlstore.BrowserConfig{}, err
	}
	policy := dispatchedBrowserPolicy(request)
	if err := noderuntime.ValidateBrowserPolicy(policy); err != nil {
		return sqlstore.BrowserConfig{}, err
	}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return sqlstore.BrowserConfig{}, err
	}
	return sqlstore.BrowserConfig{Name: request.Name, Engine: request.Engine, DisplayDriver: displayDriver, CacheMode: cacheMode,
		LeasePolicy: leasePolicy, ProxyCipher: proxyCipher, FingerprintJSON: string(encodedFingerprint), ResinJSON: `{"round_id":"round-1","account_key":""}`,
		PolicyJSON: string(policyJSON), TagsJSON: string(tagsJSON), Notes: request.Notes}, nil
}

func dispatchedBrowserPolicy(request dispatchedBrowser) noderuntime.BrowserPolicy {
	policy := noderuntime.ParseBrowserPolicy(request.PolicyJSON)
	if request.StartURL != "" {
		policy.StartURL = request.StartURL
	}
	if request.SessionMode != "" {
		policy.SessionMode = request.SessionMode
	}
	if request.IdleMode != "" {
		policy.IdleMode = request.IdleMode
	}
	if request.IdleMinutes != 0 {
		policy.IdleMinutes = request.IdleMinutes
	}
	if request.CacheLimitMode != "" {
		policy.CacheLimitMode = request.CacheLimitMode
	}
	if request.CacheLimitMiB != 0 {
		policy.CacheLimitMiB = request.CacheLimitMiB
	}
	if request.DiskWarnMode != "" {
		policy.DiskWarnMode = request.DiskWarnMode
	}
	if request.DiskWarnMiB != 0 {
		policy.DiskWarnMiB = request.DiskWarnMiB
	}
	if request.AccountPoolFolder != "" {
		policy.AccountPoolFolder = request.AccountPoolFolder
	}
	if request.Accounts != nil {
		policy.Accounts = request.Accounts
	}
	return policy
}

func (s *Server) sealProxyURL(raw string, suffixMode, caPEM string) ([]byte, error) {
	if raw == "" {
		return nil, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL")
	}
	username, password := "", ""
	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	return s.sealProxy(proxyConfig{Mode: proxyMode(raw), UpstreamAddr: parsed.Host, Username: username, Password: password,
		UsernameSuffixMode: suffixMode, CAPEM: caPEM})
}

func (s *Server) centerTestProxy(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Protocol           string `json:"protocol"`
		Host               string `json:"host"`
		Port               int    `json:"port"`
		Username           string `json:"username"`
		Password           string `json:"password"`
		UsernameSuffixMode string `json:"username_suffix_mode"`
		CAPEM              string `json:"ca_pem"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil ||
		(request.Protocol != "socks5" && request.Protocol != "http" && request.Protocol != "https") ||
		request.Host == "" || request.Port < 1 || request.Port > 65535 {
		http.Error(w, "invalid proxy test request", http.StatusBadRequest)
		return
	}
	result := probeProxy(request.Protocol, request.Host, request.Port, request.Username, request.Password, request.UsernameSuffixMode, request.CAPEM)
	writeNodeJSON(w, http.StatusOK, result)
}

type proxyTestResponse struct {
	OK        bool   `json:"ok"`
	DialMs    int64  `json:"dial_ms"`
	LatencyMs int64  `json:"latency_ms"`
	ExitIP    string `json:"exit_ip"`
	Error     string `json:"error"`
}

func probeProxy(protocol, host string, port int, username, password, usernameSuffixMode, caPEM string) proxyTestResponse {
	started := time.Now()
	address := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	dialStarted := time.Now()
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return proxyTestResponse{Error: err.Error()}
	}
	dialMs := time.Since(dialStarted).Milliseconds()
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	_ = connection.SetDeadline(deadline)
	if protocol == "https" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if caPEM != "" && !roots.AppendCertsFromPEM([]byte(caPEM)) {
			return proxyTestResponse{DialMs: dialMs, LatencyMs: time.Since(started).Milliseconds(), Error: "invalid proxy CA certificate"}
		}
		tlsConnection := tls.Client(connection, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12})
		if err := tlsConnection.HandshakeContext(ctx); err != nil {
			return proxyTestResponse{DialMs: dialMs, LatencyMs: time.Since(started).Milliseconds(), Error: err.Error()}
		}
		connection = tlsConnection
	}
	probeUsername := username
	if usernameSuffixMode == "dot" && username != "" && !strings.Contains(username, ".") {
		probeUsername += ".probe"
	}
	result := proxyTestResponse{OK: true, DialMs: dialMs}
	if protocol == "socks5" {
		if err := socks5ProxyHandshake(connection, probeUsername, password); err != nil {
			return proxyTestResponse{DialMs: dialMs, LatencyMs: time.Since(started).Milliseconds(), Error: err.Error()}
		}
		if err := socks5ProxyConnect(connection, probeExitTarget); err != nil {
			return proxyTestResponse{OK: false, DialMs: dialMs, LatencyMs: time.Since(started).Milliseconds(), Error: err.Error()}
		}
		result.LatencyMs = time.Since(started).Milliseconds()
	}
	if protocol == "http" || protocol == "https" {
		connection, err = httpProxyHandshake(connection, probeUsername, password)
		if err != nil {
			return proxyTestResponse{DialMs: dialMs, LatencyMs: time.Since(started).Milliseconds(), Error: err.Error()}
		}
		result.LatencyMs = time.Since(started).Milliseconds()
	}
	result.ExitIP = probeExitIP(ctx, connection)
	return result
}

func socks5ProxyHandshake(connection net.Conn, username, password string) error {
	methods := []byte{0}
	if username != "" || password != "" {
		methods = append(methods, 2)
	}
	if _, err := connection.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	choice := []byte{0, 0}
	if _, err := io.ReadFull(connection, choice); err != nil {
		return err
	}
	if choice[0] != 5 || choice[1] == 255 {
		return errors.New("SOCKS5 proxy rejected authentication methods")
	}
	if choice[1] == 2 {
		if len(username) > 255 || len(password) > 255 {
			return errors.New("SOCKS5 credentials are too long")
		}
		message := append([]byte{1, byte(len(username))}, []byte(username)...)
		message = append(message, byte(len(password)))
		message = append(message, []byte(password)...)
		if _, err := connection.Write(message); err != nil {
			return err
		}
		response := []byte{0, 0}
		if _, err := io.ReadFull(connection, response); err != nil {
			return err
		}
		if response[1] != 0 {
			return errors.New("SOCKS5 proxy authentication failed")
		}
		return nil
	}
	if choice[1] != 0 {
		return errors.New("SOCKS5 proxy selected unsupported authentication")
	}
	return nil
}

func httpProxyHandshake(connection net.Conn, username, password string) (net.Conn, error) {
	request := "CONNECT " + probeExitTarget + " HTTP/1.1\r\nHost: " + probeExitTarget + "\r\n"
	if username != "" || password != "" {
		request += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password)) + "\r\n"
	}
	if _, err := io.WriteString(connection, request+"\r\n"); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(connection)
	status, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(status)
	resinError := ""
	for {
		line, err := reader.ReadString('\n')
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		name, value, found := strings.Cut(line, ":")
		if found && strings.EqualFold(strings.TrimSpace(name), "X-Resin-Error") {
			resinError = strings.TrimSpace(value)
		}
	}
	statusCode := 0
	if len(fields) >= 2 {
		statusCode, _ = strconv.Atoi(fields[1])
	}
	if statusCode < 200 || statusCode >= 300 {
		detail := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(status, "\n"), "\r"))
		if len(fields) >= 2 {
			detail = strings.Join(fields[1:], " ")
		}
		if resinError != "" {
			detail += " · X-Resin-Error: " + resinError
		}
		return nil, fmt.Errorf("HTTP proxy CONNECT rejected (%s)", detail)
	}
	return &bufferedProxyConn{Conn: connection, reader: reader}, nil
}

type bufferedProxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (connection *bufferedProxyConn) Read(buffer []byte) (int, error) {
	return connection.reader.Read(buffer)
}

func socks5ProxyConnect(connection net.Conn, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	request := []byte{5, 1, 0, 3, byte(len(host))}
	request = append(request, host...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := connection.Write(request); err != nil {
		return err
	}
	var response [4]byte
	if _, err := io.ReadFull(connection, response[:]); err != nil {
		return err
	}
	if response[0] != 5 || response[1] != 0 {
		return errors.New("SOCKS5 proxy CONNECT failed")
	}
	addressLength := 0
	switch response[3] {
	case 1:
		addressLength = net.IPv4len
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			return err
		}
		addressLength = int(length[0])
	case 4:
		addressLength = net.IPv6len
	default:
		return errors.New("invalid SOCKS5 proxy reply address type")
	}
	_, err = io.CopyN(io.Discard, connection, int64(addressLength+2))
	return err
}

func probeExitIP(ctx context.Context, connection net.Conn) string {
	tlsConnection := tls.Client(connection, &tls.Config{ServerName: probeExitServerName, RootCAs: probeExitRoots, MinVersion: tls.VersionTLS12})
	if err := tlsConnection.HandshakeContext(ctx); err != nil {
		return ""
	}
	request := "GET / HTTP/1.1\r\nHost: " + probeExitServerName + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(tlsConnection, request); err != nil {
		return ""
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConnection), &http.Request{Method: http.MethodGet})
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return ""
	}
	address := net.ParseIP(strings.TrimSpace(string(body)))
	if address == nil {
		return ""
	}
	return address.String()
}

func writeManagedBrowserState(w http.ResponseWriter, s *Server, browserID string) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.Error(w, "browser unavailable", http.StatusNotFound)
		return
	}
	writeNodeJSON(w, http.StatusOK, managedBrowserState{BrowserID: browser.ID, OwnerEpoch: browser.OwnerEpoch,
		StateSeq: browser.StateSeq, ConfigRev: browser.ConfigRev, RunState: browser.RunState, SnapshotJSON: s.browserSnapshotJSON(browser)})
}

func (s *Server) centerTypeSecret(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Value string `json:"value"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		http.Error(w, "invalid secret request", http.StatusBadRequest)
		return
	}
	target, err := (mcpTargets{server: s}).Target(browserID)
	if err != nil || !target.Capabilities().VisualInput {
		http.Error(w, "browser input unavailable", http.StatusConflict)
		return
	}
	if _, err := s.TouchAIOperation(browserID); err != nil {
		http.Error(w, "visual input is owned by the human", http.StatusConflict)
		return
	}
	if err := target.TypeText(r.Context(), request.Value); err != nil {
		http.Error(w, "secret input failed", http.StatusBadGateway)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{Status: "typed"})
}

func (s *Server) centerStartBrowser(w http.ResponseWriter, r *http.Request, browserID string) {
	var request struct {
		Passphrase   string                            `json:"passphrase"`
		RuntimeProxy *noderuntime.RuntimeProxyOverride `json:"runtime_proxy,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid start request", http.StatusBadRequest)
		return
	}
	if err := s.startRuntimeWithProxy(r.Context(), browserID, request.Passphrase, request.RuntimeProxy); err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "browser start failed", "start", browserID, err)
		return
	}
	writeManagedBrowserState(w, s, browserID)
}

func (s *Server) centerStopBrowser(w http.ResponseWriter, r *http.Request, browserID string) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if browser.RunState == "running" {
		if err := s.manager.Stop(r.Context(), browserID); err != nil {
			s.writeNodeActionError(w, http.StatusConflict, "browser stop failed", "stop", browserID, err)
			return
		}
		expectSeqIncrease := noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON).SessionMode != "account_round" || browser.StateSeq == 0
		browser, err = s.waitForBrowserStop(r.Context(), browserID, browser.StateSeq, expectSeqIncrease)
		if err != nil {
			s.writeNodeActionError(w, http.StatusGatewayTimeout, "browser seal timed out", "wait-for-browser-stop", browserID, err)
			return
		}
	}
	s.clearCollabOnStop(browserID)
	s.notifyCenterSync()
	if client, enrollment, err := s.centerSyncClient(); err == nil {
		uploadErr := s.uploadCenterOutbox(client, enrollment)
		if uploadErr != nil {
			s.writeNodeActionError(w, http.StatusBadGateway, "capsule upload failed", "upload-center-outbox", browserID, uploadErr)
			return
		}
	}
	writeNodeJSON(w, http.StatusOK, managedBrowserState{BrowserID: browser.ID, OwnerEpoch: browser.OwnerEpoch,
		StateSeq: browser.StateSeq, ConfigRev: browser.ConfigRev, RunState: browser.RunState, SnapshotJSON: s.browserSnapshotJSON(browser)})
}

func (s *Server) waitForBrowserStop(ctx context.Context, browserID string, previousSeq uint64, expectSeqIncrease bool) (sqlstore.NodeBrowser, error) {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		browser, err := s.store.LoadBrowser(browserID)
		if err != nil {
			return sqlstore.NodeBrowser{}, err
		}
		if browser.RunState == "stopped" && (!expectSeqIncrease || browser.StateSeq > previousSeq) {
			return browser, nil
		}
		select {
		case <-ctx.Done():
			return sqlstore.NodeBrowser{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *Server) waitForBrowserSeal(ctx context.Context, browserID string, previousSeq uint64) (sqlstore.NodeBrowser, error) {
	return s.waitForBrowserStop(ctx, browserID, previousSeq, true)
}

func (s *Server) centerUpdateBrowserConfig(w http.ResponseWriter, r *http.Request, browserID string) {
	var request struct {
		Name                 string                       `json:"name"`
		DisplayDriver        string                       `json:"display_driver"`
		OSPersona            string                       `json:"os_persona"`
		RegionID             string                       `json:"region_id"`
		DisplayID            string                       `json:"display_id"`
		ProxyMode            string                       `json:"proxy_mode"`
		ProxyURL             string                       `json:"proxy_url"`
		FingerprintJSON      string                       `json:"fingerprint_json"`
		PolicyJSON           string                       `json:"policy_json"`
		StartURL             string                       `json:"start_url"`
		SessionMode          string                       `json:"session_mode"`
		IdleMode             string                       `json:"idle_mode"`
		IdleMinutes          int                          `json:"idle_minutes"`
		CacheLimitMode       string                       `json:"cache_limit_mode"`
		CacheLimitMiB        int                          `json:"cache_limit_mib"`
		DiskWarnMode         string                       `json:"disk_warn_mode,omitempty"`
		DiskWarnMiB          int                          `json:"disk_warn_mib,omitempty"`
		AccountPoolFolder    string                       `json:"account_pool_folder"`
		Accounts             []noderuntime.BrowserAccount `json:"accounts"`
		ProfileDiskMiB       uint64                       `json:"profile_disk_mib"`
		ProcessMemMiB        uint64                       `json:"process_mem_mib"`
		ActiveRound          bool                         `json:"active_round"`
		PinnedSnapshotsCount int                          `json:"pinned_snapshots_count"`
		ProxySuffixMode      string                       `json:"proxy_suffix_mode"`
		ProxyCAPEM           string                       `json:"proxy_ca_pem"`
		CacheMode            string                       `json:"cache_mode"`
		LeasePolicy          string                       `json:"lease_policy"`
		Tags                 []string                     `json:"tags"`
		Notes                string                       `json:"notes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid configuration request", http.StatusBadRequest)
		return
	}
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if browser.RunState != "stopped" {
		http.Error(w, "browser must be stopped", http.StatusConflict)
		return
	}
	var incomingFingerprint noderuntime.FingerprintConfig
	if request.FingerprintJSON != "" {
		if err := json.Unmarshal([]byte(request.FingerprintJSON), &incomingFingerprint); err != nil {
			http.Error(w, "invalid fingerprint configuration", http.StatusBadRequest)
			return
		}
	}
	var policyJSON string
	if request.PolicyJSON != "" || request.StartURL != "" || request.SessionMode != "" || request.IdleMode != "" ||
		request.IdleMinutes != 0 || request.CacheLimitMode != "" || request.CacheLimitMiB != 0 || request.DiskWarnMode != "" || request.DiskWarnMiB != 0 || request.AccountPoolFolder != "" || request.Accounts != nil {
		policy := dispatchedBrowserPolicy(dispatchedBrowser{PolicyJSON: request.PolicyJSON, StartURL: request.StartURL, SessionMode: request.SessionMode,
			IdleMode: request.IdleMode, IdleMinutes: request.IdleMinutes, CacheLimitMode: request.CacheLimitMode,
			CacheLimitMiB: request.CacheLimitMiB, DiskWarnMode: request.DiskWarnMode, DiskWarnMiB: request.DiskWarnMiB,
			AccountPoolFolder: request.AccountPoolFolder, Accounts: request.Accounts})
		if err := noderuntime.ValidateBrowserPolicy(policy); err != nil {
			http.Error(w, "invalid browser policy", http.StatusBadRequest)
			return
		}
		encoded, err := json.Marshal(policy)
		if err != nil {
			http.Error(w, "invalid browser policy", http.StatusBadRequest)
			return
		}
		policyJSON = string(encoded)
	}
	region, regionOK := findRegion(request.RegionID)
	display, displayOK := findDisplay(request.DisplayID)
	if request.FingerprintJSON != "" {
		region, display = incomingFingerprint.Region, incomingFingerprint.Display
		regionOK, displayOK = region.ID != "", display.ID != ""
	}
	if !regionOK || !displayOK {
		http.Error(w, "invalid region or display", http.StatusBadRequest)
		return
	}
	if request.ProxyMode != "keep" && request.ProxyMode != "clear" && request.ProxyMode != "set" {
		http.Error(w, "invalid proxy mode", http.StatusBadRequest)
		return
	}
	proxyCipher, err := s.sealProxyURL(request.ProxyURL, request.ProxySuffixMode, request.ProxyCAPEM)
	if err != nil {
		s.writeNodeActionError(w, http.StatusBadRequest, "invalid proxy URL", "seal-proxy-url", browserID, err)
		return
	}
	err = s.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.Name = request.Name
		config.DisplayDriver = request.DisplayDriver
		if config.DisplayDriver == "" {
			available := s.availableDisplayDrivers()
			if len(available) > 0 {
				config.DisplayDriver = available[0]
			}
		}
		if config.DisplayDriver == "" {
			config.DisplayDriver = "selkies"
		}
		if config.DisplayDriver != "xvnc" && config.DisplayDriver != "selkies" && config.DisplayDriver != "direct" {
			return errors.New("unsupported display driver")
		}
		var fingerprint noderuntime.FingerprintConfig
		if err := json.Unmarshal([]byte(config.FingerprintJSON), &fingerprint); err != nil {
			return err
		}
		seed, persona := fingerprint.Seed, fingerprint.Persona
		if request.FingerprintJSON != "" {
			fingerprint = incomingFingerprint
			fingerprint.Seed, fingerprint.Persona = seed, persona
		}
		fingerprint.OSPersona = request.OSPersona
		fingerprint.Region = region
		fingerprint.Display = display
		encoded, err := json.Marshal(fingerprint)
		if err != nil {
			return err
		}
		config.FingerprintJSON = string(encoded)
		if request.ProxyMode == "set" {
			config.ProxyCipher = proxyCipher
		}
		if request.ProxyMode == "clear" {
			config.ProxyCipher = nil
		}
		config.CacheMode = request.CacheMode
		config.LeasePolicy = request.LeasePolicy
		tags, err := json.Marshal(request.Tags)
		if err != nil {
			return err
		}
		config.TagsJSON = string(tags)
		config.Notes = request.Notes
		if policyJSON != "" {
			config.PolicyJSON = policyJSON
		}
		return nil
	})
	if err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "browser configuration update failed", "update-browser-config", browserID, err)
		return
	}
	writeManagedBrowserState(w, s, browserID)
}

func (s *Server) centerDeleteBrowser(w http.ResponseWriter, r *http.Request, browserID string) {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if browser.RunState != "stopped" {
		http.Error(w, "browser must be stopped", http.StatusConflict)
		return
	}
	if err := s.store.DeleteBrowser(browserID); err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "browser deletion failed", "delete-browser", browserID, err)
		return
	}
	s.display.RemoveBackend(browserID)
	if err := os.RemoveAll(filepath.Join(s.cfg.Dir, "profiles", browserID)); err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "profile cleanup failed", "delete-browser-profile", browserID, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) centerSealForMove(w http.ResponseWriter, r *http.Request, browserID string) {
	var request struct {
		NextEpoch uint64 `json:"next_epoch"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid move request", http.StatusBadRequest)
		return
	}
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if browser.RunState == "running" {
		if err := s.manager.Stop(r.Context(), browserID); err != nil {
			s.writeNodeActionError(w, http.StatusConflict, "browser stop failed", "stop-for-move", browserID, err)
			return
		}
		expectSeqIncrease := noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON).SessionMode != "account_round" || browser.StateSeq == 0
		browser, err = s.waitForBrowserStop(r.Context(), browserID, browser.StateSeq, expectSeqIncrease)
		if err != nil {
			s.writeNodeActionError(w, http.StatusGatewayTimeout, "browser seal timed out", "wait-for-browser-stop-for-move", browserID, err)
			return
		}
	}
	capsuleSHA := ""
	if browser.StateSeq > 0 {
		path := filepath.Join(s.cfg.Dir, "capsules", browserID, fmt.Sprintf("seq-%020d.bpbundle", browser.StateSeq))
		file, err := os.Open(path)
		if err != nil {
			s.writeNodeActionError(w, http.StatusNotFound, "sealed capsule unavailable", "open-sealed-capsule", browserID, err)
			return
		}
		hasher := sha256.New()
		if _, err := io.Copy(hasher, file); err != nil {
			file.Close()
			s.writeNodeActionError(w, http.StatusInternalServerError, "sealed capsule read failed", "read-sealed-capsule", browserID, err)
			return
		}
		if err := file.Close(); err != nil {
			s.writeNodeActionError(w, http.StatusInternalServerError, "sealed capsule read failed", "close-sealed-capsule", browserID, err)
			return
		}
		capsuleSHA = hex.EncodeToString(hasher.Sum(nil))
		client, enrollment, err := s.centerSyncClient()
		if err != nil {
			http.Error(w, "center synchronization unavailable", http.StatusBadGateway)
			return
		}
		if err := s.uploadCenterOutbox(client, enrollment); err != nil {
			s.writeNodeActionError(w, http.StatusBadGateway, "capsule upload failed", "upload-center-outbox-for-move", browserID, err)
			return
		}
	}
	if err := s.manager.ObserveEpoch(browserID, request.NextEpoch, false); err != nil {
		http.Error(w, "browser fencing failed", http.StatusConflict)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		StateSeq      uint64 `json:"state_seq"`
		CapsuleSHA256 string `json:"capsule_sha256"`
	}{StateSeq: browser.StateSeq, CapsuleSHA256: capsuleSHA})
}

func (s *Server) centerActivateCapsule(w http.ResponseWriter, r *http.Request, browserID string) {
	var request struct {
		OwnerEpoch    uint64             `json:"owner_epoch"`
		StateSeq      uint64             `json:"state_seq"`
		ResumeSeq     uint64             `json:"resume_seq,omitempty"`
		ConfigRev     uint64             `json:"config_rev"`
		DEKHex        string             `json:"dek_hex"`
		DisplayDriver string             `json:"display_driver"`
		Browser       *dispatchedBrowser `json:"browser,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid activation request", http.StatusBadRequest)
		return
	}
	if s.manager.IsRunning(browserID) {
		http.Error(w, "browser is currently running; stop before restore", http.StatusConflict)
		return
	}
	existing, existingErr := s.store.LoadBrowser(browserID)
	if existingErr == nil {
		if existing.RunState != "stopped" {
			http.Error(w, "browser is currently running; stop before restore", http.StatusConflict)
			return
		}
	}
	if existingErr != nil && !errors.Is(existingErr, sql.ErrNoRows) {
		s.writeNodeActionError(w, http.StatusInternalServerError, "browser state unavailable", "load-browser-state-for-activation", browserID, existingErr)
		return
	}
	if request.StateSeq == 0 {
		if request.Browser != nil {
			request.Browser.OwnerEpoch = request.OwnerEpoch
			request.Browser.BrowserID = browserID
			request.Browser.DisplayDriver = s.activationDisplayDriver(request.DisplayDriver, request.Browser.DisplayDriver)
			config, err := s.dispatchedConfig(*request.Browser)
			if err != nil {
				http.Error(w, "invalid browser configuration", http.StatusBadRequest)
				return
			}
			if err := s.store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: browserID, OwnerEpoch: request.OwnerEpoch,
				ConfigRev: request.ConfigRev, RunState: "stopped", Fenced: false, Config: config}); err != nil {
				s.writeNodeActionError(w, http.StatusConflict, "browser activation failed", "upsert-imported-browser", browserID, err)
				return
			}
		}
		writeManagedBrowserState(w, s, browserID)
		return
	}
	dek, err := hex.DecodeString(request.DEKHex)
	if err != nil {
		http.Error(w, "invalid capsule key", http.StatusBadRequest)
		return
	}
	defer clear(dek)
	client, enrollment, err := s.centerSyncClient()
	if err != nil {
		s.writeNodeActionError(w, http.StatusBadGateway, "center connection unavailable", "open-center-connection", browserID, err)
		return
	}
	capsuleURL := strings.TrimRight(enrollment.MTLSURL, "/") + "/api/v3/capsules/" + browserID + "/" + strconv.FormatUint(request.StateSeq, 10)
	capsuleRequest, err := http.NewRequestWithContext(r.Context(), http.MethodGet, capsuleURL, nil)
	if err != nil {
		s.writeNodeActionError(w, http.StatusBadGateway, "capsule request failed", "create-capsule-request", browserID, err)
		return
	}
	response, err := client.Do(capsuleRequest)
	if err != nil {
		s.writeNodeActionError(w, http.StatusBadGateway, "capsule download failed", "download-capsule", browserID, err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		s.writeNodeActionError(w, http.StatusBadGateway, "capsule unavailable", "download-capsule", browserID, fmt.Errorf("center returned HTTP %d", response.StatusCode))
		return
	}
	capsuleDir := filepath.Join(s.cfg.Dir, "capsules", browserID)
	if err := osutil.EnsurePrivateDir(capsuleDir); err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule directory unavailable", "create-capsule-directory", browserID, err)
		return
	}
	path := filepath.Join(capsuleDir, fmt.Sprintf("seq-%020d.bpbundle", request.StateSeq))
	file, err := os.Create(path)
	if err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule save failed", "save-capsule", browserID, err)
		return
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(file, hasher), response.Body)
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule save failed", "save-capsule", browserID, copyErr)
		return
	}
	if syncErr != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule save failed", "sync-capsule", browserID, syncErr)
		return
	}
	if closeErr != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule save failed", "close-capsule", browserID, closeErr)
		return
	}
	capsuleFile, err := os.Open(path)
	if err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule read failed", "open-capsule", browserID, err)
		return
	}
	header, err := capsule.InspectHeader(capsuleFile)
	if err != nil || header.BrowserID != browserID || header.StateSeq != request.StateSeq {
		capsuleFile.Close()
		if err == nil {
			err = errors.New("capsule header does not match requested browser and sequence")
		}
		s.writeNodeActionError(w, http.StatusConflict, "capsule header rejected", "inspect-capsule-header", browserID, err)
		return
	}
	if _, err := capsuleFile.Seek(0, io.SeekStart); err != nil {
		capsuleFile.Close()
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule seek failed", "seek-capsule", browserID, err)
		return
	}
	profileDir := filepath.Join(s.cfg.Dir, "profiles", browserID)
	if err := osutil.EnsurePrivateDir(filepath.Dir(profileDir)); err != nil {
		capsuleFile.Close()
		s.writeNodeActionError(w, http.StatusInternalServerError, "profile directory unavailable", "create-profile-directory", browserID, err)
		return
	}
	opened, err := capsule.OpenWithDEK(capsuleFile, dek, profileDir, capsule.Limits{})
	capsuleFile.Close()
	if err != nil {
		cleanupErr := os.RemoveAll(profileDir)
		s.writeNodeActionError(w, http.StatusConflict, "capsule key rejected", "open-capsule-with-dek", browserID, errors.Join(err, cleanupErr))
		return
	}
	manifest := opened.Manifest
	fingerprint := string(manifest.Fingerprint)
	if !json.Valid([]byte(fingerprint)) {
		fingerprint = "{}"
	}
	policy := string(manifest.Policy)
	if !json.Valid([]byte(policy)) {
		policy = "{}"
	}
	var fields struct {
		CacheMode   string `json:"cache_mode"`
		LeasePolicy string `json:"lease_policy"`
	}
	_ = json.Unmarshal([]byte(policy), &fields)
	if manifest.CacheMode != "" {
		fields.CacheMode = manifest.CacheMode
	}
	if manifest.LeasePolicy != "" {
		fields.LeasePolicy = manifest.LeasePolicy
	}
	displayDriver := s.activationDisplayDriver(request.DisplayDriver, "")
	if fields.CacheMode != "ephemeral_cache" {
		fields.CacheMode = "local_cached"
	}
	if fields.LeasePolicy != "strict_lease" {
		fields.LeasePolicy = "offline_autonomous"
	}
	if manifest.Tags == nil {
		manifest.Tags = []string{}
	}
	var proxy proxyConfig
	var proxyCipher []byte
	if manifest.Proxy != "" && json.Unmarshal([]byte(manifest.Proxy), &proxy) == nil {
		proxyCipher, err = s.sealProxy(proxy)
		if err != nil {
			s.writeNodeActionError(w, http.StatusInternalServerError, "proxy restore failed", "seal-imported-proxy", browserID, err)
			return
		}
	}
	tagsJSON, _ := json.Marshal(manifest.Tags)
	effectiveSeq := request.StateSeq
	if request.ResumeSeq > effectiveSeq {
		effectiveSeq = request.ResumeSeq
	}
	if err := s.store.UpsertImportedBrowser(sqlstore.NodeBrowser{ID: browserID, OwnerEpoch: request.OwnerEpoch, StateSeq: effectiveSeq,
		ConfigRev: request.ConfigRev, RunState: "stopped", Fenced: false, Config: sqlstore.BrowserConfig{Name: manifest.Name,
			Engine: manifest.Engine, EngineVersion: manifest.EngineVersion, DisplayDriver: displayDriver, CacheMode: fields.CacheMode,
			LeasePolicy: fields.LeasePolicy, ProxyCipher: proxyCipher, FingerprintJSON: fingerprint, ResinJSON: string(manifest.ResinState),
			PolicyJSON: policy, TagsJSON: string(tagsJSON), Notes: manifest.Notes}}); err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "browser activation failed", "upsert-imported-browser", browserID, err)
		return
	}
	if err := s.manager.PrepareOpenedCapsule(browserID, profileDir, policy, opened); err != nil {
		cleanupErr := os.RemoveAll(profileDir)
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule session preparation failed", "prepare-opened-capsule", browserID, errors.Join(err, cleanupErr))
		return
	}
	capsuleSeq := request.StateSeq
	capsulePath := path
	capsuleSHA := hex.EncodeToString(hasher.Sum(nil))
	if fields.CacheMode == "ephemeral_cache" {
		capsulePath, capsuleSHA, err = s.manager.SealImportedLocalCapsule(browserID, profileDir, effectiveSeq)
		if err != nil {
			cleanupErr := os.RemoveAll(profileDir)
			s.writeNodeActionError(w, http.StatusInternalServerError, "local capsule reseal failed", "seal-imported-local-capsule", browserID, errors.Join(err, cleanupErr))
			return
		}
		capsuleSeq = effectiveSeq
		if effectiveSeq != request.StateSeq {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				cleanupErr := os.RemoveAll(profileDir)
				s.writeNodeActionError(w, http.StatusInternalServerError, "old capsule cleanup failed", "remove-old-capsule", browserID, errors.Join(err, cleanupErr))
				return
			}
		}
	}
	if err := s.store.AddImportedCapsule(sqlstore.CapsuleRecord{BrowserID: browserID, StateSeq: capsuleSeq, Path: capsulePath,
		SHA256: capsuleSHA, CreatedAt: time.Now().Unix()}); err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "capsule index failed", "add-imported-capsule", browserID, err)
		return
	}
	if fields.CacheMode == "ephemeral_cache" {
		if err := os.RemoveAll(profileDir); err != nil {
			s.writeNodeActionError(w, http.StatusInternalServerError, "profile cleanup failed", "remove-imported-profile", browserID, err)
			return
		}
	}
	writeManagedBrowserState(w, s, browserID)
}

func (s *Server) activationDisplayDriver(requested, current string) string {
	available := s.availableDisplayDrivers()
	if requested == "" {
		if len(available) > 0 {
			return available[0]
		}
		return "selkies"
	}
	preferred := requested
	if preferred != "xvnc" && preferred != "selkies" && preferred != "direct" {
		preferred = current
	}
	if preferred == "" {
		if len(available) > 0 {
			return available[0]
		}
		return "selkies"
	}
	if len(available) == 0 {
		return preferred
	}
	for _, driver := range available {
		if driver == preferred {
			return preferred
		}
	}
	return available[0]
}

func (s *Server) browserSnapshotJSON(browser sqlstore.NodeBrowser) string {
	policy := noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON)
	roundStatus, _ := s.manager.AccountRoundStatus(browser.ID)
	pinned, _ := s.store.ListPinnedSnapshots(browser.ID)
	var fingerprint noderuntime.FingerprintConfig
	_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
	var tags []string
	_ = json.Unmarshal([]byte(browser.Config.TagsJSON), &tags)
	collabState := s.GetCollabState(browser.ID)
	proxySummary := "direct"
	if len(browser.Config.ProxyCipher) != 0 {
		proxySummary = "configured proxy"
		if encoded, err := s.store.OpenSecret(browser.Config.ProxyCipher); err == nil {
			var proxy proxyConfig
			if json.Unmarshal([]byte(encoded), &proxy) == nil {
				proxySummary = string(proxy.Mode) + " " + proxy.UpstreamAddr
			}
		}
	}
	encoded, _ := json.Marshal(struct {
		Name                 string                       `json:"name"`
		Engine               string                       `json:"engine"`
		EngineVersion        string                       `json:"engine_version"`
		DisplayDriver        string                       `json:"display_driver"`
		RegionID             string                       `json:"region_id"`
		RegionName           string                       `json:"region_name"`
		Timezone             string                       `json:"timezone"`
		OSPersona            string                       `json:"os_persona"`
		DisplayID            string                       `json:"display_id"`
		DisplayModeName      string                       `json:"display_mode_name"`
		Resolution           string                       `json:"resolution"`
		ProxySummary         string                       `json:"proxy_summary"`
		CacheMode            string                       `json:"cache_mode"`
		RunState             string                       `json:"run_state"`
		Tags                 []string                     `json:"tags"`
		Notes                string                       `json:"notes"`
		PolicyJSON           string                       `json:"policy_json"`
		StartURL             string                       `json:"start_url"`
		SessionMode          string                       `json:"session_mode"`
		IdleMode             string                       `json:"idle_mode"`
		IdleMinutes          int                          `json:"idle_minutes"`
		CacheLimitMode       string                       `json:"cache_limit_mode"`
		CacheLimitMiB        int                          `json:"cache_limit_mib"`
		DiskWarnMode         string                       `json:"disk_warn_mode,omitempty"`
		DiskWarnMiB          int                          `json:"disk_warn_mib,omitempty"`
		AccountPoolFolder    string                       `json:"account_pool_folder"`
		Accounts             []noderuntime.BrowserAccount `json:"accounts"`
		ProfileDiskMiB       uint64                       `json:"profile_disk_mib"`
		ProcessMemMiB        uint64                       `json:"process_mem_mib"`
		ActiveRound          bool                         `json:"active_round"`
		PinnedSnapshotsCount int                          `json:"pinned_snapshots_count"`
		CollabState          noderuntime.CollabState      `json:"collab_state"`
	}{Name: browser.Config.Name, Engine: browser.Config.Engine, EngineVersion: browser.Config.EngineVersion,
		DisplayDriver: browser.Config.DisplayDriver, RegionID: fingerprint.Region.ID, RegionName: fingerprint.Region.Name,
		Timezone: fingerprint.Region.Timezone, OSPersona: fingerprint.OSPersona, DisplayID: fingerprint.Display.ID,
		DisplayModeName: fingerprint.Display.Name, Resolution: fmt.Sprintf("%dx%d", fingerprint.Display.Width, fingerprint.Display.Height),
		ProxySummary: proxySummary, CacheMode: browser.Config.CacheMode, RunState: browser.RunState, Tags: tags, Notes: browser.Config.Notes,
		PolicyJSON: browser.Config.PolicyJSON, StartURL: policy.StartURL,
		SessionMode: policy.SessionMode, IdleMode: policy.IdleMode, IdleMinutes: policy.IdleMinutes,
		CacheLimitMode: policy.CacheLimitMode, CacheLimitMiB: policy.CacheLimitMiB,
		DiskWarnMode: policy.DiskWarnMode, DiskWarnMiB: policy.DiskWarnMiB,
		AccountPoolFolder: policy.AccountPoolFolder, Accounts: policy.Accounts,
		ProfileDiskMiB: osutil.DirSizeMiB(filepath.Join(s.cfg.Dir, "profiles", browser.ID)),
		ProcessMemMiB:  s.manager.ProcessMemMiB(browser.ID),
		ActiveRound:    roundStatus.Active, PinnedSnapshotsCount: len(pinned), CollabState: collabState})
	return string(encoded)
}

func (s *Server) centerSyncClient() (*http.Client, centerEnrollment, error) {
	encoded, err := s.store.GetSetting("enrollment_json")
	if err != nil {
		return nil, centerEnrollment{}, err
	}
	var enrollment centerEnrollment
	if err := json.Unmarshal([]byte(encoded), &enrollment); err != nil {
		return nil, centerEnrollment{}, err
	}
	client, err := s.cachedCenterHTTPClient(enrollment)
	return client, enrollment, err
}

func writeNodeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
