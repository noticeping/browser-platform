package nodeweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
)

type centerEnrollment struct {
	CenterURL      string `json:"center_url,omitempty"`
	NodeID         string `json:"node_id"`
	SigPubKey      string `json:"sig_public_key,omitempty"`
	Enrolled       int64  `json:"enrolled_at,omitempty"`
	MTLSURL        string `json:"mtls_url"`
	CertSerial     string `json:"cert_serial"`
	CertPEM        string `json:"cert_pem"`
	KeyCipher      []byte `json:"key_cipher"`
	CACertPEM      string `json:"ca_cert_pem"`
	CenterVaultPub string `json:"center_vault_pub_hex"`
}

type centerHeartbeatRequest struct {
	CertSerial   string                   `json:"cert_serial"`
	Capabilities centerNodeCapabilities   `json:"capabilities"`
	Browsers     []centerHeartbeatBrowser `json:"browsers"`
}

type centerNodeCapabilities struct {
	Backend                string                              `json:"backend"`
	GOOS                   string                              `json:"goos"`
	GOARCH                 string                              `json:"goarch"`
	DisplayDrivers         []string                            `json:"display_drivers"`
	AutomationCapabilities *noderuntime.AutomationCapabilities `json:"automation_capabilities,omitempty"`
	InstalledEngines       []InstalledEngineSummary            `json:"installed_engines"`
	ActiveBrowsers         int                                 `json:"active_browsers"`
	MemTotalMiB            uint64                              `json:"mem_total_mib"`
	MemUsedMiB             uint64                              `json:"mem_used_mib"`
	DiskTotalMiB           uint64                              `json:"disk_total_mib"`
	DiskUsedMiB            uint64                              `json:"disk_used_mib"`
	NodeVersion            string                              `json:"node_version,omitempty"`
	NodeCommit             string                              `json:"node_commit,omitempty"`
	DeployMode             string                              `json:"deploy_mode,omitempty"`
	BinDir                 string                              `json:"bin_dir,omitempty"`
	SelfUpdateSupported    bool                                `json:"self_update_supported,omitempty"`
	SelfUpdateReason       string                              `json:"self_update_reason,omitempty"`
	TLSListenAddr          string                              `json:"tls_listen_addr,omitempty"`
	TLSCertHost            string                              `json:"tls_cert_host,omitempty"`
	TLSCertState           string                              `json:"tls_cert_state,omitempty"`
	TLSCertNotAfter        int64                               `json:"tls_cert_not_after_unix,omitempty"`
	TLSCertError           string                              `json:"tls_cert_error,omitempty"`
	AllowProxyJump         bool                                `json:"allow_proxy_jump,omitempty"`
	DockerImages           []noderuntime.DockerImageInfo       `json:"docker_images,omitempty"`
}

type InstalledEngineSummary struct {
	Engine  string `json:"engine"`
	Version string `json:"version"`
}

type centerHeartbeatBrowser struct {
	BrowserID    string `json:"browser_id"`
	OwnerEpoch   uint64 `json:"owner_epoch"`
	MaxSeenEpoch uint64 `json:"max_seen_epoch"`
	ConfigRev    uint64 `json:"config_rev"`
	StateSeq     uint64 `json:"state_seq"`
	LeasePolicy  string `json:"lease_policy"`
	Running      *bool  `json:"running"`
	SnapshotJSON string `json:"snapshot_json,omitempty"`
}

type centerHeartbeatResponse struct {
	FencedBrowsers           []string                  `json:"fenced_browsers"`
	PendingBrowsers          []dispatchedBrowser       `json:"pending_browsers"`
	PendingCert              *centerPendingCertificate `json:"pending_cert"`
	CenterVaultPub           string                    `json:"center_vault_pub_hex"`
	CenterOrigin             string                    `json:"center_origin,omitempty"`
	DirectOrigin             *string                   `json:"direct_origin,omitempty"`
	ManagedTLS               *ManagedTLSConfig         `json:"managed_tls,omitempty"`
	AllowProxyJump           *bool                     `json:"allow_proxy_jump,omitempty"`
	HeartbeatIntervalSeconds int                       `json:"heartbeat_interval_seconds,omitempty"`
	NeedSnapshots            []string                  `json:"need_snapshots,omitempty"`
}

type centerPendingCertificate struct {
	Serial  string `json:"serial"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

var enrollmentPollInterval = 2 * time.Second

func (s *Server) startCenterSync() {
	enrollment, enrolled := s.loadValidEnrollment()
	if !enrolled {
		s.syncWG.Add(1)
		go func() {
			defer s.syncWG.Done()
			s.waitEnrollmentAndSync()
		}()
		return
	}
	s.applyEnrollmentVaultKey(enrollment)
	s.startCenterTunnelPool()
	s.syncWG.Add(1)
	go func() {
		defer s.syncWG.Done()
		s.centerSyncLoop()
	}()
}

func (s *Server) loadValidEnrollment() (centerEnrollment, bool) {
	encoded, err := s.store.GetSetting("enrollment_json")
	if err != nil {
		return centerEnrollment{}, false
	}
	var enrollment centerEnrollment
	if json.Unmarshal([]byte(encoded), &enrollment) != nil {
		return centerEnrollment{}, false
	}
	if enrollment.MTLSURL == "" || enrollment.CertPEM == "" || enrollment.CACertPEM == "" || len(enrollment.KeyCipher) == 0 {
		return centerEnrollment{}, false
	}
	return enrollment, true
}

func (s *Server) applyEnrollmentVaultKey(enrollment centerEnrollment) {
	centerPub, err := hex.DecodeString(enrollment.CenterVaultPub)
	if err == nil && len(centerPub) == 32 {
		s.manager.SetCenterPublicKey(centerPub)
	}
}

func (s *Server) waitEnrollmentAndSync() {
	ticker := time.NewTicker(enrollmentPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopSync:
			return
		case <-ticker.C:
			enrollment, enrolled := s.loadValidEnrollment()
			if !enrolled || s.syncCtx.Err() != nil {
				continue
			}
			s.applyEnrollmentVaultKey(enrollment)
			s.startCenterTunnelPool()
			s.centerSyncLoop()
			return
		}
	}
}

func (s *Server) centerSyncLoop() {
	heartbeatTimer := time.NewTimer(0)
	defer heartbeatTimer.Stop()
	debounceTimer := time.NewTimer(time.Hour)
	stopSyncTimer(debounceTimer)
	defer debounceTimer.Stop()
	debouncePending := false
	for {
		select {
		case <-s.stopSync:
			return
		case <-s.heartbeatIntervalChanged:
			resetSyncTimer(heartbeatTimer, s.currentHeartbeatInterval())
		case <-s.centerSyncNotify:
			debouncePending = true
			resetSyncTimer(debounceTimer, 200*time.Millisecond)
		case <-debounceTimer.C:
			debouncePending = false
			_ = s.syncCenterOnce()
			resetSyncTimer(heartbeatTimer, s.currentHeartbeatInterval())
		case <-heartbeatTimer.C:
			if debouncePending {
				stopSyncTimer(debounceTimer)
				debouncePending = false
			}
			_ = s.syncCenterOnce()
			resetSyncTimer(heartbeatTimer, s.currentHeartbeatInterval())
		}
	}
}

func resetSyncTimer(timer *time.Timer, interval time.Duration) {
	stopSyncTimer(timer)
	timer.Reset(interval)
}

func stopSyncTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func (s *Server) currentHeartbeatInterval() time.Duration {
	s.heartbeatIntervalMu.RLock()
	defer s.heartbeatIntervalMu.RUnlock()
	return s.heartbeatInterval
}

func (s *Server) setCenterSyncInterval(seconds int) {
	interval := time.Duration(seconds) * time.Second
	s.heartbeatIntervalMu.Lock()
	changed := s.heartbeatInterval != interval
	s.heartbeatInterval = interval
	s.heartbeatIntervalMu.Unlock()
	if !changed {
		return
	}
	select {
	case s.heartbeatIntervalChanged <- struct{}{}:
	default:
	}
}

func (s *Server) notifyCenterSync() {
	select {
	case s.centerSyncNotify <- struct{}{}:
	default:
	}
}

func (s *Server) buildHeartbeatRequest(certSerial string, browsers []sqlstore.NodeBrowser, engines []sqlstore.EngineRecord) (centerHeartbeatRequest, map[string]struct{}, map[string][32]byte) {
	stats := osutil.HostStats(s.cfg.Dir)
	caps := s.updater.Capabilities()
	request := centerHeartbeatRequest{
		CertSerial: certSerial,
		Capabilities: centerNodeCapabilities{
			Backend: s.cfg.Backend, GOOS: caps.GOOS, GOARCH: caps.GOARCH,
			DisplayDrivers: s.availableDisplayDrivers(), InstalledEngines: make([]InstalledEngineSummary, 0, len(engines)),
			MemTotalMiB: stats.MemTotalMiB, MemUsedMiB: stats.MemUsedMiB, DiskTotalMiB: stats.DiskTotalMiB, DiskUsedMiB: stats.DiskUsedMiB,
			NodeVersion: caps.Version, NodeCommit: caps.Commit, DeployMode: caps.DeployMode, BinDir: caps.BinDir,
			SelfUpdateSupported: caps.Supported, SelfUpdateReason: caps.Reason,
			TLSListenAddr: s.cfg.TLSListen,
			AllowProxyJump: s.jump.Enabled(),
		},
		Browsers: make([]centerHeartbeatBrowser, 0, len(browsers)),
	}
	if s.sessions != nil {
		automationCapabilities := s.sessions.Capabilities(s.availableDisplayDrivers())
		request.Capabilities.AutomationCapabilities = &automationCapabilities
	}
	if s.tlsManager != nil {
		tlsStatus := s.TLSStatus()
		request.Capabilities.TLSCertHost = tlsStatus.Host
		request.Capabilities.TLSCertState = tlsStatus.State
		request.Capabilities.TLSCertNotAfter = tlsStatus.NotAfter
		request.Capabilities.TLSCertError = tlsStatus.LastError
	}
	if inspector, ok := s.cfg.RuntimeBackend.(interface {
		InspectConfiguredImages(context.Context) []noderuntime.DockerImageInfo
	}); ok {
		inspectCtx, cancel := context.WithTimeout(s.syncCtx, 3*time.Second)
		request.Capabilities.DockerImages = inspector.InspectConfiguredImages(inspectCtx)
		cancel()
	}
	currentSnapshots := make(map[string]struct{}, len(browsers))
	sentSnapshots := make(map[string][32]byte)
	for _, engine := range engines {
		request.Capabilities.InstalledEngines = append(request.Capabilities.InstalledEngines, InstalledEngineSummary{Engine: engine.Engine, Version: engine.Version})
	}
	for _, browser := range browsers {
		currentSnapshots[browser.ID] = struct{}{}
		isRunning := browser.RunState == "running"
		if isRunning {
			request.Capabilities.ActiveBrowsers++
		}
		snapshotJSON := s.browserSnapshotJSON(browser)
		snapshotHash := sha256.Sum256([]byte(snapshotJSON))
		report := centerHeartbeatBrowser{
			BrowserID: browser.ID, OwnerEpoch: browser.OwnerEpoch, MaxSeenEpoch: browser.OwnerEpoch,
			ConfigRev: browser.ConfigRev, StateSeq: browser.StateSeq, LeasePolicy: browser.Config.LeasePolicy,
			Running: &isRunning,
		}
		if previousHash, ok := s.lastSentSnapshots[browser.ID]; !ok || previousHash != snapshotHash {
			report.SnapshotJSON = snapshotJSON
			sentSnapshots[browser.ID] = snapshotHash
		}
		request.Browsers = append(request.Browsers, report)
	}
	return request, currentSnapshots, sentSnapshots
}

func (s *Server) syncCenterOnce() (syncErr error) {
	defer func() {
		if syncErr != nil && !errors.Is(syncErr, sql.ErrNoRows) && !errors.Is(syncErr, context.Canceled) {
			s.errLog.Printf("node: center sync failed err=%s", osutil.SanitizeErrorDetail(syncErr.Error(), 180))
		}
	}()
	s.centerSyncMu.Lock()
	defer s.centerSyncMu.Unlock()
	encoded, err := s.store.GetSetting("enrollment_json")
	if err != nil {
		return err
	}
	var enrollment centerEnrollment
	if err := json.Unmarshal([]byte(encoded), &enrollment); err != nil {
		return err
	}
	client, err := s.cachedCenterHTTPClient(enrollment)
	if err != nil {
		return err
	}
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		return err
	}
	engines, err := s.store.ListEngines()
	if err != nil {
		return err
	}
	requestData, currentSnapshots, sentSnapshots := s.buildHeartbeatRequest(enrollment.CertSerial, browsers, engines)
	body, err := json.Marshal(requestData)
	if err != nil {
		return err
	}
	heartbeatURL := strings.TrimRight(enrollment.MTLSURL, "/") + "/api/v3/nodes/" + enrollment.NodeID + "/heartbeat"
	requestContext, cancelRequest := context.WithTimeout(s.syncCtx, 20*time.Second)
	defer cancelRequest()
	request, err := http.NewRequestWithContext(requestContext, http.MethodPost, heartbeatURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		response.Body.Close()
		return fmt.Errorf("center heartbeat returned HTTP %d", response.StatusCode)
	}
	for browserID, snapshotHash := range sentSnapshots {
		s.lastSentSnapshots[browserID] = snapshotHash
	}
	for browserID := range s.lastSentSnapshots {
		if _, exists := currentSnapshots[browserID]; !exists {
			delete(s.lastSentSnapshots, browserID)
		}
	}
	var heartbeat centerHeartbeatResponse
	err = json.NewDecoder(response.Body).Decode(&heartbeat)
	response.Body.Close()
	if err != nil {
		return err
	}
	if origin := normalizeHTTPOrigin(heartbeat.CenterOrigin); origin != "" {
		currentCenterOrigin, settingErr := s.store.GetSetting("center_origin")
		if errors.Is(settingErr, sql.ErrNoRows) {
			currentCenterOrigin = ""
		}
		if settingErr != nil && !errors.Is(settingErr, sql.ErrNoRows) {
			return settingErr
		}
		if origin != currentCenterOrigin {
			if err := s.store.SetSetting("center_origin", origin); err != nil {
				return err
			}
		}
	}
	if heartbeat.DirectOrigin != nil {
		currentOrigin, settingErr := s.store.GetSetting("direct_origin")
		if errors.Is(settingErr, sql.ErrNoRows) {
			currentOrigin = ""
		}
		if settingErr != nil && !errors.Is(settingErr, sql.ErrNoRows) {
			return settingErr
		}
		desiredOrigin := strings.TrimRight(strings.TrimSpace(*heartbeat.DirectOrigin), "/")
		if desiredOrigin != currentOrigin {
			if err := s.applyDirectOrigin(*heartbeat.DirectOrigin); err != nil {
				return err
			}
		}
	}
	if heartbeat.ManagedTLS != nil {
		currentTLS, settingErr := s.store.GetSetting("managed_tls_json")
		if errors.Is(settingErr, sql.ErrNoRows) {
			currentTLS = ""
		}
		if settingErr != nil && !errors.Is(settingErr, sql.ErrNoRows) {
			return settingErr
		}
		desiredTLS := normalizeManagedTLSConfig(*heartbeat.ManagedTLS)
		encodedTLS := ""
		if desiredTLS.Host != "" {
			encoded, err := json.Marshal(desiredTLS)
			if err != nil {
				return err
			}
			encodedTLS = string(encoded)
		}
		if encodedTLS != currentTLS {
			if err := s.applyManagedTLS(desiredTLS); err != nil {
				return err
			}
		}
	}
	if heartbeat.AllowProxyJump != nil && *heartbeat.AllowProxyJump != s.jump.Enabled() {
		if err := s.applyProxyJumpEnabled(*heartbeat.AllowProxyJump); err != nil {
			return err
		}
	}
	for _, browserID := range heartbeat.NeedSnapshots {
		delete(s.lastSentSnapshots, browserID)
	}
	if len(heartbeat.NeedSnapshots) > 0 {
		s.notifyCenterSync()
	}
	if heartbeat.HeartbeatIntervalSeconds != 0 {
		if heartbeat.HeartbeatIntervalSeconds < noderuntime.MinHeartbeatIntervalSeconds || heartbeat.HeartbeatIntervalSeconds > noderuntime.MaxHeartbeatIntervalSeconds {
			return fmt.Errorf("center heartbeat interval %d is invalid", heartbeat.HeartbeatIntervalSeconds)
		}
		if heartbeat.HeartbeatIntervalSeconds != int(s.currentHeartbeatInterval()/time.Second) {
			defaultsJSON, settingErr := s.store.GetSetting("browser_defaults_json")
			defaults := noderuntime.ParseBrowserDefaults("")
			if settingErr == nil {
				defaults = noderuntime.ParseBrowserDefaults(defaultsJSON)
			}
			if settingErr != nil && !errors.Is(settingErr, sql.ErrNoRows) {
				return settingErr
			}
			defaults.HeartbeatIntervalSeconds = heartbeat.HeartbeatIntervalSeconds
			encodedDefaults, err := json.Marshal(defaults)
			if err != nil {
				return err
			}
			if err := s.store.SetSetting("browser_defaults_json", string(encodedDefaults)); err != nil {
				return err
			}
			s.setCenterSyncInterval(heartbeat.HeartbeatIntervalSeconds)
		}
	}
	for _, browserID := range heartbeat.FencedBrowsers {
		browser, err := s.store.LoadBrowser(browserID)
		if err != nil {
			continue
		}
		_ = s.manager.ObserveEpoch(browserID, browser.OwnerEpoch+1, false)
	}
	for _, pending := range heartbeat.PendingBrowsers {
		if _, err := s.createDispatchedBrowser(pending); err != nil {
			return err
		}
		s.notifyCenterSync()
	}
	if heartbeat.CenterVaultPub != "" && enrollment.CenterVaultPub != heartbeat.CenterVaultPub {
		centerPub, decErr := hex.DecodeString(heartbeat.CenterVaultPub)
		if decErr == nil && len(centerPub) == 32 {
			s.manager.SetCenterPublicKey(centerPub)
			enrollment.CenterVaultPub = heartbeat.CenterVaultPub
			if updated, marErr := json.Marshal(enrollment); marErr == nil {
				_ = s.store.SetSetting("enrollment_json", string(updated))
			}
		}
	}
	if heartbeat.PendingCert != nil {
		sealed, err := s.store.SealSecret(heartbeat.PendingCert.KeyPEM)
		if err != nil {
			return err
		}
		enrollment.CertSerial = heartbeat.PendingCert.Serial
		enrollment.CertPEM = heartbeat.PendingCert.CertPEM
		enrollment.KeyCipher = sealed
		updated, err := json.Marshal(enrollment)
		if err != nil {
			return err
		}
		if err := s.store.SetSetting("enrollment_json", string(updated)); err != nil {
			return err
		}
		client, err = s.cachedCenterHTTPClient(enrollment)
		if err != nil {
			return err
		}
		ackBody, err := json.Marshal(struct {
			CertSerial string `json:"cert_serial"`
		}{CertSerial: heartbeat.PendingCert.Serial})
		if err != nil {
			return err
		}
		ackURL := strings.TrimRight(enrollment.MTLSURL, "/") + "/api/v3/nodes/" + enrollment.NodeID + "/cert-ack"
		ackContext, cancelAck := context.WithTimeout(s.syncCtx, 20*time.Second)
		defer cancelAck()
		ackRequest, err := http.NewRequestWithContext(ackContext, http.MethodPost, ackURL, bytes.NewReader(ackBody))
		if err != nil {
			return err
		}
		ackRequest.Header.Set("Content-Type", "application/json")
		ackResponse, err := client.Do(ackRequest)
		if err != nil {
			return err
		}
		ackResponse.Body.Close()
		if ackResponse.StatusCode < http.StatusOK || ackResponse.StatusCode >= http.StatusMultipleChoices {
			return fmt.Errorf("center certificate acknowledgement returned HTTP %d", ackResponse.StatusCode)
		}
	}
	return s.uploadCenterOutbox(client, enrollment)
}

func (s *Server) centerHTTPClient(enrollment centerEnrollment) (*http.Client, error) {
	keyPEM, err := s.store.OpenSecret(enrollment.KeyCipher)
	if err != nil {
		return nil, err
	}
	certificate, err := tls.X509KeyPair([]byte(enrollment.CertPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(enrollment.CACertPEM)) {
		return nil, fmt.Errorf("center CA certificate is invalid")
	}
	return &http.Client{Transport: &http.Transport{IdleConnTimeout: 6 * time.Minute, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: "bp-center", Certificates: []tls.Certificate{certificate}, RootCAs: roots,
	}}}, nil
}

func (s *Server) cachedCenterHTTPClient(enrollment centerEnrollment) (*http.Client, error) {
	key := enrollment.MTLSURL + "\x00" + enrollment.CertSerial
	s.syncClientMu.Lock()
	defer s.syncClientMu.Unlock()
	if s.syncClient != nil && s.syncClientKey == key {
		return s.syncClient, nil
	}
	client, err := s.centerHTTPClient(enrollment)
	if err != nil {
		return nil, err
	}
	if s.syncClient != nil {
		s.syncClient.CloseIdleConnections()
	}
	s.syncClient = client
	s.syncClientKey = key
	return client, nil
}

func (s *Server) uploadCenterOutbox(client *http.Client, enrollment centerEnrollment) (uploadErr error) {
	defer func() {
		if uploadErr != nil {
			s.errLog.Printf("node: center capsule upload failed err=%s", osutil.SanitizeErrorDetail(uploadErr.Error(), 180))
		}
	}()
	records, err := s.store.PendingCenterOutbox()
	if err != nil {
		return err
	}
	for _, record := range records {
		file, err := os.Open(record.Path)
		if errors.Is(err, os.ErrNotExist) {
			_ = s.store.MarkOutboxCenterSynced(record.BrowserID, record.StateSeq)
			continue
		}
		if err != nil {
			return err
		}
		capsuleURL := strings.TrimRight(enrollment.MTLSURL, "/") + "/api/v3/capsules/" + record.BrowserID + "/" + fmt.Sprint(record.StateSeq)
		requestContext, cancelRequest := context.WithTimeout(s.syncCtx, 20*time.Second)
		request, err := http.NewRequestWithContext(requestContext, http.MethodPut, capsuleURL, file)
		if err != nil {
			cancelRequest()
			file.Close()
			return err
		}
		response, err := client.Do(request)
		cancelRequest()
		file.Close()
		if err != nil {
			return err
		}
		response.Body.Close()
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusConflict {
			_ = s.store.MarkOutboxCenterSynced(record.BrowserID, record.StateSeq)
			continue
		}
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			return fmt.Errorf("center capsule upload returned HTTP %d", response.StatusCode)
		}
		if err := s.store.MarkOutboxCenterSynced(record.BrowserID, record.StateSeq); err != nil {
			return err
		}
	}
	return nil
}
