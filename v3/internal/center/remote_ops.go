package center

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
)

type CenterBackupConfig struct {
	Kind      string `json:"kind"`
	LocalDir  string `json:"local_dir"`
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
	AccessKey string `json:"access_key"`
	HasSecret bool   `json:"has_secret"`
}

type BrowserCapsuleBackupConfig struct {
	Enabled         bool `json:"enabled"`
	KeepCount       int  `json:"keep_count"`
	CenterKeepCount int  `json:"center_keep_count"`
}

const browserCapsuleBackupSetting = "browser_capsule_backup_json"

type NodeEnginesResponse struct {
	GOOS       string                  `json:"goos"`
	GOARCH     string                  `json:"goarch"`
	EngineRoot string                  `json:"engine_root"`
	Engines    []sqlstore.EngineRecord `json:"engines"`
}

type NodeEngineInstallStatusResponse struct {
	GOOS       string                             `json:"goos"`
	GOARCH     string                             `json:"goarch"`
	EngineRoot string                             `json:"engine_root"`
	Catalog    []engines.CatalogEntry             `json:"catalog"`
	Jobs       map[string]engines.InstallProgress `json:"jobs"`
	Engines    []sqlstore.EngineRecord            `json:"engines"`
}

type nodeRemoteHTTPError struct {
	StatusCode int
	Message    string
}

func (e nodeRemoteHTTPError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("node request returned HTTP %d", e.StatusCode)
}

func (s *Server) GetCenterBackupConfig() CenterBackupConfig {
	raw, err := s.store.GetSetting("center_backup_config_json")
	if err == nil {
		var config CenterBackupConfig
		if json.Unmarshal([]byte(raw), &config) == nil {
			if config.Kind == "s3" {
				_, secretErr := s.store.LoadS3SecretKey()
				config.HasSecret = secretErr == nil
			}
			return config
		}
	}
	return CenterBackupConfig{Kind: "none"}
}

func (s *Server) GetBrowserCapsuleBackupConfig() BrowserCapsuleBackupConfig {
	raw, err := s.store.GetSetting(browserCapsuleBackupSetting)
	if err == nil {
		var config BrowserCapsuleBackupConfig
		if json.Unmarshal([]byte(raw), &config) == nil {
			if config.CenterKeepCount <= 0 {
				config.CenterKeepCount = 5
			}
			return config
		}
	}
	return BrowserCapsuleBackupConfig{Enabled: true, KeepCount: 5, CenterKeepCount: 5}
}

func (s *Server) SaveAndSyncBackupConfig(config CenterBackupConfig, secretKey string, syncNodes bool) (synced, failed int, err error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	resolved := secretKey
	if config.Kind == "s3" && resolved == "" {
		resolved, err = s.store.LoadS3SecretKey()
		if err != nil {
			return 0, 0, errors.New("S3 secret key is required")
		}
	}
	sink, err := centerBackupSink(config, resolved)
	if err != nil {
		return 0, 0, err
	}
	config.HasSecret = resolved != ""
	data, err := json.Marshal(config)
	if err != nil {
		return 0, 0, err
	}
	if err := s.store.SaveBackupSettings("center_backup_config_json", string(data), secretKey); err != nil {
		return 0, 0, err
	}
	s.backupMu2.Lock()
	s.remoteSink = sink
	s.backupMu2.Unlock()
	if !syncNodes {
		return 0, 0, nil
	}
	return s.syncBackupConfigToNodes(config, resolved, s.GetBrowserCapsuleBackupConfig())
}

func (s *Server) SaveBrowserCapsuleBackupConfig(enabled bool, keepCount, centerKeepCount int) (synced, failed int, err error) {
	if keepCount < 0 || keepCount > 30 {
		return 0, 0, errors.New("外部存储单实例保留份数须在 0–30 之间")
	}
	if centerKeepCount < 1 || centerKeepCount > 30 {
		return 0, 0, errors.New("中心本地金库保留份数须在 1–30 之间")
	}
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	config := BrowserCapsuleBackupConfig{Enabled: enabled, KeepCount: keepCount, CenterKeepCount: centerKeepCount}
	data, err := json.Marshal(config)
	if err != nil {
		return 0, 0, err
	}
	if err := s.store.SetSetting(browserCapsuleBackupSetting, string(data)); err != nil {
		return 0, 0, err
	}
	s.pruneAllCenterCapsules(centerKeepCount)
	backupConfig := s.GetCenterBackupConfig()
	secret := ""
	if enabled && backupConfig.Kind == "s3" {
		secret, err = s.store.LoadS3SecretKey()
		if err != nil {
			return 0, 0, errors.New("S3 secret key is required")
		}
	}
	return s.syncBackupConfigToNodes(backupConfig, secret, config)
}

func (s *Server) syncBackupConfigToNodes(config CenterBackupConfig, secret string, browserCfg BrowserCapsuleBackupConfig) (synced, failed int, err error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return 0, 0, err
	}
	payload := struct {
		Kind      string `json:"kind"`
		LocalDir  string `json:"local_dir,omitempty"`
		Endpoint  string `json:"endpoint,omitempty"`
		Region    string `json:"region,omitempty"`
		Bucket    string `json:"bucket,omitempty"`
		Prefix    string `json:"prefix,omitempty"`
		AccessKey string `json:"access_key,omitempty"`
		SecretKey string `json:"secret_key,omitempty"`
		KeepCount int    `json:"keep_count,omitempty"`
	}{Kind: "none"}
	if browserCfg.Enabled && config.Kind != "none" {
		payload.Kind = config.Kind
		payload.LocalDir = config.LocalDir
		payload.Endpoint = config.Endpoint
		payload.Region = config.Region
		payload.Bucket = config.Bucket
		payload.Prefix = config.Prefix
		payload.AccessKey = config.AccessKey
		payload.SecretKey = secret
		payload.KeepCount = browserCfg.KeepCount
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, 0, err
	}
	for _, node := range nodes {
		if !s.HasNodeTunnel(node.ID) {
			continue
		}
		response, requestErr := s.nodeTunnelRequest(context.Background(), node.ID, http.MethodPost, "/_center/backup", bytes.NewReader(body), jsonHeader())
		if requestErr != nil {
			failed++
			continue
		}
		response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			failed++
			continue
		}
		synced++
	}
	return synced, failed, nil
}

func centerBackupSink(config CenterBackupConfig, secret string) (backupsink.Sink, error) {
	if config.Kind == "local" && config.LocalDir != "" {
		return backupsink.NewLocalSink(config.LocalDir), nil
	}
	if config.Kind == "local" {
		return nil, errors.New("local backup directory is required")
	}
	if config.Kind == "none" {
		return nil, nil
	}
	if config.Kind != "s3" {
		return nil, errors.New("backup kind must be none, local, or s3")
	}
	return backupsink.NewS3Sink(backupsink.S3Config{Endpoint: config.Endpoint, Bucket: config.Bucket, Region: config.Region,
		Prefix: config.Prefix, AccessKey: config.AccessKey, SecretKey: secret})
}

func (s *Server) ListNodeEngines(ctx context.Context, nodeID string) (NodeEnginesResponse, error) {
	response, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodGet, "/_center/engines", nil, nil)
	if err != nil {
		return NodeEnginesResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return NodeEnginesResponse{}, nodeTunnelHTTPError("node engine listing", response)
	}
	var result NodeEnginesResponse
	err = json.NewDecoder(response.Body).Decode(&result)
	return result, err
}

func (s *Server) GetNodeEngineInstallStatus(ctx context.Context, nodeID string) (NodeEngineInstallStatusResponse, error) {
	response, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodGet, "/_center/engines/install-status", nil, nil)
	if err != nil {
		return NodeEngineInstallStatusResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return NodeEngineInstallStatusResponse{}, nodeTunnelHTTPError("node engine install status", response)
	}
	var result NodeEngineInstallStatusResponse
	err = json.NewDecoder(response.Body).Decode(&result)
	return result, err
}

func (s *Server) StartNodeEngineInstall(ctx context.Context, nodeID string, req engines.InstallRequest) (engines.InstallProgress, int, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return engines.InstallProgress{}, 0, err
	}
	response, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/engines/install", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return engines.InstallProgress{}, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return engines.InstallProgress{}, response.StatusCode, nodeTunnelHTTPError("node engine install", response)
	}
	var progress engines.InstallProgress
	err = json.NewDecoder(response.Body).Decode(&progress)
	return progress, response.StatusCode, err
}

func (s *Server) CancelNodeEngineInstall(ctx context.Context, nodeID, engine string) (engines.InstallProgress, error) {
	body, err := json.Marshal(struct {
		Engine string `json:"engine"`
	}{engine})
	if err != nil {
		return engines.InstallProgress{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/engines/install/cancel", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return engines.InstallProgress{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return engines.InstallProgress{}, nodeRemoteHTTPError{StatusCode: response.StatusCode, Message: nodeTunnelHTTPError("node engine install cancellation", response).Error()}
	}
	var progress engines.InstallProgress
	err = json.NewDecoder(response.Body).Decode(&progress)
	return progress, err
}

type nodeEngineRequestBody struct {
	Engine     string `json:"engine"`
	Version    string `json:"version"`
	GOOS       string `json:"goos"`
	GOARCH     string `json:"goarch"`
	InstallDir string `json:"install_dir,omitempty"`
}

func (s *Server) SaveNodeEngine(ctx context.Context, nodeID, engine, version, goos, goarch, installDir string) error {
	return s.nodeEngineRequest(ctx, nodeID, http.MethodPost, "/_center/engines", nodeEngineRequestBody{
		Engine: engine, Version: version, GOOS: goos, GOARCH: goarch, InstallDir: installDir})
}

func (s *Server) DeleteNodeEngine(ctx context.Context, nodeID, engine, version, goos, goarch string) error {
	return s.nodeEngineRequest(ctx, nodeID, http.MethodPost, "/_center/engines/delete", nodeEngineRequestBody{
		Engine: engine, Version: version, GOOS: goos, GOARCH: goarch})
}

func (s *Server) nodeEngineRequest(ctx context.Context, nodeID, method, path string, payload nodeEngineRequestBody) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	response, err := s.nodeTunnelRequest(ctx, nodeID, method, path, bytes.NewReader(body), jsonHeader())
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nodeTunnelHTTPError("node engine request", response)
	}
	return nil
}

func (s *Server) TriggerNodeReport(ctx context.Context, nodeID string) error {
	response, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/report-now", bytes.NewReader([]byte("{}")), jsonHeader())
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nodeTunnelHTTPError("node report", response)
	}
	return nil
}

func (s *Server) RenameNode(nodeID, name string) error {
	return s.store.UpdateNodeName(nodeID, name)
}

func (s *Server) UpdateRecoveryPassphrase(passphrase string, syncNodes bool) (synced, failed int, err error) {
	if err := s.updateRecoveryPassphrase(passphrase); err != nil {
		return 0, 0, err
	}
	s.auditSecurity(nil, "recovery_passphrase_changed", "", "", true)
	if !syncNodes {
		return 0, 0, nil
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return 0, 0, err
	}
	body, err := json.Marshal(struct {
		Passphrase string `json:"passphrase"`
	}{passphrase})
	if err != nil {
		return 0, 0, err
	}
	for _, node := range nodes {
		if !s.HasNodeTunnel(node.ID) {
			continue
		}
		response, requestErr := s.nodeTunnelRequest(context.Background(), node.ID, http.MethodPost, "/_center/passphrase", bytes.NewReader(body), jsonHeader())
		if requestErr != nil {
			failed++
			continue
		}
		response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			failed++
			continue
		}
		synced++
	}
	return synced, failed, nil
}

func (s *Server) ImportCapsuleToNode(targetNodeID string, reader io.Reader, passphrase string) (string, error) {
	temporary, err := os.CreateTemp(s.cfg.Dir, ".import-*.bpbundle")
	if err != nil {
		return "", err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := io.Copy(temporary, reader); err != nil {
		temporary.Close()
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return "", err
	}
	if err := temporary.Close(); err != nil {
		return "", err
	}
	file, err := os.Open(temporaryPath)
	if err != nil {
		return "", err
	}
	header, err := capsule.InspectHeader(file)
	file.Close()
	if err != nil {
		return "", err
	}
	if !validIdentity(targetNodeID) || targetNodeID == "." || targetNodeID == ".." ||
		!validIdentity(header.BrowserID) || header.BrowserID == "." || header.BrowserID == ".." || header.OwnerEpoch == 0 || header.StateSeq == 0 {
		return "", errors.New("invalid capsule target or identity")
	}
	browser, browserErr := s.store.GetBrowser(header.BrowserID)
	if browserErr != nil && !errors.Is(browserErr, sql.ErrNoRows) {
		return "", browserErr
	}
	browserExists := browserErr == nil
	targetEpoch := header.OwnerEpoch
	resumeSeq := header.StateSeq
	if centerSeq := s.maxCenterCapsuleSeq(header.BrowserID); centerSeq > resumeSeq {
		resumeSeq = centerSeq
	}
	snapshotJSON := "{}"
	if browserExists {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		if snapshot.RunState != "" && snapshot.RunState != "stopped" {
			return "", errors.New("该浏览器当前正在运行，请先停止后再恢复")
		}
		if snapshot.RunState == "" && browser.LeaseDeadlineUnix > s.now().Unix() {
			return "", errors.New("该浏览器当前正在运行，请先停止后再恢复")
		}
		if browser.OwnerEpoch > targetEpoch {
			targetEpoch = browser.OwnerEpoch
		}
		if browser.OwnerNodeID != "" && browser.OwnerNodeID != targetNodeID {
			targetEpoch++
		}
		if browser.LatestStateSeq > resumeSeq {
			resumeSeq = browser.LatestStateSeq
		}
		if browser.SnapshotJSON != "" {
			snapshotJSON = browser.SnapshotJSON
		}
	}
	var dek []byte
	dek, err = capsule.UnwrapCenterDEK(header, s.vaultKey.PrivateKey)
	if err != nil && passphrase != "" && header.PassSlot != nil {
		privateKey, recoverErr := capsule.RecoverPrivateKey(*header.PassSlot, header.EncKeyID, passphrase)
		if recoverErr == nil {
			dek, err = capsule.UnwrapDEK(header, privateKey)
			clear(privateKey)
		}
	}
	if err != nil {
		return "", err
	}
	defer clear(dek)
	node, err := s.store.GetNode(targetNodeID)
	if err != nil {
		return "", err
	}
	manifestFile, err := os.Open(temporaryPath)
	if err != nil {
		return "", err
	}
	manifest, inspectErr := capsule.InspectManifestWithDEK(manifestFile, dek)
	closeErr := manifestFile.Close()
	if inspectErr != nil {
		return "", inspectErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	var manifestPolicy struct {
		CacheMode   string `json:"cache_mode"`
		LeasePolicy string `json:"lease_policy"`
	}
	_ = json.Unmarshal(manifest.Policy, &manifestPolicy)
	cacheMode := manifest.CacheMode
	if cacheMode == "" {
		cacheMode = manifestPolicy.CacheMode
	}
	if cacheMode != "ephemeral_cache" {
		cacheMode = "local_cached"
	}
	leasePolicy := manifest.LeasePolicy
	if leasePolicy == "" {
		leasePolicy = manifestPolicy.LeasePolicy
	}
	if leasePolicy != "strict_lease" {
		leasePolicy = "offline_autonomous"
	}
	if seqLister, ok := s.currentRemoteSink().(backupsink.SeqLister); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		seqs, listErr := seqLister.ListSeqs(ctx, header.BrowserID)
		cancel()
		if listErr == nil {
			for _, seq := range seqs {
				if seq > resumeSeq {
					resumeSeq = seq
				}
			}
		}
	}
	if err := validateTargetEngine(node, manifest.Engine); err != nil {
		return "", err
	}
	var desired centerDispatchedBrowser
	displayDriver := ""
	if browserExists && len(browser.DesiredConfigCipher) != 0 {
		encoded, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal([]byte(encoded), &desired); err != nil {
			return "", err
		}
		displayDriver = desired.DisplayDriver
	}
	if browserExists && len(browser.DesiredConfigCipher) == 0 {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		displayDriver = snapshot.DisplayDriver
	}
	targetCaps := parseNodeRuntimeCaps(node.CapabilitiesJSON)
	if len(targetCaps.DisplayDrivers) > 0 && !containsString(targetCaps.DisplayDrivers, displayDriver) {
		displayDriver = targetCaps.DisplayDrivers[0]
	}
	capsuleDir := filepath.Join(s.cfg.Dir, "capsules", header.BrowserID)
	if err := os.MkdirAll(capsuleDir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(capsuleDir, fmt.Sprintf("%d.bpbundle", header.StateSeq))
	if err := os.Rename(temporaryPath, path); err != nil {
		return "", err
	}
	digest, err := fileSHA256(path)
	if err != nil {
		return "", err
	}
	if !browserExists {
		if err := s.store.RegisterNodeBrowser(header.BrowserID, targetNodeID, targetEpoch, leasePolicy, 0, snapshotJSON); err != nil {
			return "", err
		}
	}
	if browserExists && (browser.OwnerNodeID != targetNodeID || browser.OwnerEpoch != targetEpoch) {
		if err := s.store.TransferImportedBrowser(header.BrowserID, targetNodeID, targetEpoch); err != nil {
			return "", err
		}
	}
	if err := s.store.UpdateBrowserSnapshot(header.BrowserID, 0, resumeSeq, path, digest, snapshotJSON); err != nil {
		return "", err
	}
	s.pruneCenterCapsules(header.BrowserID, s.GetBrowserCapsuleBackupConfig().CenterKeepCount, header.StateSeq)
	s.mirrorCapsule(header.BrowserID, header.StateSeq, path, digest)
	payload, err := json.Marshal(struct {
		OwnerEpoch    uint64 `json:"owner_epoch"`
		StateSeq      uint64 `json:"state_seq"`
		ResumeSeq     uint64 `json:"resume_seq"`
		DEKHex        string `json:"dek_hex"`
		DisplayDriver string `json:"display_driver,omitempty"`
	}{OwnerEpoch: targetEpoch, StateSeq: header.StateSeq, ResumeSeq: resumeSeq, DEKHex: hex.EncodeToString(dek), DisplayDriver: displayDriver})
	if err != nil {
		return "", err
	}
	state, err := s.callNodeState(context.Background(), node.ID, http.MethodPost, "/_center/browsers/"+header.BrowserID+"/activate-capsule", payload)
	if err != nil {
		return "", err
	}
	if err := s.syncManagedBrowser(header.BrowserID, state, leasePolicy, 0); err != nil {
		return "", err
	}
	if browserExists && len(browser.DesiredConfigCipher) != 0 {
		desired.LeasePolicy = leasePolicy
		desired.CacheMode = cacheMode
		if displayDriver != "" {
			desired.DisplayDriver = displayDriver
		}
		if manifest.Engine != "" {
			desired.Engine = manifest.Engine
		}
		encoded, err := json.Marshal(desired)
		if err != nil {
			return "", err
		}
		if err := s.store.SaveDesiredBrowserConfig(header.BrowserID, string(encoded)); err != nil {
			return "", err
		}
	}
	if !browserExists {
		if err := s.deleteDeletedBrowserName(header.BrowserID); err != nil {
			return "", err
		}
	}
	return header.BrowserID, nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func (s *Server) currentRemoteSink() backupsink.Sink {
	s.backupMu2.RLock()
	defer s.backupMu2.RUnlock()
	return s.remoteSink
}

func (s *Server) mirrorCapsule(browserID string, sequence uint64, path, digest string) {
	browserCfg := s.GetBrowserCapsuleBackupConfig()
	if !browserCfg.Enabled {
		return
	}
	sink := s.currentRemoteSink()
	if sink == nil {
		return
	}
	go func() {
		if err := sink.Put(context.Background(), browserID, sequence, path, digest); err != nil {
			s.errLog.Printf("center: remote capsule sync failed browser=%s seq=%d err=%s", browserID, sequence, osutil.SanitizeErrorDetail(err.Error(), 180))
			return
		}
		if browserCfg.KeepCount > 0 {
			_ = sink.Prune(context.Background(), browserID, browserCfg.KeepCount)
		}
	}()
}
