package center

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

type heartbeatRequest struct {
	CertSerial   string          `json:"cert_serial"`
	Capabilities json.RawMessage `json:"capabilities"`
	Browsers     []browserReport `json:"browsers"`
}

type browserReport struct {
	BrowserID    string `json:"browser_id"`
	OwnerEpoch   uint64 `json:"owner_epoch"`
	MaxSeenEpoch uint64 `json:"max_seen_epoch"`
	ConfigRev    uint64 `json:"config_rev,omitempty"`
	StateSeq     uint64 `json:"state_seq,omitempty"`
	LeaseTTL     int64  `json:"lease_ttl_seconds"`
	LeasePolicy  string `json:"lease_policy,omitempty"`
	SnapshotJSON string `json:"snapshot_json,omitempty"`
	Running      *bool  `json:"running,omitempty"`
}

type centerDispatchedBrowser struct {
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
	GlobalProxyID        string                       `json:"global_proxy_id"`
	CacheMode            string                       `json:"cache_mode"`
	LeasePolicy          string                       `json:"lease_policy"`
	Tags                 []string                     `json:"tags"`
	Notes                string                       `json:"notes"`
	ConfigRev            uint64                       `json:"config_rev"`
}

type pendingCertificate struct {
	Serial  string `json:"serial"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

type heartbeatResponse struct {
	FencedBrowsers           []string                  `json:"fenced_browsers"`
	PendingBrowsers          []centerDispatchedBrowser `json:"pending_browsers"`
	PendingCert              *pendingCertificate       `json:"pending_cert"`
	CenterVaultPub           string                    `json:"center_vault_pub_hex,omitempty"`
	CenterOrigin             string                    `json:"center_origin,omitempty"`
	DirectOrigin             *string                   `json:"direct_origin,omitempty"`
	ManagedTLS               *ManagedTLSConfig         `json:"managed_tls,omitempty"`
	AllowProxyJump           *bool                     `json:"allow_proxy_jump,omitempty"`
	HeartbeatIntervalSeconds int                       `json:"heartbeat_interval_seconds,omitempty"`
	NeedSnapshots            []string                  `json:"need_snapshots,omitempty"`
}

func (s *Server) handleNodeAPI(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v3/nodes/"), "/"), "/")
	if len(parts) != 2 || !validIdentity(parts[0]) {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]
	switch parts[1] {
	case "heartbeat":
		s.handleHeartbeat(w, r, nodeID)
	case "cert-ack":
		s.handleCertAck(w, r, nodeID)
	case "tunnel":
		s.handleNodeTunnel(w, r, nodeID)
	case "acme-dns01":
		s.handleNodeACMEDNS01(w, r, nodeID)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request heartbeatRequest
	if err := decodeJSON(w, r, &request, 2<<20); err != nil {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	node, serial, err := s.verifyNode(r, nodeID)
	if err != nil || request.CertSerial != serial {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	capabilities := request.Capabilities
	if len(capabilities) == 0 {
		capabilities = json.RawMessage(node.CapabilitiesJSON)
	}
	if !json.Valid(capabilities) || capabilities[0] != '{' {
		http.Error(w, "invalid node capabilities", http.StatusBadRequest)
		return
	}
	var previousCapabilities map[string]json.RawMessage
	_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &previousCapabilities)
	if previousCapabilities == nil {
		previousCapabilities = make(map[string]json.RawMessage)
	}
	var currentCapabilities map[string]json.RawMessage
	_ = json.Unmarshal(capabilities, &currentCapabilities)
	if _, reportsVersion := currentCapabilities["node_version"]; reportsVersion {
		for _, key := range []string{"node_commit", "deploy_mode", "bin_dir", "self_update_supported", "self_update_reason"} {
			delete(previousCapabilities, key)
		}
	}
	for key, value := range currentCapabilities {
		previousCapabilities[key] = value
	}
	observedIP := requestIP(r.RemoteAddr)
	ipJSON, _ := json.Marshal(observedIP)
	previousCapabilities["remote_ip"] = ipJSON
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		certJSON, _ := json.Marshal(r.TLS.PeerCertificates[0].NotAfter.Unix())
		previousCapabilities["cert_not_after_unix"] = certJSON
	}
	capabilities, err = json.Marshal(previousCapabilities)
	if err != nil {
		http.Error(w, "node capabilities encoding failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.RecordNodeHeartbeat(nodeID, s.now().Unix(), string(capabilities)); err != nil {
		http.Error(w, "heartbeat update failed", http.StatusInternalServerError)
		return
	}
	var sessionCapabilities struct {
		Automation *noderuntime.AutomationCapabilities `json:"automation_capabilities"`
	}
	_ = json.Unmarshal(capabilities, &sessionCapabilities)
	s.reconcileNodeAutomationSessions(nodeID, node.Name, sessionCapabilities.Automation)
	if err := s.syncNodeDNSRecord(nodeID, observedIP); err != nil {
		http.Error(w, "node DNS update failed", http.StatusInternalServerError)
		return
	}
	effectiveInterval := s.EffectiveNodeHeartbeatSeconds(nodeID)
	fencedBrowsers := make([]string, 0)
	needSnapshots := make([]string, 0)
	for _, report := range request.Browsers {
		if !validIdentity(report.BrowserID) {
			continue
		}
		deadline := int64(0)
		if report.Running == nil || *report.Running {
			ttl := report.LeaseTTL
			if ttl <= 0 {
				ttl = noderuntime.NodeOfflineWindowSeconds(effectiveInterval)
			}
			deadline = s.now().Unix() + ttl
		}
		browser, err := s.store.GetBrowser(report.BrowserID)
		if errors.Is(err, sql.ErrNoRows) {
			if report.SnapshotJSON == "" {
				needSnapshots = append(needSnapshots, report.BrowserID)
			}
			if report.OwnerEpoch == 0 {
				fencedBrowsers = append(fencedBrowsers, report.BrowserID)
				continue
			}
			policy := report.LeasePolicy
			if policy != "strict_lease" {
				policy = "offline_autonomous"
			}
			if err := s.store.RegisterNodeBrowser(report.BrowserID, nodeID, report.OwnerEpoch, policy, deadline, report.SnapshotJSON); err != nil {
				http.Error(w, "browser registration failed", http.StatusInternalServerError)
				return
			}
			continue
		}
		if err != nil {
			http.Error(w, "browser lookup failed", http.StatusInternalServerError)
			return
		}
		if report.SnapshotJSON == "" && browser.SnapshotJSON == "" {
			needSnapshots = append(needSnapshots, report.BrowserID)
		}
		if browser.OwnerNodeID != nodeID || report.OwnerEpoch != browser.OwnerEpoch || report.MaxSeenEpoch > browser.OwnerEpoch {
			maxSeenEpoch := report.MaxSeenEpoch
			if maxSeenEpoch <= browser.OwnerEpoch {
				maxSeenEpoch = browser.OwnerEpoch + 1
			}
			if err := s.store.ReconcileNodeEpoch(report.BrowserID, nodeID, maxSeenEpoch); err != nil {
				http.Error(w, "browser epoch reconciliation failed", http.StatusInternalServerError)
				return
			}
			fencedBrowsers = append(fencedBrowsers, report.BrowserID)
			continue
		}
		configRev := report.ConfigRev
		if configRev < browser.ConfigRev {
			configRev = browser.ConfigRev
		}
		if err := s.store.SyncCenterBrowserState(report.BrowserID, report.LeasePolicy, configRev, deadline, report.StateSeq, report.SnapshotJSON); err != nil && !errors.Is(err, sqlstore.ErrEpochExpired) {
			http.Error(w, "browser lease update failed", http.StatusInternalServerError)
			return
		}
	}
	settings, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		http.Error(w, "node settings unavailable", http.StatusInternalServerError)
		return
	}
	directOrigin, _, _, _, managedTLS := s.ResolveNodeDirect(nodeID, settings, observedIP)
	allowProxyJump := settings.AllowProxyJump
	response := heartbeatResponse{FencedBrowsers: fencedBrowsers, CenterVaultPub: hex.EncodeToString(s.vaultKey.PublicKey),
		CenterOrigin:             s.cfg.PanelOrigin,
		DirectOrigin:             &directOrigin,
		ManagedTLS:               &managedTLS,
		AllowProxyJump:           &allowProxyJump,
		HeartbeatIntervalSeconds: effectiveInterval, NeedSnapshots: needSnapshots}
	reports := make(map[string]bool, len(request.Browsers))
	for _, report := range request.Browsers {
		reports[report.BrowserID] = true
	}
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		http.Error(w, "browser dispatch lookup failed", http.StatusInternalServerError)
		return
	}
	for _, browser := range browsers {
		if browser.OwnerNodeID != nodeID || browser.EpochConflictFenced || browser.LatestStateSeq != 0 || reports[browser.ID] {
			continue
		}
		pending, err := s.pendingBrowser(browser)
		if err != nil {
			http.Error(w, "browser dispatch configuration unavailable", http.StatusInternalServerError)
			return
		}
		response.PendingBrowsers = append(response.PendingBrowsers, pending)
	}
	if node.PendingCertSerial != "" {
		pending, err := s.loadPendingCertificate(nodeID)
		if err != nil {
			http.Error(w, "pending certificate unavailable", http.StatusInternalServerError)
			return
		}
		response.PendingCert = pending
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) pendingBrowser(browser sqlstore.CenterBrowserRecord) (centerDispatchedBrowser, error) {
	var pending centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) != 0 {
		encoded, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return pending, err
		}
		if err := json.Unmarshal([]byte(encoded), &pending); err != nil {
			return pending, err
		}
	}
	if pending.Name == "" {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		pending.Name = snapshot.Name
		pending.Engine = snapshot.Engine
		pending.DisplayDriver = snapshot.DisplayDriver
		pending.RegionID = snapshot.RegionID
		pending.DisplayID = snapshot.DisplayID
		pending.OSPersona = snapshot.OSPersona
		pending.Tags = snapshot.Tags
		pending.Notes = snapshot.Notes
	}
	pending.BrowserID = browser.ID
	pending.OwnerEpoch = browser.OwnerEpoch
	pending.LeasePolicy = browser.LeasePolicy
	pending.ConfigRev = browser.ConfigRev
	return pending, nil
}

func (s *Server) handleCertAck(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		CertSerial string `json:"cert_serial"`
	}
	if err := decodeJSON(w, r, &request, 1<<20); err != nil {
		http.Error(w, "invalid certificate acknowledgement", http.StatusBadRequest)
		return
	}
	_, serial, err := s.verifyNode(r, nodeID)
	if err != nil || serial != request.CertSerial {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	if err := s.store.CommitNodeCertRenewal(nodeID, serial); err != nil {
		http.Error(w, "certificate acknowledgement rejected", http.StatusConflict)
		return
	}
	if err := s.store.SetSetting(pendingCertificateSetting(nodeID), ""); err != nil {
		http.Error(w, "certificate state update failed", http.StatusInternalServerError)
		return
	}
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		http.Error(w, "node state unavailable", http.StatusInternalServerError)
		return
	}
	var capabilities map[string]json.RawMessage
	if err := json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities); err != nil {
		http.Error(w, "node state unavailable", http.StatusInternalServerError)
		return
	}
	notAfter := s.now().AddDate(1, 0, 0).Unix()
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		notAfter = r.TLS.PeerCertificates[0].NotAfter.Unix()
	}
	certJSON, _ := json.Marshal(notAfter)
	capabilities["cert_not_after_unix"] = certJSON
	encodedCapabilities, err := json.Marshal(capabilities)
	if err != nil || s.store.RecordNodeHeartbeat(nodeID, node.LastHeartbeat, string(encodedCapabilities)) != nil {
		http.Error(w, "node state update failed", http.StatusInternalServerError)
		return
	}
	_ = s.store.AppendCommandLog(sqlstore.CommandLogRecord{CreatedAt: s.now().Unix(), Actor: "node", Action: "cert_renewal", NodeID: nodeID, State: "complete", ResultCode: "ok"})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) renewNodeCertificate(nodeID string) (pendingCertificate, error) {
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		return pendingCertificate{}, err
	}
	if node.PendingCertSerial != "" {
		pending, err := s.loadPendingCertificate(nodeID)
		if err != nil {
			return pendingCertificate{}, err
		}
		return *pending, nil
	}
	certPEM, keyPEM, serial, err := s.IssueNodeCert(nodeID)
	if err != nil {
		return pendingCertificate{}, err
	}
	pending := pendingCertificate{Serial: serial, CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
	encoded, err := json.Marshal(pending)
	if err != nil {
		return pendingCertificate{}, err
	}
	sealed, err := s.store.SealSecret(string(encoded))
	if err != nil {
		return pendingCertificate{}, err
	}
	if err := s.store.SetSetting(pendingCertificateSetting(nodeID), url.QueryEscape(string(sealed))); err != nil {
		return pendingCertificate{}, err
	}
	if err := s.store.StageNodeCertRenewal(nodeID, serial); err != nil {
		return pendingCertificate{}, err
	}
	return pending, nil
}

func (s *Server) loadPendingCertificate(nodeID string) (*pendingCertificate, error) {
	encoded, err := s.store.GetSetting(pendingCertificateSetting(nodeID))
	if err != nil {
		return nil, err
	}
	sealed, err := url.QueryUnescape(encoded)
	if err != nil {
		return nil, err
	}
	plaintext, err := s.store.OpenSecret([]byte(sealed))
	if err != nil {
		return nil, err
	}
	var pending pendingCertificate
	if err := json.Unmarshal([]byte(plaintext), &pending); err != nil {
		return nil, err
	}
	return &pending, nil
}

func pendingCertificateSetting(nodeID string) string {
	return "pending_node_cert_" + filepath.Base(nodeID)
}

func parseSequence(value string) (uint64, error) {
	sequence, err := strconv.ParseUint(value, 10, 64)
	if err != nil || sequence == 0 {
		return 0, errors.New("invalid capsule sequence")
	}
	return sequence, nil
}
