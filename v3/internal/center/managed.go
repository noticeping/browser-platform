package center

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
)

func nodeTunnelHTTPError(op string, response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
	message := osutil.SanitizeErrorDetail(string(body), 200)
	if message != "" {
		return fmt.Errorf("%s returned HTTP %d: %s", op, response.StatusCode, message)
	}
	return fmt.Errorf("%s returned HTTP %d", op, response.StatusCode)
}

type ManagedBrowserConfig struct {
	BrowserID        string
	OwnerNodeID      string
	Name             string
	Engine           string
	OSPersona        string
	DisplayDriver    string
	RegionID         string
	DisplayID        string
	FingerprintJSON  string
	PolicyJSON       string
	ProxyURL         string
	ProxyMode        string
	ProxySuffixMode  string
	ProxyCAPEM       string
	GlobalTemplateID string
	GlobalProxyID    string
	CacheMode        string
	LeasePolicy      string
	Tags             []string
	Notes            string
}

type ManagedBrowserState struct {
	BrowserID    string `json:"browser_id"`
	OwnerEpoch   uint64 `json:"owner_epoch"`
	StateSeq     uint64 `json:"state_seq"`
	ConfigRev    uint64 `json:"config_rev"`
	RunState     string `json:"run_state"`
	SnapshotJSON string `json:"snapshot_json"`
}

type NodeDirectSettings struct {
	DirectOrigin             string `json:"direct_origin"`
	PreferDirect             bool   `json:"prefer_direct"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds,omitempty"`
	MaxEphemeralSessions     int    `json:"max_ephemeral_sessions,omitempty"`
	DirectMode               string `json:"direct_mode,omitempty"`
	DNSLabel                 string `json:"dns_label,omitempty"`
	PublicIPv4               string `json:"public_ipv4,omitempty"`
	PublicIPv6               string `json:"public_ipv6,omitempty"`
	TLSPort                  int    `json:"tls_port,omitempty"`
	AllowProxyJump           bool   `json:"allow_proxy_jump,omitempty"`
}

type directViewTicket struct {
	NodeID       string `json:"node_id"`
	BrowserID    string `json:"browser_id"`
	Nonce        string `json:"nonce"`
	ExpiresAt    int64  `json:"exp"`
	CenterOrigin string `json:"center_origin,omitempty"`
	CredToken    string `json:"cred_token,omitempty"`
}

type nodeRuntimeCaps struct {
	GOOS                     string           `json:"goos"`
	GOARCH                   string           `json:"goarch"`
	DeployMode               string           `json:"deploy_mode"`
	InstalledEngines         []NodeEnginePill `json:"installed_engines"`
	InstalledEnginesReported bool             `json:"-"`
	DisplayDrivers           []string         `json:"display_drivers"`
}

func parseNodeRuntimeCaps(capabilitiesJSON string) nodeRuntimeCaps {
	var raw struct {
		GOOS             string   `json:"goos"`
		GOARCH           string   `json:"goarch"`
		DeployMode       string   `json:"deploy_mode"`
		DisplayDrivers   []string `json:"display_drivers"`
		InstalledEngines *[]struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
	}
	_ = json.Unmarshal([]byte(capabilitiesJSON), &raw)
	caps := nodeRuntimeCaps{GOOS: raw.GOOS, GOARCH: raw.GOARCH, DeployMode: raw.DeployMode, DisplayDrivers: raw.DisplayDrivers}
	if raw.InstalledEngines == nil {
		return caps
	}
	caps.InstalledEnginesReported = true
	for _, item := range *raw.InstalledEngines {
		if item.Engine != "" {
			caps.InstalledEngines = append(caps.InstalledEngines, NodeEnginePill{Engine: item.Engine, Version: item.Version})
		}
	}
	return caps
}

func nativePersonaForGOOS(goos string) string {
	if goos == "darwin" {
		return "macos"
	}
	if goos == "windows" {
		return "windows"
	}
	if goos == "linux" {
		return "linux"
	}
	return ""
}

func osPersonaMismatchWarning(goos, osPersona string) string {
	nativePersona := nativePersonaForGOOS(goos)
	if nativePersona == "" || osPersona == "" || nativePersona == osPersona {
		return ""
	}
	hostLabel := map[string]string{"darwin": "macOS", "windows": "Windows", "linux": "Linux"}[goos]
	personaLabel := map[string]string{"macos": "macOS", "windows": "Windows", "linux": "Linux"}[osPersona]
	if hostLabel == "" {
		hostLabel = goos
	}
	if personaLabel == "" {
		personaLabel = osPersona
	}
	return fmt.Sprintf("跨平台人格提示：当前节点底层系统为 %s，但实例选择了 %s 人格；JS/UA/ClientHints 按 %s 伪装，底层 TCP/IP 协议栈与系统字体栅格仍为 %s（强风控站点建议对齐同系统节点）。", hostLabel, personaLabel, personaLabel, hostLabel)
}

func containsString(items []string, wanted string) bool {
	for _, item := range items {
		if item == wanted {
			return true
		}
	}
	return false
}

func validateNodeCapability(node sqlstore.CenterNodeRecord, engine, displayDriver string) error {
	caps := parseNodeRuntimeCaps(node.CapabilitiesJSON)
	nodeLabel := node.Name
	if nodeLabel == "" {
		nodeLabel = node.ID
	}
	if engine != "" && len(caps.InstalledEngines) > 0 {
		found := false
		for _, item := range caps.InstalledEngines {
			if item.Engine == engine {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("节点 %s 尚未安装引擎 %s，请先在「节点管理 → 引擎管理」安装", nodeLabel, engine)
		}
	}
	if displayDriver != "" && len(caps.DisplayDrivers) > 0 {
		found := false
		for _, drv := range caps.DisplayDrivers {
			if drv == displayDriver {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("节点 %s 未启用显示驱动 %s（可用：%s）", nodeLabel, displayDriver, strings.Join(caps.DisplayDrivers, ", "))
		}
	}
	return nil
}

func validateTargetEngine(targetNode sqlstore.CenterNodeRecord, engine string) error {
	caps := parseNodeRuntimeCaps(targetNode.CapabilitiesJSON)
	if engine != "" && caps.InstalledEnginesReported && len(caps.InstalledEngines) == 0 {
		nodeLabel := targetNode.Name
		if nodeLabel == "" {
			nodeLabel = targetNode.ID
		}
		return fmt.Errorf("节点 %s 尚未安装引擎 %s，请先在「节点管理 → 引擎管理」安装", nodeLabel, engine)
	}
	return validateNodeCapability(targetNode, engine, "")
}

func managedBrowserEngine(s *Server, browser sqlstore.CenterBrowserRecord) (string, error) {
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	engine := snapshot.Engine
	if len(browser.DesiredConfigCipher) == 0 {
		return engine, nil
	}
	encoded, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
	if err != nil {
		return "", err
	}
	var desired centerDispatchedBrowser
	if err := json.Unmarshal([]byte(encoded), &desired); err != nil {
		return "", err
	}
	if desired.Engine != "" {
		engine = desired.Engine
	}
	return engine, nil
}

func (s *Server) CreateManagedBrowser(config ManagedBrowserConfig) (record sqlstore.CenterBrowserRecord, actionErr error) {
	defer func() { s.appendCommandLog("create", config.OwnerNodeID, config.BrowserID, actionErr) }()
	if config.BrowserID == "" {
		id, err := randomToken(16)
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		config.BrowserID = "br-" + id
	}
	if !validIdentity(config.BrowserID) || !validIdentity(config.OwnerNodeID) {
		return sqlstore.CenterBrowserRecord{}, errors.New("invalid browser or node ID")
	}
	ownerNode, err := s.store.GetNode(config.OwnerNodeID)
	if err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	ownerCaps := parseNodeRuntimeCaps(ownerNode.CapabilitiesJSON)
	if config.GlobalTemplateID != "" {
		template, err := s.store.GetGlobalTemplate(config.GlobalTemplateID)
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		var values globalTemplateConfig
		if err := json.Unmarshal([]byte(template.ConfigJSON), &values); err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		if values.RegionID != "" {
			config.RegionID = values.RegionID
		}
		if values.DisplayID != "" {
			config.DisplayID = values.DisplayID
		}
		if values.OSPersona != "" {
			config.OSPersona = values.OSPersona
		}
	}
	if config.GlobalProxyID != "" {
		proxy, password, err := s.store.GetGlobalProxy(config.GlobalProxyID)
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		proxyURL, err := globalProxyURL(proxy.Server, proxy.Username, password)
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		config.ProxyURL = proxyURL
		metadata, err := s.proxyMetadata(config.GlobalProxyID)
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		config.ProxySuffixMode = metadata.UsernameSuffixMode
		config.ProxyCAPEM = metadata.CAPEM
	}
	if config.Name == "" {
		config.Name = config.BrowserID
	}
	if config.Engine == "" {
		config.Engine = "chromix"
		if len(ownerCaps.InstalledEngines) > 0 {
			config.Engine = ownerCaps.InstalledEngines[0].Engine
		}
	}
	if config.OSPersona == "" {
		config.OSPersona = nativePersonaForGOOS(ownerCaps.GOOS)
		if config.OSPersona == "" {
			config.OSPersona = "linux"
		}
	}
	if config.DisplayDriver == "" {
		config.DisplayDriver = "selkies"
		if len(ownerCaps.DisplayDrivers) > 0 && !containsString(ownerCaps.DisplayDrivers, "selkies") {
			config.DisplayDriver = ownerCaps.DisplayDrivers[0]
		}
	}
	if err := validateNodeCapability(ownerNode, config.Engine, config.DisplayDriver); err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	if config.RegionID == "" {
		config.RegionID = "region-us"
	}
	if config.DisplayID == "" {
		config.DisplayID = "auto"
	}
	if config.FingerprintJSON == "" {
		region, ok := s.FindRegion(config.RegionID)
		if !ok {
			return sqlstore.CenterBrowserRecord{}, errors.New("invalid region")
		}
		display, ok := s.FindDisplay(config.DisplayID)
		if !ok {
			return sqlstore.CenterBrowserRecord{}, errors.New("invalid display")
		}
		fingerprint, err := json.Marshal(noderuntime.FingerprintConfig{Region: region, Display: display, OSPersona: config.OSPersona})
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		config.FingerprintJSON = string(fingerprint)
	}
	if config.FingerprintJSON != "" && !json.Valid([]byte(config.FingerprintJSON)) {
		return sqlstore.CenterBrowserRecord{}, errors.New("invalid fingerprint configuration")
	}
	if config.CacheMode == "" {
		config.CacheMode = "local_cached"
	}
	if config.LeasePolicy != "strict_lease" && config.LeasePolicy != "offline_autonomous" {
		config.LeasePolicy = "offline_autonomous"
	}
	policy := noderuntime.ParseBrowserPolicy(config.PolicyJSON)
	if err := noderuntime.ValidateBrowserPolicy(policy); err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	config.PolicyJSON = string(policyJSON)
	pending := centerDispatchedBrowser{BrowserID: config.BrowserID, OwnerEpoch: 1, Name: config.Name, Engine: config.Engine,
		OSPersona: config.OSPersona, DisplayDriver: config.DisplayDriver, RegionID: config.RegionID, DisplayID: config.DisplayID,
		FingerprintJSON: config.FingerprintJSON, PolicyJSON: config.PolicyJSON, ProxyURL: config.ProxyURL, ProxySuffixMode: config.ProxySuffixMode,
		StartURL: policy.StartURL, SessionMode: policy.SessionMode, IdleMode: policy.IdleMode, IdleMinutes: policy.IdleMinutes,
		CacheLimitMode: policy.CacheLimitMode, CacheLimitMiB: policy.CacheLimitMiB,
		DiskWarnMode: policy.DiskWarnMode, DiskWarnMiB: policy.DiskWarnMiB,
		AccountPoolFolder: policy.AccountPoolFolder, Accounts: policy.Accounts,
		ProxyCAPEM: config.ProxyCAPEM, GlobalProxyID: config.GlobalProxyID, CacheMode: config.CacheMode,
		LeasePolicy: config.LeasePolicy, Tags: config.Tags, Notes: config.Notes}
	encoded, err := json.Marshal(pending)
	if err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	if err := s.store.CreateBrowser(config.BrowserID, config.OwnerNodeID, config.LeasePolicy, 0); err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	if err := s.store.SaveDesiredBrowserConfig(config.BrowserID, string(encoded)); err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	snapshot, err := managedSnapshot(config)
	if err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	if err := s.store.SyncCenterBrowserState(config.BrowserID, config.LeasePolicy, 0, 0, 0, snapshot); err != nil {
		return sqlstore.CenterBrowserRecord{}, err
	}
	if s.HasNodeTunnel(config.OwnerNodeID) {
		state, err := s.callNodeState(context.Background(), config.OwnerNodeID, "POST", "/_center/browsers", encoded)
		if err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
		if err := s.syncManagedBrowser(config.BrowserID, state, config.LeasePolicy, 0); err != nil {
			return sqlstore.CenterBrowserRecord{}, err
		}
	}
	return s.store.GetBrowser(config.BrowserID)
}

func managedSnapshot(config ManagedBrowserConfig) (string, error) {
	policy := noderuntime.ParseBrowserPolicy(config.PolicyJSON)
	var fingerprint noderuntime.FingerprintConfig
	if config.FingerprintJSON != "" {
		if err := json.Unmarshal([]byte(config.FingerprintJSON), &fingerprint); err != nil {
			return "", err
		}
	}
	if config.FingerprintJSON == "" {
		for _, region := range fptemplates.BuiltinRegions() {
			if region.ID == config.RegionID {
				fingerprint.Region = region
			}
		}
		for _, display := range fptemplates.BuiltinDisplays() {
			if display.ID == config.DisplayID {
				fingerprint.Display = display
			}
		}
		fingerprint.OSPersona = config.OSPersona
	}
	proxySummary := "direct"
	if config.ProxyURL != "" {
		parsed, err := url.Parse(config.ProxyURL)
		if err != nil {
			return "", err
		}
		proxySummary = parsed.Scheme + " " + parsed.Host
	}
	snapshot := browserSnapshot{Name: config.Name, Engine: config.Engine, DisplayDriver: config.DisplayDriver,
		RegionID: fingerprint.Region.ID, RegionName: fingerprint.Region.Name, Timezone: fingerprint.Region.Timezone,
		OSPersona: fingerprint.OSPersona, DisplayID: fingerprint.Display.ID, DisplayModeName: fingerprint.Display.Name,
		Resolution: fmt.Sprintf("%dx%d", fingerprint.Display.Width, fingerprint.Display.Height), ProxySummary: proxySummary,
		CacheMode: config.CacheMode, RunState: "stopped", Tags: config.Tags, Notes: config.Notes}
	encoded, err := json.Marshal(struct {
		browserSnapshot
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
	}{browserSnapshot: snapshot, PolicyJSON: config.PolicyJSON, StartURL: policy.StartURL,
		SessionMode: policy.SessionMode, IdleMode: policy.IdleMode, IdleMinutes: policy.IdleMinutes,
		CacheLimitMode: policy.CacheLimitMode, CacheLimitMiB: policy.CacheLimitMiB,
		DiskWarnMode: policy.DiskWarnMode, DiskWarnMiB: policy.DiskWarnMiB,
		AccountPoolFolder: policy.AccountPoolFolder, Accounts: policy.Accounts})
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func globalProxyURL(server, username, password string) (string, error) {
	parsed, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	if parsed.Scheme == "" {
		parsed = &url.URL{Scheme: "socks5", Host: server}
	}
	if parsed.Host == "" {
		return "", errors.New("global proxy address is invalid")
	}
	if username != "" {
		parsed.User = url.UserPassword(username, password)
	}
	return parsed.String(), nil
}

func (s *Server) StartManagedBrowser(browserID, passphrase string) (result ManagedBrowserState, actionErr error) {
	defer func() { s.appendCommandLog("start", "", browserID, actionErr) }()
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if !s.HasNodeTunnel(browser.OwnerNodeID) {
		return ManagedBrowserState{}, errors.New("owner node tunnel is offline")
	}
	runtimeProxy, _, _ := s.prepareBrowserRuntimeProxy(browser, browser.OwnerNodeID)
	body, _ := json.Marshal(struct {
		Passphrase   string                            `json:"passphrase"`
		RuntimeProxy *noderuntime.RuntimeProxyOverride `json:"runtime_proxy,omitempty"`
	}{Passphrase: passphrase, RuntimeProxy: runtimeProxy})
	state, err := s.callNodeState(context.Background(), browser.OwnerNodeID, "POST", "/_center/browsers/"+browserID+"/start", body)
	if err != nil {
		s.revokeJumpGrantForOwner("browser:" + browserID)
		return ManagedBrowserState{}, err
	}
	deadline := int64(0)
	if state.RunState == "running" {
		deadline = s.now().Add(time.Duration(noderuntime.NodeOfflineWindowSeconds(s.EffectiveNodeHeartbeatSeconds(browser.OwnerNodeID))) * time.Second).Unix()
	}
	if err := s.syncManagedBrowser(browserID, state, "", deadline); err != nil {
		return ManagedBrowserState{}, err
	}
	return state, nil
}

func (s *Server) StopManagedBrowser(browserID string) (result ManagedBrowserState, actionErr error) {
	defer func() { s.appendCommandLog("stop", "", browserID, actionErr) }()
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	s.closeCenterViews("browser:" + browserID)
	s.revokeJumpGrantForOwner("browser:" + browserID)
	if !s.HasNodeTunnel(browser.OwnerNodeID) {
		return ManagedBrowserState{}, errors.New("owner node tunnel is offline")
	}
	state, err := s.callNodeState(context.Background(), browser.OwnerNodeID, "POST", "/_center/browsers/"+browserID+"/stop", []byte(`{}`))
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if err := s.syncManagedBrowser(browserID, state, "", 0); err != nil {
		return ManagedBrowserState{}, err
	}
	return state, nil
}

func (s *Server) UpdateManagedBrowserConfig(browserID string, config ManagedBrowserConfig) (result ManagedBrowserState, actionErr error) {
	defer func() { s.appendCommandLog("config", "", browserID, actionErr) }()
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if !s.HasNodeTunnel(browser.OwnerNodeID) {
		return ManagedBrowserState{}, errors.New("owner node tunnel is offline")
	}
	if ownerNode, nErr := s.store.GetNode(browser.OwnerNodeID); nErr == nil {
		if err := validateNodeCapability(ownerNode, "", config.DisplayDriver); err != nil {
			return ManagedBrowserState{}, err
		}
	}
	if config.FingerprintJSON == "" {
		region, regionFound := s.FindRegion(config.RegionID)
		display, displayFound := s.FindDisplay(config.DisplayID)
		if regionFound && displayFound {
			fingerprint, err := json.Marshal(noderuntime.FingerprintConfig{Region: region, Display: display, OSPersona: config.OSPersona})
			if err != nil {
				return ManagedBrowserState{}, err
			}
			config.FingerprintJSON = string(fingerprint)
		}
	}
	if config.GlobalProxyID != "" {
		proxy, password, err := s.store.GetGlobalProxy(config.GlobalProxyID)
		if err != nil {
			return ManagedBrowserState{}, err
		}
		config.ProxyURL, err = globalProxyURL(proxy.Server, proxy.Username, password)
		if err != nil {
			return ManagedBrowserState{}, err
		}
		config.ProxyMode = "set"
		metadata, err := s.proxyMetadata(config.GlobalProxyID)
		if err != nil {
			return ManagedBrowserState{}, err
		}
		config.ProxySuffixMode = metadata.UsernameSuffixMode
		config.ProxyCAPEM = metadata.CAPEM
	}
	payload := struct {
		Name            string   `json:"name"`
		DisplayDriver   string   `json:"display_driver"`
		OSPersona       string   `json:"os_persona"`
		RegionID        string   `json:"region_id"`
		DisplayID       string   `json:"display_id"`
		ProxyMode       string   `json:"proxy_mode"`
		ProxyURL        string   `json:"proxy_url"`
		ProxySuffixMode string   `json:"proxy_suffix_mode"`
		ProxyCAPEM      string   `json:"proxy_ca_pem"`
		FingerprintJSON string   `json:"fingerprint_json"`
		PolicyJSON      string   `json:"policy_json"`
		CacheMode       string   `json:"cache_mode"`
		LeasePolicy     string   `json:"lease_policy"`
		Tags            []string `json:"tags"`
		Notes           string   `json:"notes"`
	}{Name: config.Name, DisplayDriver: config.DisplayDriver, OSPersona: config.OSPersona,
		RegionID: config.RegionID, DisplayID: config.DisplayID, ProxyMode: config.ProxyMode,
		ProxyURL: config.ProxyURL, ProxySuffixMode: config.ProxySuffixMode, ProxyCAPEM: config.ProxyCAPEM,
		FingerprintJSON: config.FingerprintJSON, PolicyJSON: config.PolicyJSON,
		CacheMode: config.CacheMode, LeasePolicy: config.LeasePolicy,
		Tags: config.Tags, Notes: config.Notes}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	state, err := s.callNodeState(context.Background(), browser.OwnerNodeID, "POST", "/_center/browsers/"+browserID+"/config", encoded)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if err := s.syncManagedBrowser(browserID, state, config.LeasePolicy, browser.LeaseDeadlineUnix); err != nil {
		return ManagedBrowserState{}, err
	}
	var desired centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) != 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return ManagedBrowserState{}, err
		}
		if err := json.Unmarshal([]byte(plain), &desired); err != nil {
			return ManagedBrowserState{}, err
		}
	}
	desired.Name = config.Name
	if config.PolicyJSON != "" {
		policy := noderuntime.ParseBrowserPolicy(config.PolicyJSON)
		setDispatchedPolicy(&desired, policy, config.PolicyJSON)
	}
	desired.DisplayDriver = config.DisplayDriver
	desired.OSPersona = config.OSPersona
	desired.RegionID = config.RegionID
	desired.DisplayID = config.DisplayID
	desired.CacheMode = config.CacheMode
	desired.LeasePolicy = config.LeasePolicy
	desired.Tags = config.Tags
	desired.Notes = config.Notes
	if config.ProxyMode == "clear" {
		desired.ProxyURL = ""
		desired.GlobalProxyID = ""
		desired.ProxySuffixMode = ""
		desired.ProxyCAPEM = ""
	}
	if config.ProxyMode == "set" {
		desired.ProxyURL = config.ProxyURL
		desired.GlobalProxyID = config.GlobalProxyID
		desired.ProxySuffixMode = config.ProxySuffixMode
		desired.ProxyCAPEM = config.ProxyCAPEM
	}
	desired.ConfigRev = state.ConfigRev
	encodedDesired, err := json.Marshal(desired)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if err := s.store.SaveDesiredBrowserConfig(browserID, string(encodedDesired)); err != nil {
		return ManagedBrowserState{}, err
	}
	return state, nil
}

func setDispatchedPolicy(browser *centerDispatchedBrowser, policy noderuntime.BrowserPolicy, encoded string) {
	browser.PolicyJSON = encoded
	browser.StartURL = policy.StartURL
	browser.SessionMode = policy.SessionMode
	browser.IdleMode = policy.IdleMode
	browser.IdleMinutes = policy.IdleMinutes
	browser.CacheLimitMode = policy.CacheLimitMode
	browser.CacheLimitMiB = policy.CacheLimitMiB
	browser.DiskWarnMode = policy.DiskWarnMode
	browser.DiskWarnMiB = policy.DiskWarnMiB
	browser.AccountPoolFolder = policy.AccountPoolFolder
	browser.Accounts = policy.Accounts
}

func (s *Server) DeleteManagedBrowser(browserID string) (actionErr error) {
	defer func() { s.appendCommandLog("delete", "", browserID, actionErr) }()
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	s.closeCenterViews("browser:" + browserID)
	s.revokeJumpGrantForOwner("browser:" + browserID)
	if !s.HasNodeTunnel(browser.OwnerNodeID) {
		return errors.New("owner node tunnel is offline")
	}
	response, err := s.nodeTunnelRequest(context.Background(), browser.OwnerNodeID, "POST", "/_center/browsers/"+browserID+"/delete", bytes.NewReader([]byte(`{}`)), jsonHeader())
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return nodeTunnelHTTPError("node browser delete", response)
	}
	if err := s.rememberDeletedBrowserName(browser); err != nil {
		return err
	}
	return s.store.DeleteBrowser(browserID)
}

func (s *Server) LiveMoveManagedBrowser(browserID, targetNodeID string) (actionErr error) {
	defer func() { s.appendCommandLog("move", targetNodeID, browserID, actionErr) }()
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	if browser.OwnerNodeID == targetNodeID {
		return errors.New("target node is already the owner")
	}
	targetNode, err := s.store.GetNode(targetNodeID)
	if err != nil {
		return err
	}
	engine, err := managedBrowserEngine(s, browser)
	if err != nil {
		return err
	}
	if err := validateTargetEngine(targetNode, engine); err != nil {
		return err
	}
	sourceOnline := s.HasNodeTunnel(browser.OwnerNodeID)
	if !sourceOnline && (browser.LatestStateSeq != 0 || len(browser.DesiredConfigCipher) != 0) {
		return errors.New("source node tunnel is offline")
	}
	s.closeCenterViews("browser:" + browserID)
	s.revokeJumpGrantForOwner("browser:" + browserID)
	migrationID, err := randomToken(12)
	if err != nil {
		return err
	}
	if err := s.store.StartMigration(migrationID, browserID, targetNodeID); err != nil {
		return err
	}
	stateSeq := browser.LatestStateSeq
	capsulePath := browser.LatestCapsulePath
	capsuleSHA := browser.LatestCapsuleSHA256
	if sourceOnline {
		body, _ := json.Marshal(struct {
			NextEpoch uint64 `json:"next_epoch"`
		}{NextEpoch: browser.OwnerEpoch + 1})
		response, err := s.nodeTunnelRequest(context.Background(), browser.OwnerNodeID, "POST", "/_center/browsers/"+browserID+"/seal-for-move", bytes.NewReader(body), jsonHeader())
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return nodeTunnelHTTPError("source seal", response)
		}
		var sealed struct {
			StateSeq      uint64 `json:"state_seq"`
			CapsuleSHA256 string `json:"capsule_sha256"`
		}
		if err := json.NewDecoder(response.Body).Decode(&sealed); err != nil {
			response.Body.Close()
			return err
		}
		browser, err = s.store.GetBrowser(browserID)
		if err != nil {
			return err
		}
		stateSeq = sealed.StateSeq
		capsulePath = browser.LatestCapsulePath
		capsuleSHA = sealed.CapsuleSHA256
	}
	if err := s.store.MarkMigrationSourceSealed(migrationID, stateSeq, capsulePath, capsuleSHA); err != nil {
		return err
	}
	if err := s.store.MarkMigrationSourceFenced(migrationID); err != nil {
		return err
	}
	if err := s.store.ActivateMigrationTarget(migrationID); err != nil {
		return err
	}
	return s.activateManagedTarget(browserID, targetNodeID)
}

func (s *Server) ActivateFailoverTarget(browserID, targetNodeID string, confirmAutonomousForce bool) (actionErr error) {
	defer func() { s.appendCommandLog("failover", targetNodeID, browserID, actionErr) }()
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	if browser.OwnerNodeID == targetNodeID {
		return errors.New("target node is already the owner")
	}
	targetNode, err := s.store.GetNode(targetNodeID)
	if err != nil {
		return err
	}
	engine, err := managedBrowserEngine(s, browser)
	if err != nil {
		return err
	}
	if err := validateTargetEngine(targetNode, engine); err != nil {
		return err
	}
	if _, err := s.store.FailoverBrowser(browserID, targetNodeID, s.now().Unix(), confirmAutonomousForce); err != nil {
		return err
	}
	s.closeCenterViews("browser:" + browserID)
	s.revokeJumpGrantForOwner("browser:" + browserID)
	return s.activateManagedTarget(browserID, targetNodeID)
}

func (s *Server) activateManagedTarget(browserID, targetNodeID string) error {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	targetNode, err := s.store.GetNode(targetNodeID)
	if err != nil {
		return err
	}
	if !s.HasNodeTunnel(targetNodeID) {
		return nil
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	displayDriver := snapshot.DisplayDriver
	var desired centerDispatchedBrowser
	hasDesired := len(browser.DesiredConfigCipher) != 0
	if hasDesired {
		encoded, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(encoded), &desired); err != nil {
			return err
		}
		if desired.DisplayDriver != "" {
			displayDriver = desired.DisplayDriver
		}
	}
	caps := parseNodeRuntimeCaps(targetNode.CapabilitiesJSON)
	if len(caps.DisplayDrivers) > 0 && !containsString(caps.DisplayDrivers, displayDriver) {
		displayDriver = caps.DisplayDrivers[0]
		if hasDesired {
			desired.DisplayDriver = displayDriver
			encoded, err := json.Marshal(desired)
			if err != nil {
				return err
			}
			if err := s.store.SaveDesiredBrowserConfig(browserID, string(encoded)); err != nil {
				return err
			}
		}
	}
	request := struct {
		OwnerEpoch    uint64                   `json:"owner_epoch"`
		StateSeq      uint64                   `json:"state_seq"`
		ResumeSeq     uint64                   `json:"resume_seq,omitempty"`
		ConfigRev     uint64                   `json:"config_rev"`
		DEKHex        string                   `json:"dek_hex"`
		DisplayDriver string                   `json:"display_driver,omitempty"`
		Browser       *centerDispatchedBrowser `json:"browser,omitempty"`
	}{OwnerEpoch: browser.OwnerEpoch, StateSeq: browser.LatestStateSeq, ResumeSeq: browser.LatestStateSeq, ConfigRev: browser.ConfigRev}
	if displayDriver != "" {
		request.DisplayDriver = displayDriver
	}
	if browser.LatestStateSeq > 0 {
		capsuleSeq := capsuleSequenceFromPath(browser.LatestCapsulePath, browser.LatestStateSeq)
		capsulePath, err := s.ensureCenterCapsule(context.Background(), browserID, capsuleSeq, browser.LatestCapsulePath)
		if err != nil {
			return err
		}
		file, err := os.Open(capsulePath)
		if err != nil {
			return err
		}
		header, err := capsule.InspectHeader(file)
		file.Close()
		if err != nil {
			return err
		}
		request.StateSeq = header.StateSeq
		dek, err := capsule.UnwrapCenterDEK(header, s.vaultKey.PrivateKey)
		if err != nil {
			return err
		}
		request.DEKHex = hex.EncodeToString(dek)
		clear(dek)
	}
	if browser.LatestStateSeq == 0 && hasDesired {
		desired.DisplayDriver = displayDriver
		request.Browser = &desired
	}
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	state, err := s.callNodeState(context.Background(), targetNodeID, "POST", "/_center/browsers/"+browserID+"/activate-capsule", body)
	if err != nil {
		return err
	}
	if err := s.syncManagedBrowser(browserID, state, "", 0); err != nil {
		return err
	}
	return nil
}

func (s *Server) callNodeState(ctx context.Context, nodeID, method, path string, body []byte) (ManagedBrowserState, error) {
	response, err := s.nodeTunnelRequest(ctx, nodeID, method, path, bytes.NewReader(body), jsonHeader())
	if err != nil {
		return ManagedBrowserState{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ManagedBrowserState{}, nodeTunnelHTTPError("node tunnel", response)
	}
	var state ManagedBrowserState
	if err := json.NewDecoder(response.Body).Decode(&state); err != nil {
		return ManagedBrowserState{}, err
	}
	return state, nil
}

func (s *Server) syncManagedBrowser(browserID string, state ManagedBrowserState, leasePolicy string, deadline int64) error {
	return s.store.SyncCenterBrowserState(browserID, leasePolicy, state.ConfigRev, deadline, state.StateSeq, state.SnapshotJSON)
}

func jsonHeader() http.Header {
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return header
}

func (s *Server) NodeDirectConfig(nodeID string) (NodeDirectSettings, error) {
	encoded, err := s.store.GetSetting("node_direct_" + nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeDirectSettings{}, nil
	}
	if err != nil {
		return NodeDirectSettings{}, err
	}
	var settings NodeDirectSettings
	err = json.Unmarshal([]byte(encoded), &settings)
	return settings, err
}

func (s *Server) SaveNodeDirectConfig(nodeID, directOrigin string, preferDirect bool) error {
	settings, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		return err
	}
	return s.SaveNodeSettings(nodeID, directOrigin, preferDirect, settings.HeartbeatIntervalSeconds)
}

func (s *Server) SaveNodeAutomationLimit(nodeID string, maxSessions int) error {
	if maxSessions < 0 || maxSessions > 64 {
		return errors.New("max ephemeral sessions must be between 0 and 64")
	}
	settings, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		return err
	}
	settings.MaxEphemeralSessions = maxSessions
	return s.saveNodeDirectSettings(nodeID, settings, false)
}

func (s *Server) SaveNodeSettings(nodeID, directOrigin string, preferDirect bool, heartbeatSeconds int) error {
	settings, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		return err
	}
	settings.DirectOrigin = directOrigin
	settings.PreferDirect = preferDirect
	settings.HeartbeatIntervalSeconds = heartbeatSeconds
	return s.saveNodeDirectSettings(nodeID, settings, false)
}

func (s *Server) SaveNodeDirectSettings(nodeID string, settings NodeDirectSettings) error {
	return s.saveNodeDirectSettings(nodeID, settings, true)
}

func (s *Server) saveNodeDirectSettings(nodeID string, settings NodeDirectSettings, defaultManual bool) error {
	if settings.HeartbeatIntervalSeconds != 0 && (settings.HeartbeatIntervalSeconds < noderuntime.MinHeartbeatIntervalSeconds || settings.HeartbeatIntervalSeconds > noderuntime.MaxHeartbeatIntervalSeconds) {
		return errors.New("invalid heartbeat interval")
	}
	if settings.MaxEphemeralSessions < 0 || settings.MaxEphemeralSessions > 64 {
		return errors.New("max ephemeral sessions must be between 0 and 64")
	}
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		return err
	}
	previous, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		return err
	}
	previousLabel := s.EffectiveNodeDNSLabel(nodeID, previous)
	if settings.DirectMode == "" && defaultManual {
		settings.DirectMode = DirectModeManual
	}
	mode := settings.DirectMode
	if mode == "" {
		mode = DirectModeManual
	}
	if mode != DirectModeManual && mode != DirectModeManagedCaddy && mode != DirectModeManagedBuiltin {
		return errors.New("invalid direct mode")
	}
	if settings.DNSLabel != "" {
		label, err := nodedns.NormalizeLabel(settings.DNSLabel)
		if err != nil {
			return err
		}
		settings.DNSLabel = label
		nodes, err := s.store.ListNodes()
		if err != nil {
			return err
		}
		for _, other := range nodes {
			if other.ID == nodeID {
				continue
			}
			otherSettings, err := s.NodeDirectConfig(other.ID)
			if err != nil {
				return err
			}
			if s.EffectiveNodeDNSLabel(other.ID, otherSettings) == label {
				return errors.New("DNS label is already used by another node")
			}
		}
	}
	settings.PublicIPv4, err = normalizePublicIP(settings.PublicIPv4, true)
	if err != nil {
		return err
	}
	settings.PublicIPv6, err = normalizePublicIP(settings.PublicIPv6, false)
	if err != nil {
		return err
	}
	if mode == DirectModeManual {
		if err := validateDirectOrigin(settings.DirectOrigin); err != nil {
			return err
		}
		settings.TLSPort = 0
		if settings.AllowProxyJump && !strings.HasPrefix(strings.ToLower(settings.DirectOrigin), "https://") {
			return errors.New("proxy jump requires an HTTPS direct origin or managed built-in TLS mode")
		}
	}
	if mode == DirectModeManagedCaddy && settings.AllowProxyJump {
		return errors.New("proxy jump is not supported behind Caddy reverse proxy; use managed built-in TLS mode")
	}
	if mode == DirectModeManagedCaddy || mode == DirectModeManagedBuiltin {
		dnsCfg := s.GetNodeDNSConfig()
		if !dnsCfg.Enabled || dnsCfg.Zone == "" {
			return errors.New("managed DNS is not enabled")
		}
		if mode == DirectModeManagedBuiltin {
			if settings.TLSPort == 0 {
				settings.TLSPort = DefaultManagedTLSPort
			}
			if settings.TLSPort != 443 && (settings.TLSPort < 1024 || settings.TLSPort > 65535) {
				return errors.New("invalid managed TLS port")
			}
		}
		if mode == DirectModeManagedCaddy {
			settings.TLSPort = 0
		}
		settings.DirectOrigin, _, _, _, _ = s.ResolveNodeDirect(nodeID, settings, nodeRemoteIP(node))
	}
	if err := s.persistNodeDirectSettings(nodeID, settings); err != nil {
		return err
	}
	label := s.EffectiveNodeDNSLabel(nodeID, settings)
	if previousLabel != label {
		if err := s.dnsPublisher.DeleteNode(previousLabel); err != nil {
			return err
		}
	}
	if err := s.syncNodeDNSRecord(nodeID, nodeRemoteIP(node)); err != nil {
		return err
	}
	if !settings.AllowProxyJump && previous.AllowProxyJump {
		s.revokeAllGrantsForJumpNode(nodeID)
	}
	if !s.HasNodeTunnel(nodeID) {
		return nil
	}
	if err := s.syncNodeDefaultsAndDirect(nodeID, settings, nodeRemoteIP(node)); err != nil {
		return err
	}
	if settings.AllowProxyJump || settings.AllowProxyJump != previous.AllowProxyJump {
		jumpCtx, jumpCancel := context.WithTimeout(context.Background(), 8*time.Second)
		jumpErr := s.pushNodeJumpConfig(jumpCtx, nodeID, settings.AllowProxyJump)
		jumpCancel()
		return jumpErr
	}
	return nil
}

func (s *Server) persistNodeDirectSettings(nodeID string, settings NodeDirectSettings) error {
	encoded, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return s.store.SetSetting("node_direct_"+nodeID, string(encoded))
}

func validateDirectOrigin(directOrigin string) error {
	if directOrigin == "" {
		return nil
	}
	parsed, err := url.Parse(directOrigin)
	if err != nil || (!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) ||
		parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || strings.Contains(directOrigin, "#") {
		return errors.New("invalid direct origin")
	}
	return nil
}

func (s *Server) syncNodeDefaultsAndDirect(nodeID string, settings NodeDirectSettings, observedRemoteIP string) error {
	defaults, err := s.GetBrowserDefaults()
	if err != nil {
		return err
	}
	defaults.HeartbeatIntervalSeconds = s.EffectiveNodeHeartbeatSeconds(nodeID)
	defaultsJSON, err := json.Marshal(defaults)
	if err != nil {
		return err
	}
	response, err := s.nodeTunnelRequest(context.Background(), nodeID, http.MethodPost, "/_center/policies/defaults", bytes.NewReader(defaultsJSON), jsonHeader())
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("node browser defaults sync failed")
	}
	directOrigin, _, _, _, tlsCfg := s.ResolveNodeDirect(nodeID, settings, observedRemoteIP)
	directOriginJSON, err := json.Marshal(struct {
		DirectOrigin string           `json:"direct_origin"`
		ManagedTLS   ManagedTLSConfig `json:"managed_tls"`
	}{DirectOrigin: directOrigin, ManagedTLS: tlsCfg})
	if err != nil {
		return err
	}
	response, err = s.nodeTunnelRequest(context.Background(), nodeID, http.MethodPost, "/_center/direct-origin", bytes.NewReader(directOriginJSON), jsonHeader())
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("node direct origin sync failed")
	}
	return nil
}

func (s *Server) EffectiveNodeHeartbeatSeconds(nodeID string) int {
	settings, err := s.NodeDirectConfig(nodeID)
	if err == nil && settings.HeartbeatIntervalSeconds > 0 {
		return settings.HeartbeatIntervalSeconds
	}
	defaults, err := s.GetBrowserDefaults()
	if err == nil && defaults.HeartbeatIntervalSeconds > 0 {
		return defaults.HeartbeatIntervalSeconds
	}
	return noderuntime.DefaultHeartbeatIntervalSeconds
}

func (s *Server) IssueDirectViewTicket(nodeID, browserID string, ttl time.Duration) (string, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return "", err
	}
	if browser.OwnerNodeID != nodeID {
		return "", errors.New("browser does not belong to node")
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	nonce, err := randomToken(24)
	if err != nil {
		return "", err
	}
	credToken, _ := s.IssueCredToken(browserID, 12*time.Hour)
	payload, err := json.Marshal(directViewTicket{
		NodeID: nodeID, BrowserID: browserID, Nonce: nonce, ExpiresAt: s.now().Add(ttl).Unix(),
		CenterOrigin: s.cfg.PanelOrigin, CredToken: credToken,
	})
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(s.ca.privateKey, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (s *Server) appendCommandLog(action, nodeID, browserID string, actionErr error) {
	record := sqlstore.CommandLogRecord{CreatedAt: s.now().Unix(), Actor: "admin", Action: action, NodeID: nodeID, BrowserID: browserID}
	if actionErr != nil {
		record.State = "failed"
		record.ResultCode = actionErr.Error()
		_ = s.store.AppendCommandLog(record)
		return
	}
	record.State = "complete"
	record.ResultCode = "ok"
	_ = s.store.AppendCommandLog(record)
}
