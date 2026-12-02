package center

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
)

type browserSnapshot struct {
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
}

type globalTemplateConfig struct {
	RegionID  string `json:"region_id"`
	DisplayID string `json:"display_id"`
	OSPersona string `json:"os_persona,omitempty"`
}

type conflictRecord struct {
	BaseRev      uint64 `json:"base_rev"`
	NewRev       uint64 `json:"new_rev"`
	OpID         string `json:"op_id"`
	SnapshotJSON string `json:"snapshot_json"`
}

func (s *Server) handlePageGet(w http.ResponseWriter, r *http.Request, sessionID, csrf string) {
	flash := s.takeFlash(sessionID)
	switch r.URL.Path {
	case "/", "/browsers":
		s.renderDirectory(w, r, csrf, flash)
	case "/nodes":
		s.renderNodes(w, csrf, flash)
	case "/nodes/enroll":
		s.renderNodeEnroll(w, csrf, flash)
	case "/fingerprints":
		s.renderFingerprints(w, csrf, flash)
	case "/fingerprints/health":
		s.renderFingerprintHealth(w, r, csrf, flash)
	case "/proxies":
		s.renderProxies(w, csrf, flash)
	case "/tokens":
		s.renderTokens(w, csrf, flash)
	case "/audit/mcp":
		s.renderMCPAudit(w, r, csrf, flash)
	case "/migrations":
		s.renderMigrations(w, csrf, flash)
	case "/commands":
		s.renderCommands(w, r, csrf, flash)
	case "/settings":
		s.renderSettings(w, r, sessionID, csrf, flash)
	default:
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 3 && parts[0] == "settings" && parts[1] == "system" && parts[2] == "status" {
			s.centerSystemStatus(w, r)
			return
		}
		if len(parts) == 4 && parts[0] == "nodes" && parts[2] == "upgrade" && parts[3] == "status" && validIdentity(parts[1]) {
			s.nodeUpgradeStatus(w, r, parts[1])
			return
		}
		if strings.HasPrefix(r.URL.Path, "/browsers/") {
			s.handleBrowserPageGet(w, r, csrf, flash)
			return
		}
		if len(parts) == 4 && parts[0] == "nodes" && parts[2] == "engines" && parts[3] == "install-status" && validIdentity(parts[1]) {
			s.nodeEngineInstallStatus(w, r, parts[1])
			return
		}
		if len(parts) == 4 && parts[0] == "nodes" && parts[2] == "engines" && parts[3] == "check-updates" {
			if !validIdentity(parts[1]) {
				http.NotFound(w, r)
				return
			}
			s.nodeEngineCheckUpdates(w, r, parts[1])
			return
		}
		if len(parts) == 3 && parts[0] == "nodes" && parts[2] == "engines" && validIdentity(parts[1]) {
			s.renderNodeEngines(w, r, parts[1], csrf, flash)
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Server) nodeEngineCheckUpdates(w http.ResponseWriter, r *http.Request, nodeID string) {
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	summary := s.nodeSummary(node, 0)
	goos := r.URL.Query().Get("goos")
	if goos == "" {
		goos = summary.GOOS
	}
	if goos == "" {
		goos = "linux"
	}
	goarch := r.URL.Query().Get("goarch")
	if goarch == "" {
		goarch = summary.GOARCH
	}
	if goarch == "" {
		goarch = "amd64"
	}
	releases := s.upstreamChecker.Check(r.Context(), goos, goarch, r.URL.Query().Get("force") == "1")
	relations := make(map[string]engines.VersionRelation)
	for _, installed := range summary.InstalledEngines {
		release, found := releases[installed.Engine]
		if !found || release.Error != "" || release.Version == "" {
			continue
		}
		relations[installed.Engine] = engines.CompareVersion(installed.Version, release.Version)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		GOOS      string                             `json:"goos"`
		GOARCH    string                             `json:"goarch"`
		CheckedAt int64                              `json:"checked_at"`
		Releases  map[string]engines.UpstreamRelease `json:"releases"`
		Relations map[string]engines.VersionRelation `json:"relations,omitempty"`
	}{GOOS: goos, GOARCH: goarch, CheckedAt: s.now().Unix(), Releases: releases, Relations: relations})
}

func (s *Server) pageMeta(csrf, nav, title, subtitle, refresh string, flash centerSession, stats []uikit.StatCard) PageMeta {
	badge := ""
	if browsers, err := s.store.ListBrowsers(); err == nil {
		conflicts := countConflicts(browsers)
		if conflicts > 0 {
			badge = strconv.Itoa(conflicts)
		}
	}
	return PageMeta{
		Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
		ActiveNav: nav, PageTitle: title, Subtitle: subtitle, Notice: flash.Notice, NoticeTone: flash.NoticeTone,
		CSRF: csrf, RefreshURL: refresh, ConflictBadge: badge, Stats: stats,
	}
}

func (s *Server) renderDirectory(w http.ResponseWriter, r *http.Request, csrf string, flash centerSession) {
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		http.Error(w, "browser directory unavailable", http.StatusInternalServerError)
		return
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		http.Error(w, "node directory unavailable", http.StatusInternalServerError)
		return
	}
	templates, _ := s.templateChoices()
	proxies, _ := s.proxyChoices()
	defaults, _ := s.GetBrowserDefaults()
	nodeByID := make(map[string]sqlstore.CenterNodeRecord, len(nodes))
	browserCounts := make(map[string]int)
	for _, node := range nodes {
		nodeByID[node.ID] = node
	}
	view := DirectoryView{
		CSRF: csrf, Regions: s.AllRegions(), Displays: s.AllDisplays(),
		GlobalTemplates: templates, GlobalProxies: proxies, Defaults: defaults,
	}
	cloneID := strings.TrimSpace(r.URL.Query().Get("clone"))
	tagSet := make(map[string]bool)
	runningCount := 0
	for _, browser := range browsers {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		node := nodeByID[browser.OwnerNodeID]
		browserCounts[browser.OwnerNodeID]++
		row := s.browserSummary(browser, node, snapshot, defaults)
		if row.IsRunning {
			runningCount++
		}
		if row.RunState == "sealing_local" {
			view.HasTransitional = true
		}
		if cloneID != "" && browser.ID == cloneID {
			view.Clone = ClonePrefill{
				Active: true, SourceName: row.Name, Name: row.Name + " (副本)",
				OwnerNodeID: row.OwnerNodeID, Engine: row.Engine, OSPersona: row.OSPersona,
				DisplayDriver: row.DisplayDriver, RegionID: row.RegionID, DisplayID: row.DisplayID,
				CacheMode: row.CacheMode, LeasePolicy: row.LeasePolicy,
				SessionMode: row.SessionMode, StartURL: row.StartURL,
				TagsCSV: row.TagsCSV, Notes: row.Notes,
			}
		}
		view.Browsers = append(view.Browsers, row)
	}
	for _, row := range view.Browsers {
		for _, tag := range row.Tags {
			tagSet[tag] = true
		}
	}
	for tag := range tagSet {
		view.AllTags = append(view.AllTags, tag)
	}
	sort.Strings(view.AllTags)
	for _, node := range nodes {
		view.Nodes = append(view.Nodes, s.nodeSummary(node, browserCounts[node.ID]))
	}
	conflictCount := countConflicts(browsers)
	conflictTone := ""
	if conflictCount > 0 {
		conflictTone = "amber"
	}
	meta := s.pageMeta(csrf, "browsers", "浏览器管理", "统一管理全部节点的浏览器实例，默认通过中心转发一键打开远程画面。", "/", flash, []uikit.StatCard{
		{Label: "全部浏览器", Value: strconv.Itoa(len(browsers)), Sub: "跨节点受管环境", Icon: "browser"},
		{Label: "运行中", Value: strconv.Itoa(runningCount), Sub: "可直接打开实时画面", Icon: "play", Tone: "green"},
		{Label: "在线节点", Value: strconv.Itoa(countOnlineNodes(nodes, s)), Sub: fmt.Sprintf("共接入 %d 台节点", len(nodes)), Icon: "node"},
		{Label: "待处理异常", Value: strconv.Itoa(conflictCount), Sub: "配置分叉或纪元围栏", Icon: "shield", Tone: conflictTone},
	})
	if err := RenderDirectoryPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) browserSummary(browser sqlstore.CenterBrowserRecord, node sqlstore.CenterNodeRecord, snapshot browserSnapshot, defaults noderuntime.BrowserDefaults) BrowserSummaryRow {
	name := snapshot.Name
	if name == "" {
		name = browser.ID
	}
	engine := snapshot.Engine
	if engine == "" {
		engine = "chromix"
	}
	engineLabel := map[string]string{"chromix": "Chromix", "camoufox": "Camoufox"}[engine]
	if engineLabel == "" {
		engineLabel = engine
	}
	displayDriver := snapshot.DisplayDriver
	if displayDriver == "" {
		displayDriver = "xvnc"
	}
	displayLabel := "TigerVNC / Xvnc"
	if displayDriver == "selkies" {
		displayLabel = "Selkies WebStream"
	}
	nodeName := node.Name
	if nodeName == "" {
		nodeName = browser.OwnerNodeID
	}
	online := s.HasNodeTunnel(browser.OwnerNodeID) || (node.LastHeartbeat != 0 && s.now().Unix()-node.LastHeartbeat <= noderuntime.NodeOfflineWindowSeconds(s.EffectiveNodeHeartbeatSeconds(node.ID)))
	freshness := nodeFreshness(node.LastHeartbeat, s.now())
	if s.HasNodeTunnel(browser.OwnerNodeID) && node.LastHeartbeat == 0 {
		freshness = "实时通道在线"
	}
	osPersona := snapshot.OSPersona
	if osPersona == "" {
		osPersona = "windows"
	}
	osLabel := map[string]string{"windows": "Windows", "macos": "macOS", "linux": "Linux"}[osPersona]
	if osLabel == "" {
		osLabel = osPersona
	}
	regionName := snapshot.RegionName
	if regionName == "" && snapshot.RegionID != "" {
		if reg, ok := s.FindRegion(snapshot.RegionID); ok {
			regionName = reg.Name
		}
	}
	if regionName == "" {
		regionName = "默认区域"
	}
	resolution := snapshot.Resolution
	if resolution == "" || resolution == "0x0" {
		resolution = snapshot.DisplayModeName
	}
	if resolution == "" {
		resolution = "自适应分辨率"
	}
	proxySummary := snapshot.ProxySummary
	if proxySummary == "" || proxySummary == "direct" {
		proxySummary = "直连 (Direct)"
	}
	proxyName := s.resolveBrowserProxyName(browser, proxySummary)
	cacheMode := snapshot.CacheMode
	if cacheMode == "" {
		cacheMode = "local_cached"
	}
	cacheLabel := "本地热缓存"
	if cacheMode == "ephemeral_cache" {
		cacheLabel = "隐私即焚"
	}
	runState := snapshot.RunState
	isRunning := runState == "running" || (runState == "" && browser.LeaseDeadlineUnix > s.now().Unix())
	state, tone, filter := "已停止", "", "stopped"
	if isRunning {
		runState = "running"
		state, tone, filter = "运行中", "success", "running"
	}
	if snapshot.RunState == "sealing_local" {
		state, tone, filter = "封存中", "info", "running"
	}
	if browser.EpochConflictFenced {
		state, tone, filter = "纪元围栏", "danger", "fenced"
	}
	directCfg, _ := s.NodeDirectConfig(browser.OwnerNodeID)
	openModeLabel := "中心转发"
	if directCfg.DirectOrigin != "" && directCfg.PreferDirect {
		openModeLabel = "节点直连"
	}
	policy := noderuntime.ParseBrowserPolicy(snapshot.PolicyJSON)
	if len(policy.Accounts) == 0 && len(snapshot.Accounts) > 0 {
		policy.Accounts = snapshot.Accounts
	}
	if snapshot.SessionMode != "" {
		policy.SessionMode = snapshot.SessionMode
	}
	if snapshot.StartURL != "" {
		policy.StartURL = snapshot.StartURL
	}
	if snapshot.IdleMode != "" {
		policy.IdleMode = snapshot.IdleMode
	}
	if snapshot.IdleMinutes != 0 {
		policy.IdleMinutes = snapshot.IdleMinutes
	}
	if snapshot.CacheLimitMode != "" {
		policy.CacheLimitMode = snapshot.CacheLimitMode
	}
	if snapshot.CacheLimitMiB != 0 {
		policy.CacheLimitMiB = snapshot.CacheLimitMiB
	}
	if snapshot.DiskWarnMode != "" {
		policy.DiskWarnMode = snapshot.DiskWarnMode
	}
	if snapshot.DiskWarnMiB != 0 {
		policy.DiskWarnMiB = snapshot.DiskWarnMiB
	}
	if snapshot.AccountPoolFolder != "" {
		policy.AccountPoolFolder = snapshot.AccountPoolFolder
	}
	if len(policy.Accounts) == 0 {
		if storedPolicy, pErr := s.managedBrowserPolicy(browser); pErr == nil {
			if len(storedPolicy.Accounts) > 0 {
				policy.Accounts = storedPolicy.Accounts
			}
			if policy.AccountPoolFolder == "" {
				policy.AccountPoolFolder = storedPolicy.AccountPoolFolder
			}
			if policy.StartURL == "" {
				policy.StartURL = storedPolicy.StartURL
			}
			if policy.SessionMode == "persistent" && storedPolicy.SessionMode == "account_round" {
				policy.SessionMode = storedPolicy.SessionMode
			}
			if policy.DiskWarnMode == "inherit" && storedPolicy.DiskWarnMode != "inherit" {
				policy.DiskWarnMode = storedPolicy.DiskWarnMode
			}
			if policy.DiskWarnMiB == 0 {
				policy.DiskWarnMiB = storedPolicy.DiskWarnMiB
			}
		}
	}
	sessionModeLabel := "普通浏览器"
	if policy.SessionMode == "account_round" {
		sessionModeLabel = "多账号轮转"
	}
	idleSummary := "跟随全局（永不自动停止）"
	if policy.IdleMode == "inherit" && defaults.GlobalIdleMode == "disconnected" {
		idleSummary = fmt.Sprintf("跟随全局（断开 %d 分钟后停止）", defaults.GlobalIdleMinutes)
	}
	if policy.IdleMode == "off" {
		idleSummary = "永不自动停止"
	}
	if policy.IdleMode == "disconnected" {
		idleSummary = fmt.Sprintf("断开 %d 分钟后停止", policy.IdleMinutes)
	}
	effectiveCache := noderuntime.EffectiveCacheLimitMiB(policy, defaults)
	effectiveBurst := noderuntime.EffectiveCacheStopBurstMiB(policy, defaults)
	effectiveWarn := noderuntime.EffectiveProfileDiskWarnMiB(policy, defaults)
	cacheLimitSummary := "不限制缓存"
	if effectiveCache == 0 && policy.CacheLimitMode == "inherit" {
		cacheLimitSummary = "不限制（跟随全局）"
	}
	if effectiveCache > 0 && policy.CacheLimitMode == "limit" {
		cacheLimitSummary = fmt.Sprintf("上限 %d MiB · 停机兜底 %d MiB", effectiveCache, effectiveBurst)
	}
	if effectiveCache > 0 && policy.CacheLimitMode != "limit" {
		cacheLimitSummary = fmt.Sprintf("跟随全局 %d MiB · 停机兜底 %d MiB", effectiveCache, effectiveBurst)
	}
	diskWarnSummary := "跟随全局（已关闭）"
	if effectiveWarn > 0 {
		diskWarnSummary = fmt.Sprintf("跟随全局 (%d MiB)", effectiveWarn)
	}
	if policy.DiskWarnMode == "off" {
		diskWarnSummary = "已关闭预警"
	}
	if policy.DiskWarnMode == "custom" {
		diskWarnSummary = fmt.Sprintf("自定义 %d MiB", policy.DiskWarnMiB)
	}
	preview := policy.Accounts
	extraAccounts := 0
	if len(preview) > 2 {
		extraAccounts = len(preview) - 2
		preview = preview[:2]
	}
	tagsCSV := strings.Join(snapshot.Tags, ",")
	diskWarn := effectiveWarn > 0 && snapshot.ProfileDiskMiB >= uint64(effectiveWarn)
	return BrowserSummaryRow{
		ID: browser.ID, Name: name, OwnerNodeID: browser.OwnerNodeID, OwnerNodeName: nodeName,
		NodeOnline: online, NodeFreshness: freshness, Engine: engine, EngineLabel: engineLabel,
		EngineVersion: snapshot.EngineVersion, DisplayDriver: displayDriver, DisplayLabel: displayLabel,
		RegionID: snapshot.RegionID, RegionName: regionName, OSPersona: osPersona, OSLabel: osLabel,
		DisplayID: snapshot.DisplayID, DisplayModeName: snapshot.DisplayModeName, Resolution: resolution,
		FingerprintText: regionName + " · " + osLabel, ProxySummary: proxySummary, ProxyName: proxyName,
		CacheMode: cacheMode, CacheLabel: cacheLabel, LeasePolicy: browser.LeasePolicy, LeaseLabel: leaseLabel(browser.LeasePolicy),
		OwnerEpoch: browser.OwnerEpoch, LatestStateSeq: browser.LatestStateSeq, ConfigRev: browser.ConfigRev,
		RunState: runState, IsRunning: isRunning, StateLabel: state, StateTone: tone, FilterState: filter,
		HasDirectOrigin: directCfg.DirectOrigin != "", PreferDirect: directCfg.PreferDirect, DirectOrigin: directCfg.DirectOrigin,
		OpenModeLabel: openModeLabel, Tags: snapshot.Tags, TagsCSV: tagsCSV, Notes: snapshot.Notes,
		HasConflict: browser.ConflictJSON != "" && browser.ConflictJSON != "[]", Fenced: browser.EpochConflictFenced,
		SessionMode: policy.SessionMode, SessionModeLabel: sessionModeLabel, StartURL: policy.StartURL,
		IdleMode: policy.IdleMode, IdleMinutes: policy.IdleMinutes, IdleSummary: idleSummary,
		CacheLimitMode: policy.CacheLimitMode, CacheLimitMiB: policy.CacheLimitMiB, CacheLimitSummary: cacheLimitSummary,
		EffectiveCacheLimitMiB: effectiveCache, EffectiveCacheBurstMiB: effectiveBurst,
		DiskWarnMode: policy.DiskWarnMode, DiskWarnMiB: policy.DiskWarnMiB, DiskWarnSummary: diskWarnSummary,
		AccountPoolFolder: policy.AccountPoolFolder, Accounts: policy.Accounts, AccountPreview: preview,
		ExtraAccountsCount: extraAccounts, ProfileDiskMiB: snapshot.ProfileDiskMiB,
		DiskWarn: diskWarn, DiskWarnThresholdMiB: effectiveWarn,
		ProcessMemMiB: snapshot.ProcessMemMiB, ActiveRound: snapshot.ActiveRound,
		PinnedSnapshotsCount: snapshot.PinnedSnapshotsCount, Collab: snapshot.CollabState,
	}
}

func (s *Server) resolveBrowserProxyName(browser sqlstore.CenterBrowserRecord, proxySummary string) string {
	if proxySummary == "" || proxySummary == "直连 (Direct)" {
		return ""
	}

	var desired centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) > 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err == nil && json.Unmarshal([]byte(plain), &desired) == nil {
			if desired.GlobalProxyID != "" {
				proxy, _, err := s.store.GetGlobalProxy(desired.GlobalProxyID)
				if err == nil && proxy.Name != "" {
					return proxy.Name
				}
			}
		}
	}

	proxyHost := ""
	if desired.ProxyURL != "" {
		if parsed, err := url.Parse(desired.ProxyURL); err == nil {
			proxyHost = parsed.Host
		}
	}
	if proxyHost == "" {
		if parsed, err := url.Parse(proxySummary); err == nil {
			proxyHost = parsed.Host
		}
	}
	if proxyHost == "" {
		parts := strings.Fields(proxySummary)
		if len(parts) == 2 {
			if parsed, err := url.Parse("//" + parts[1]); err == nil {
				proxyHost = parsed.Host
			}
		}
	}
	if proxyHost == "" {
		return ""
	}

	proxies, err := s.store.ListGlobalProxies()
	if err != nil {
		return ""
	}
	for _, proxy := range proxies {
		parsed, err := url.Parse(proxy.Server)
		if err != nil || parsed.Host != proxyHost || proxy.Name == "" {
			continue
		}
		return proxy.Name
	}
	return ""
}

func (s *Server) nodeSummary(node sqlstore.CenterNodeRecord, browserCount int) NodeSummaryRow {
	var capabilities struct {
		Backend             string   `json:"backend"`
		Tier                string   `json:"tier"`
		GOOS                string   `json:"goos"`
		GOARCH              string   `json:"goarch"`
		RemoteIP            string   `json:"remote_ip"`
		TLSListenAddr       string   `json:"tls_listen_addr"`
		TLSCertHost         string   `json:"tls_cert_host"`
		TLSCertState        string   `json:"tls_cert_state"`
		TLSCertNotAfterUnix int64    `json:"tls_cert_not_after_unix"`
		TLSCertError        string   `json:"tls_cert_error"`
		CertNotAfterUnix    int64    `json:"cert_not_after_unix"`
		ActiveBrowsers      int      `json:"active_browsers"`
		MemTotalMiB         uint64   `json:"mem_total_mib"`
		MemUsedMiB          uint64   `json:"mem_used_mib"`
		DiskTotalMiB        uint64   `json:"disk_total_mib"`
		DiskUsedMiB         uint64   `json:"disk_used_mib"`
		NodeVersion         string   `json:"node_version"`
		NodeCommit          string   `json:"node_commit"`
		DeployMode          string   `json:"deploy_mode"`
		BinDir              string   `json:"bin_dir"`
		SelfUpdateSupported bool     `json:"self_update_supported"`
		SelfUpdateReason    string   `json:"self_update_reason"`
		DisplayDrivers      []string `json:"display_drivers"`
		InstalledEngines    []struct {
			Engine  string `json:"engine"`
			Version string `json:"version"`
		} `json:"installed_engines"`
	}
	_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities)
	cachedEngines := s.upstreamChecker.Cached(capabilities.GOOS, capabilities.GOARCH)
	latest := s.CachedPlatformRelease()
	if capabilities.DeployMode == "" {
		capabilities.DeployMode = "native"
		if capabilities.Backend == "docker" {
			capabilities.DeployMode = "docker"
		}
	}
	latestVersion := latest.Tag
	if latestVersion == "" {
		latestVersion = buildinfo.Short()
	}
	updateAvailable := capabilities.NodeVersion != "" && buildinfo.IsOutdated(capabilities.NodeVersion, latestVersion)
	if capabilities.NodeVersion == "" && latest.Tag != "" {
		updateAvailable = true
	}
	versionLabel := capabilities.NodeVersion
	if versionLabel == "" {
		versionLabel = "待上报"
	}
	deployModeLabel := map[string]string{"docker": "Docker DooD", "aio": "Docker AIO", "native": "宿主机原生"}[capabilities.DeployMode]
	tier := capabilities.Tier
	if tier == "" {
		tier = capabilities.Backend
	}
	if tier == "" {
		tier = "native"
	}
	tunnelOnline := s.HasNodeTunnel(node.ID)
	freshness := nodeFreshness(node.LastHeartbeat, s.now())
	tone := "success"
	if !tunnelOnline && (node.LastHeartbeat == 0 || s.now().Unix()-node.LastHeartbeat > noderuntime.NodeOfflineWindowSeconds(s.EffectiveNodeHeartbeatSeconds(node.ID))) {
		tone = "warning"
	}
	directCfg, _ := s.NodeDirectConfig(node.ID)
	directMode := directCfg.DirectMode
	if directMode == "" {
		directMode = DirectModeManual
	}
	directOrigin, managedFQDN, resolvedIPv4, resolvedIPv6, _ := s.ResolveNodeDirect(node.ID, directCfg, capabilities.RemoteIP)
	globalHeartbeatSeconds := noderuntime.DefaultHeartbeatIntervalSeconds
	if defaults, err := s.GetBrowserDefaults(); err == nil {
		globalHeartbeatSeconds = defaults.HeartbeatIntervalSeconds
	}
	effectiveHeartbeatSeconds := s.EffectiveNodeHeartbeatSeconds(node.ID)
	heartbeatSource := "跟随全局"
	if directCfg.HeartbeatIntervalSeconds > 0 {
		heartbeatSource = "节点覆写"
	}
	viewModeLabel := "默认中心转发"
	if directOrigin != "" && !directCfg.PreferDirect {
		viewModeLabel = "中心转发（备选直连：" + directOrigin + "）"
	}
	if directOrigin != "" && directCfg.PreferDirect {
		viewModeLabel = "优先节点直连（" + directOrigin + "）"
	}
	certShort := node.CertSerial
	if len(certShort) > 10 {
		certShort = certShort[:10]
	}
	certStatusText, certStatusTone, certNotAfterText, certWarning := "正常", "success", "", false
	if capabilities.CertNotAfterUnix > 0 {
		notAfter := time.Unix(capabilities.CertNotAfterUnix, 0).UTC()
		certNotAfterText = notAfter.Format("2006-01-02")
		daysLeft := int(notAfter.Sub(s.now()) / (24 * time.Hour))
		certStatusText = fmt.Sprintf("有效 · 剩 %d 天", daysLeft)
		if daysLeft <= 10 {
			certStatusTone = "warning"
			certWarning = true
		}
		if daysLeft <= 0 {
			certStatusText = "已过期"
			certStatusTone = "danger"
			certWarning = true
		}
	}
	if node.PendingCertSerial != "" {
		certStatusText = "轮换待确认"
		certStatusTone = "warning"
	}
	installedPills := make([]NodeEnginePill, 0, len(capabilities.InstalledEngines))
	for _, item := range capabilities.InstalledEngines {
		pill := NodeEnginePill{Engine: item.Engine, Version: item.Version}
		if cachedEngines != nil {
			if release, found := cachedEngines[item.Engine]; found && release.Error == "" && release.Version != "" {
				relation := engines.CompareVersion(item.Version, release.Version)
				if relation.HasUpdate() {
					pill.UpstreamVersion = release.Version
					pill.UpdateRelation = string(relation)
				}
			}
		}
		installedPills = append(installedPills, pill)
	}
	memText, memPct, memTone := formatUsageMiB(capabilities.MemUsedMiB, capabilities.MemTotalMiB)
	diskText, diskPct, diskTone := formatUsageMiB(capabilities.DiskUsedMiB, capabilities.DiskTotalMiB)
	tlsCertNotAfterText := ""
	if capabilities.TLSCertNotAfterUnix > 0 {
		tlsCertNotAfterText = time.Unix(capabilities.TLSCertNotAfterUnix, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	}
	tunnelStateText := "未建通道"
	if tunnelOnline {
		tunnelStateText = "mTLS 实时通道已连接"
	}
	contactLines := []string{
		"版本：" + versionLabel,
		"通道：" + tunnelStateText,
		"最近心跳：" + freshness,
		"看屏策略：" + viewModeLabel,
		fmt.Sprintf("心跳：%ds（%s）", effectiveHeartbeatSeconds, heartbeatSource),
	}
	if capabilities.RemoteIP != "" {
		contactLines = append(contactLines, "来源 IP："+capabilities.RemoteIP)
	}
	capsMeta, _ := json.Marshal(struct {
		Engines []NodeEnginePill `json:"engines"`
		Drivers []string         `json:"drivers"`
	}{Engines: installedPills, Drivers: capabilities.DisplayDrivers})
	return NodeSummaryRow{
		ID: node.ID, Name: node.Name, HeartbeatIntervalSeconds: directCfg.HeartbeatIntervalSeconds,
		EffectiveHeartbeatSeconds: effectiveHeartbeatSeconds, GlobalHeartbeatSeconds: globalHeartbeatSeconds, TierLabel: tier, TierTone: "info",
		GOOS: capabilities.GOOS, GOARCH: capabilities.GOARCH, RemoteIP: capabilities.RemoteIP,
		NodeVersion: capabilities.NodeVersion, NodeCommit: capabilities.NodeCommit, DeployMode: capabilities.DeployMode,
		DeployModeLabel: deployModeLabel, BinDir: capabilities.BinDir, SelfUpdateSupported: capabilities.SelfUpdateSupported,
		SelfUpdateReason: capabilities.SelfUpdateReason, UpdateAvailable: updateAvailable,
		ManualUpgradeCmd: buildManualUpgradeCommand("node", capabilities.DeployMode, capabilities.BinDir, capabilities.GOARCH, latest.Tag),
		TunnelOnline:     tunnelOnline, CertSerial: node.CertSerial, CertSerialShort: certShort,
		PendingCertSerial: node.PendingCertSerial, CertStatusText: certStatusText, CertStatusTone: certStatusTone,
		CertNotAfterText: certNotAfterText, CertWarning: certWarning,
		FreshnessText: freshness, FreshnessTone: tone, ContactDetails: strings.Join(contactLines, "\n"),
		DirectOrigin: directOrigin, PreferDirect: directCfg.PreferDirect, DirectMode: directMode,
		DNSLabel: directCfg.DNSLabel, DefaultDNSLabel: nodedns.DefaultNodeLabel(node.ID), ManagedFQDN: managedFQDN,
		PublicIPv4: directCfg.PublicIPv4, PublicIPv6: directCfg.PublicIPv6,
		ResolvedIPv4: resolvedAddressText(resolvedIPv4), ResolvedIPv6: resolvedAddressText(resolvedIPv6),
		TLSPort: directCfg.TLSPort, TLSListenAddr: capabilities.TLSListenAddr, TLSCertHost: capabilities.TLSCertHost,
		TLSCertState: capabilities.TLSCertState, TLSCertNotAfterText: tlsCertNotAfterText, TLSCertError: capabilities.TLSCertError,
		ViewModeLabel: viewModeLabel,
		BrowserCount:  browserCount, ActiveBrowsers: capabilities.ActiveBrowsers,
		InstalledEngines: installedPills, DisplayDrivers: capabilities.DisplayDrivers, CapabilitiesMetaJSON: string(capsMeta),
		MemText: memText, MemPct: memPct, MemTone: memTone,
		DiskText: diskText, DiskPct: diskPct, DiskTone: diskTone,
	}
}

func resolvedAddressText(address netip.Addr) string {
	if !address.IsValid() {
		return ""
	}
	return address.String()
}

func formatUsageMiB(used, total uint64) (string, int, string) {
	if total == 0 {
		return "待上报", -1, ""
	}
	pct := int((used * 100) / total)
	if pct > 100 {
		pct = 100
	}
	tone := ""
	if pct >= 85 {
		tone = "danger"
	}
	if pct >= 70 && pct < 85 {
		tone = "warn"
	}
	if total >= 1024 {
		return fmt.Sprintf("%.1f / %.1f GiB", float64(used)/1024, float64(total)/1024), pct, tone
	}
	return fmt.Sprintf("%d / %d MiB", used, total), pct, tone
}

func countOnlineNodes(nodes []sqlstore.CenterNodeRecord, s *Server) int {
	count := 0
	now := s.now().Unix()
	for _, node := range nodes {
		if s.HasNodeTunnel(node.ID) || (node.LastHeartbeat != 0 && now-node.LastHeartbeat <= noderuntime.NodeOfflineWindowSeconds(s.EffectiveNodeHeartbeatSeconds(node.ID))) {
			count++
		}
	}
	return count
}

func countConflicts(browsers []sqlstore.CenterBrowserRecord) int {
	count := 0
	for _, browser := range browsers {
		if browser.ConflictJSON != "" && browser.ConflictJSON != "[]" || browser.EpochConflictFenced {
			count++
		}
	}
	return count
}

func (s *Server) handleBrowserPageGet(w http.ResponseWriter, r *http.Request, csrf string, flash centerSession) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) == 4 && parts[0] == "browsers" && parts[2] == "capsules" && parts[3] == "latest" {
		s.downloadCenterCapsule(w, parts[1])
		return
	}
	if len(parts) != 2 || !validIdentity(parts[1]) {
		http.NotFound(w, r)
		return
	}
	s.renderBrowser(w, r, parts[1], csrf, flash)
}

func (s *Server) downloadCenterCapsule(w http.ResponseWriter, browserID string) {
	if !validIdentity(browserID) {
		http.NotFound(w, nil)
		return
	}
	browser, err := s.store.GetBrowser(browserID)
	if err != nil || browser.LatestCapsulePath == "" {
		http.NotFound(w, nil)
		return
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	file, err := os.Open(browser.LatestCapsulePath)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	defer file.Close()
	fileInfo, err := file.Stat()
	if err != nil {
		http.Error(w, "capsule metadata unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", capsule.DownloadDisposition(snapshot.Name, browserID, browser.LatestStateSeq, fileInfo.ModTime()))
	_, _ = io.Copy(w, file)
}

func (s *Server) renderBrowser(w http.ResponseWriter, r *http.Request, browserID, csrf string, flash centerSession) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	nodes, err := s.store.ListNodes()
	if err != nil {
		http.Error(w, "node directory unavailable", http.StatusInternalServerError)
		return
	}
	proxies, _ := s.proxyChoices()
	defaults, _ := s.GetBrowserDefaults()
	_, allTags := s.browserChoicesAndTags()
	leaseDeadline := "未运行"
	if browser.LeaseDeadlineUnix > 0 {
		leaseDeadline = time.Unix(browser.LeaseDeadlineUnix, 0).UTC().Format(time.RFC3339)
	}
	ownerNode := findNode(nodes, browser.OwnerNodeID)
	row := s.browserSummary(browser, ownerNode, snapshot, defaults)
	driverOptions, driverUnsupported, driversKnown := buildDisplayDriverOptions(ownerNode.CapabilitiesJSON, row.DisplayDriver)
	timezone := snapshot.Timezone
	if timezone == "" {
		timezone = "自动匹配区域"
	}
	capsuleTimeText := "尚未封存胶囊"
	if browser.LatestStateSeq > 0 {
		sealedAt := time.Time{}
		if info, statErr := os.Stat(browser.LatestCapsulePath); statErr == nil {
			sealedAt = info.ModTime()
		}
		if sealedAt.IsZero() && browser.UpdatedAt > 0 {
			sealedAt = time.Unix(browser.UpdatedAt, 0)
		}
		capsuleTimeText = fmt.Sprintf("Seq #%d", browser.LatestStateSeq)
		if !sealedAt.IsZero() {
			capsuleTimeText = sealedAt.Local().Format("2006-01-02 15:04:05")
		}
	}
	var snapRows []SnapshotRowView
	var roundStatus noderuntime.RoundStatus
	if s.HasNodeTunnel(browser.OwnerNodeID) {
		if snaps, sErr := s.ListBrowserSnapshots(r.Context(), browserID); sErr == nil {
			for _, item := range snaps {
				sizeText := "—"
				if item.SizeBytes > 0 {
					sizeText = fmt.Sprintf("%.2f MiB", float64(item.SizeBytes)/(1024*1024))
				}
				created := "—"
				if item.CreatedAt > 0 {
					created = time.Unix(item.CreatedAt, 0).UTC().Format("2006-01-02 15:04")
				}
				snapRows = append(snapRows, SnapshotRowView{StateSeq: item.StateSeq, Note: item.Note, SizeText: sizeText, CreatedText: created})
			}
		}
		if row.SessionMode == "account_round" {
			roundStatus, _ = s.GetBrowserRound(r.Context(), browserID)
		}
	}
	brokerStatus := CredBrokerStatus{Status: "unconfigured"}
	var brokerItems []CredBrokerItem
	if s.credBroker != nil {
		brokerStatus = s.credBroker.Status(r.Context())
		if brokerStatus.Reachable && !brokerStatus.Locked {
			brokerItems, _ = s.credBroker.Items(r.Context(), "", "", "")
		}
	}
	collabState := snapshot.CollabState
	if s.HasNodeTunnel(browser.OwnerNodeID) {
		if liveCollab, cErr := s.GetCollabState(r.Context(), browserID); cErr == nil {
			collabState = liveCollab
		}
	}
	fp5Report, fpCfg, _ := s.GetBrowserFingerprint(r.Context(), browserID)
	fp5ObservedText := "尚未体检"
	if fp5Report != nil && fp5Report.ObservedAt > 0 {
		fp5ObservedText = time.Unix(fp5Report.ObservedAt, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	}
	view := CenterBrowserDetailView{
		CSRF: csrf, Browser: row, Timezone: timezone, CapsuleTimeText: capsuleTimeText, CapsuleSHA256: browser.LatestCapsuleSHA256,
		CenterVaultDir:    filepath.Join(s.cfg.Dir, "capsules", browserID),
		LeaseDeadlineText: leaseDeadline, CurrentSnapshotJSON: browser.SnapshotJSON,
		Regions: s.AllRegions(), Displays: s.AllDisplays(),
		GlobalProxies: proxies, TargetNodes: targetNodeChoices(nodes, browser.OwnerNodeID, s),
		AllTags: allTags, Defaults: defaults, Snapshots: snapRows, Round: roundStatus,
		CredBroker: brokerStatus, BrokerItems: brokerItems,
		Collab: collabState, Fingerprint: fpCfg, FP5: fp5Report, FP5ObservedText: fp5ObservedText,
		LanguagesCSV:         strings.Join(fpCfg.Region.Languages, ", "),
		DisplayDriverOptions: driverOptions, CurrentDriverUnsupported: driverUnsupported, OwnerDriversKnown: driversKnown,
	}
	if browser.LatestStateSeq > 0 {
		view.LatestCapsuleFile = fmt.Sprintf("%d.bpbundle", browser.LatestStateSeq)
	}
	if view.CurrentSnapshotJSON == "" {
		view.CurrentSnapshotJSON = `{}`
	}
	if browser.ConflictJSON != "" {
		var conflicts []conflictRecord
		if json.Unmarshal([]byte(browser.ConflictJSON), &conflicts) != nil {
			http.Error(w, "browser conflicts are invalid", http.StatusInternalServerError)
			return
		}
		for _, conflict := range conflicts {
			view.Conflicts = append(view.Conflicts, ConflictItemView{BaseRev: conflict.BaseRev, NewRev: conflict.NewRev, OpID: conflict.OpID, SnapshotJSON: conflict.SnapshotJSON})
		}
	}
	meta := s.pageMeta(csrf, "browsers", row.Name, "管理单实例远程画面、指纹网络配置与跨节点容灾迁移。", "/browsers/"+browser.ID, flash, nil)
	if err := RenderCenterBrowserPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func findNode(nodes []sqlstore.CenterNodeRecord, nodeID string) sqlstore.CenterNodeRecord {
	for _, node := range nodes {
		if node.ID == nodeID {
			return node
		}
	}
	return sqlstore.CenterNodeRecord{}
}

func targetNodeChoices(nodes []sqlstore.CenterNodeRecord, current string, server *Server) []NodeSummaryRow {
	choices := make([]NodeSummaryRow, 0, len(nodes))
	for _, node := range nodes {
		if node.ID == current {
			continue
		}
		choices = append(choices, server.nodeSummary(node, 0))
	}
	return choices
}

func (s *Server) renderNodes(w http.ResponseWriter, csrf string, flash centerSession) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		http.Error(w, "node directory unavailable", http.StatusInternalServerError)
		return
	}
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		http.Error(w, "browser directory unavailable", http.StatusInternalServerError)
		return
	}
	counts := make(map[string]int)
	for _, browser := range browsers {
		counts[browser.OwnerNodeID]++
	}
	latest := s.CachedPlatformRelease()
	view := NodesPageView{CSRF: csrf, CenterCertAlert: s.CenterCertStatus().Alert, CenterVersion: buildinfo.Short(),
		LatestRelease: latest, NodeDNS: s.GetNodeDNSConfig(), DNSListenAddr: s.DNSListenAddr()}
	for _, node := range nodes {
		summary := s.nodeSummary(node, counts[node.ID])
		if summary.CertWarning {
			view.HasCertAlert = true
		}
		if summary.PendingCertSerial != "" {
			view.HasRotatingCert = true
		}
		view.Nodes = append(view.Nodes, summary)
		if summary.UpdateAvailable {
			view.OutdatedCount++
		}
	}
	meta := s.pageMeta(csrf, "nodes", "节点管理", "查看节点连接、IP 地址、mTLS 证书有效期、已装引擎与驱动及宿主机资源水位。", "/nodes", flash, []uikit.StatCard{
		{Label: "已接入节点", Value: strconv.Itoa(len(nodes)), Sub: "受管运行底座", Icon: "node"},
		{Label: "在线节点", Value: strconv.Itoa(countOnlineNodes(nodes, s)), Sub: "mTLS 通道或心跳正常", Icon: "play", Tone: "green"},
		{Label: "承载浏览器", Value: strconv.Itoa(len(browsers)), Sub: "跨节点实例总数", Icon: "browser"},
	})
	if err := RenderNodesPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) renderNodeEngines(w http.ResponseWriter, r *http.Request, nodeID, csrf string, flash centerSession) {
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	summary := s.nodeSummary(node, 0)
	view := NodeEnginesPageView{CSRF: csrf, Node: summary, Online: s.HasNodeTunnel(nodeID), GOOS: summary.GOOS, GOARCH: summary.GOARCH,
		Catalog: engines.CatalogForPlatform(summary.GOOS, summary.GOARCH), InstalledVersions: make(map[string]string),
		InstallJobs: make(map[string]engines.InstallProgress)}
	for _, installed := range summary.InstalledEngines {
		view.InstalledVersions[installed.Engine] = installed.Version
	}
	if view.Online {
		resp, listErr := s.GetNodeEngineInstallStatus(r.Context(), nodeID)
		if listErr != nil {
			view.LoadError = "读取节点引擎安装状态失败：" + listErr.Error()
		}
		if listErr == nil {
			view.GOOS = resp.GOOS
			view.GOARCH = resp.GOARCH
			view.EngineRoot = resp.EngineRoot
			view.Catalog = resp.Catalog
			view.InstallJobs = resp.Jobs
			for _, job := range view.InstallJobs {
				if job.Active {
					view.HasActiveInstall = true
				}
			}
			for _, rec := range resp.Engines {
				view.InstalledVersions[rec.Engine] = rec.Version
				installed := "—"
				if rec.InstalledAt > 0 {
					installed = time.Unix(rec.InstalledAt, 0).UTC().Format("2006-01-02 15:04")
				}
				view.Engines = append(view.Engines, NodeEngineRowView{
					Engine: rec.Engine, Version: rec.Version, GOOS: rec.GOOS, GOARCH: rec.GOARCH,
					InstallDir: rec.InstallDir, InstalledText: installed,
				})
			}
		}
	}
	if !view.Online {
		view.Catalog = engines.CatalogForPlatform(view.GOOS, view.GOARCH)
	}
	view.HasCachedUpdates = s.upstreamChecker.Cached(view.GOOS, view.GOARCH) != nil
	meta := s.pageMeta(csrf, "nodes", "节点引擎管理 · "+node.Name, "通过反向 mTLS 通道远程查看、登记或移除该节点上的浏览器引擎。", "/nodes/"+nodeID+"/engines", flash, nil)
	if err := RenderNodeEnginesPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) nodeEngineInstallStatus(w http.ResponseWriter, r *http.Request, nodeID string) {
	w.Header().Set("Cache-Control", "no-store")
	status, err := s.GetNodeEngineInstallStatus(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, struct {
			Error string `json:"error"`
		}{"node engine install status unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) renderCommands(w http.ResponseWriter, r *http.Request, csrf string, flash centerSession) {
	beforeID, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	logs, nextBefore, err := s.store.ListCommandLogs(beforeID, 20)
	if err != nil {
		http.Error(w, "command logs unavailable", http.StatusInternalServerError)
		return
	}
	nodes, _ := s.store.ListNodes()
	nodeNames := make(map[string]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	browsers, _ := s.store.ListBrowsers()
	browserNames := make(map[string]string, len(browsers))
	for _, b := range browsers {
		var snap browserSnapshot
		_ = json.Unmarshal([]byte(b.SnapshotJSON), &snap)
		browserNames[b.ID] = snap.Name
	}
	view := CommandsPageView{CSRF: csrf, NextBeforeID: nextBefore}
	for _, rec := range logs {
		tone := "success"
		if rec.State != "ok" && rec.State != "completed" {
			tone = "danger"
		}
		view.Rows = append(view.Rows, CommandLogRowView{
			ID: rec.ID, TimeText: time.Unix(rec.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			Actor: rec.Actor, Action: rec.Action, ActionLabel: commandActionLabel(rec.Action),
			NodeID: rec.NodeID, NodeName: nodeNames[rec.NodeID],
			BrowserID: rec.BrowserID, BrowserName: browserNames[rec.BrowserID],
			State: rec.State, StateTone: tone, ResultCode: rec.ResultCode,
		})
	}
	meta := s.pageMeta(csrf, "commands", "操作记录", "追踪中心下发的实例新建、启停、配置同步、搬家及节点证书轮换历史。", "/commands", flash, nil)
	if err := RenderCommandsPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func commandActionLabel(action string) string {
	labels := map[string]string{
		"create_browser":      "新建浏览器",
		"start_browser":       "启动浏览器",
		"stop_browser":        "停止并封存",
		"update_config":       "更新配置",
		"delete_browser":      "删除浏览器",
		"live_move":           "跨节点搬家",
		"failover":            "异地灾备接管",
		"renew_cert":          "轮换节点证书",
		"center_upgrade":      "升级管理中心",
		"node_upgrade":        "远程升级节点",
		"node_pull_images":    "刷新节点基础镜像",
		"center_state_backup": "中心全量加密热备",
	}
	if label := labels[action]; label != "" {
		return label
	}
	return action
}

func (s *Server) renderNodeEnroll(w http.ResponseWriter, csrf string, flash centerSession) {
	dnsCfg := s.GetNodeDNSConfig()
	view := NodeEnrollView{
		CSRF:              csrf,
		CenterOrigin:      s.cfg.PanelOrigin,
		MintedEnrollToken: flash.MintedEnroll,
		ManagedDNSEnabled: dnsCfg.Enabled && s.DNSListenAddr() != "",
		ManagedDNSZone:    dnsCfg.Zone,
		DefaultTLSPort:    DefaultManagedTLSPort,
	}
	meta := s.pageMeta(csrf, "nodes", "接入新节点向导", "签发一次性注册令牌并按环境生成部署与 mTLS 注册命令。", "/nodes/enroll", flash, nil)
	if err := RenderNodeEnrollPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) renderFingerprints(w http.ResponseWriter, csrf string, flash centerSession) {
	records, err := s.store.ListGlobalTemplates()
	if err != nil {
		http.Error(w, "template list unavailable", http.StatusInternalServerError)
		return
	}
	builtinRegions := fptemplates.BuiltinRegions()
	customRegions := s.CustomRegions()
	allRegions := append(append([]fptemplates.RegionTemplate{}, builtinRegions...), customRegions...)
	builtinDisplays := fptemplates.BuiltinDisplays()
	customDisplays := s.CustomDisplays()
	allDisplays := append(append([]fptemplates.DisplayTemplate{}, builtinDisplays...), customDisplays...)
	regionNames := make(map[string]string, len(allRegions))
	regionRows := make([]RegionRowView, 0, len(allRegions))
	for _, item := range builtinRegions {
		regionNames[item.ID] = item.Name + " (" + item.Timezone + ")"
		regionRows = append(regionRows, RegionRowView{ID: item.ID, Name: item.Name, Timezone: item.Timezone, LanguagesCSV: strings.Join(item.Languages, ", ")})
	}
	for _, item := range customRegions {
		regionNames[item.ID] = item.Name + " (" + item.Timezone + ")"
		regionRows = append(regionRows, RegionRowView{ID: item.ID, Name: item.Name, Timezone: item.Timezone, LanguagesCSV: strings.Join(item.Languages, ", "), IsCustom: true})
	}
	displayNames := make(map[string]string, len(allDisplays))
	displayRows := make([]DisplayRowView, 0, len(allDisplays))
	for _, item := range builtinDisplays {
		displayNames[item.ID] = item.Name
		displayRows = append(displayRows, DisplayRowView{ID: item.ID, Name: item.Name, Mode: item.Mode, Width: item.Width, Height: item.Height, DPR: item.DPR})
	}
	for _, item := range customDisplays {
		displayNames[item.ID] = item.Name
		displayRows = append(displayRows, DisplayRowView{ID: item.ID, Name: item.Name, Mode: item.Mode, Width: item.Width, Height: item.Height, DPR: item.DPR, IsCustom: true})
	}
	view := FingerprintsPageView{CSRF: csrf, RegionRows: regionRows, DisplayRows: displayRows, Regions: allRegions, Displays: allDisplays}
	for _, record := range records {
		var cfg globalTemplateConfig
		_ = json.Unmarshal([]byte(record.ConfigJSON), &cfg)
		osLabel := map[string]string{"windows": "Windows", "macos": "macOS", "linux": "Linux"}[cfg.OSPersona]
		if osLabel == "" {
			osLabel = "Windows"
		}
		regLabel := regionNames[cfg.RegionID]
		if regLabel == "" {
			regLabel = cfg.RegionID
		}
		dispLabel := displayNames[cfg.DisplayID]
		if dispLabel == "" {
			dispLabel = cfg.DisplayID
		}
		view.Templates = append(view.Templates, GlobalTemplateRowView{
			ID: record.ID, Name: record.Name, RegionName: regLabel, DisplayName: dispLabel,
			OSPersona: osLabel, UpdatedText: time.Unix(record.UpdatedAt, 0).UTC().Format("2006-01-02 15:04"),
		})
	}
	meta := s.pageMeta(csrf, "fingerprints", "指纹模板", "管理中心全局自定义指纹模板，并新增或维护自定义地区与屏幕规格预设。", "/fingerprints", flash, nil)
	if err := RenderFingerprintsPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func proxyCountryOptions() []PresetChoice {
	return []PresetChoice{
		{ID: "", Name: "不指定 / 自动检测"},
		{ID: "US", Name: "US · 美国"}, {ID: "GB", Name: "GB · 英国"}, {ID: "DE", Name: "DE · 德国"},
		{ID: "FR", Name: "FR · 法国"}, {ID: "NL", Name: "NL · 荷兰"}, {ID: "CA", Name: "CA · 加拿大"},
		{ID: "AU", Name: "AU · 澳大利亚"}, {ID: "JP", Name: "JP · 日本"}, {ID: "SG", Name: "SG · 新加坡"},
		{ID: "KR", Name: "KR · 韩国"}, {ID: "HK", Name: "HK · 中国香港"}, {ID: "TW", Name: "TW · 中国台湾"},
		{ID: "BR", Name: "BR · 巴西"}, {ID: "IN", Name: "IN · 印度"}, {ID: "IT", Name: "IT · 意大利"},
		{ID: "ES", Name: "ES · 西班牙"}, {ID: "SE", Name: "SE · 瑞典"}, {ID: "CH", Name: "CH · 瑞士"},
	}
}

func (s *Server) renderProxies(w http.ResponseWriter, csrf string, flash centerSession) {
	records, err := s.ListStructuredProxies()
	if err != nil {
		http.Error(w, "proxy list unavailable", http.StatusInternalServerError)
		return
	}
	nodes, _ := s.store.ListNodes()
	nodeRows := make([]NodeSummaryRow, 0, len(nodes))
	for _, n := range nodes {
		nodeRows = append(nodeRows, s.nodeSummary(n, 0))
	}
	geoEnabled, geoSource, geoDefault := s.GeoIPStatus()
	view := ProxiesPageView{
		CSRF: csrf, Nodes: nodeRows, GeoIPEnabled: geoEnabled, GeoIPSource: geoSource,
		GeoIPDefault: geoDefault, CountryOptions: proxyCountryOptions(),
	}
	for _, rec := range records {
		protoLabel := strings.ToUpper(rec.Protocol)
		authLabel := "无认证"
		if rec.Auth == "username_password" {
			authLabel = "用户名/密码"
		}
		if rec.Auth == "basic" {
			authLabel = "Basic 认证"
		}
		exitLabel := "动态 IP"
		if rec.ExitIPMode == "fixed" {
			exitLabel = "固定 IP"
		}
		row := GlobalProxyRowView{
			ID: rec.ID, Name: rec.Name, Protocol: rec.Protocol, ProtocolLabel: protoLabel,
			Auth: rec.Auth, AuthLabel: authLabel, Host: rec.Host, Port: rec.Port, Server: rec.Server,
			Username: rec.Username, HasPassword: rec.HasPassword, ExitIPMode: rec.ExitIPMode,
			ExitIPModeLabel: exitLabel, ExitCountry: rec.ExitCountry,
			UsernameSuffixMode: rec.UsernameSuffixMode, IsStickyResin: rec.UsernameSuffixMode == "dot",
			CAPEM: rec.CAPEM, State: rec.State, IsActive: rec.State != "disabled",
			UpdatedText:         time.Unix(rec.UpdatedAt, 0).UTC().Format("2006-01-02 15:04"),
			ReferencingBrowsers: rec.ReferencingBrowsers,
		}
		if rec.LatestProbe != nil {
			row.HasProbe = true
			row.ProbeOK = rec.LatestProbe.OK
			row.ProbeLatencyMs = rec.LatestProbe.LatencyMs
			row.ProbeExitIP = rec.LatestProbe.ExitIP
			row.ProbeCountry = rec.LatestProbe.DetectedCountry
			row.ProbeMismatch = rec.LatestProbe.CountryMismatch
			row.ProbeNodeName = rec.LatestProbe.NodeName
			if rec.LatestProbe.ObservedAt > 0 {
				row.ProbeTimeText = time.Unix(rec.LatestProbe.ObservedAt, 0).UTC().Format("01-02 15:04")
			}
			row.ProbeError = rec.LatestProbe.Error
		}
		view.Proxies = append(view.Proxies, row)
	}
	meta := s.pageMeta(csrf, "proxies", "网络代理", "集中管理加密存储的结构化代理池（支持 SOCKS5/HTTP/HTTPS、Resin 粘性账号及多节点实测巡检与 GeoIP 核验）。", "/proxies", flash, nil)
	if err := RenderProxiesPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) browserChoicesAndTags() ([]PresetChoice, []string) {
	browsers, _ := s.store.ListBrowsers()
	choices := make([]PresetChoice, 0, len(browsers))
	tagSet := make(map[string]bool)
	for _, browser := range browsers {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		name := snapshot.Name
		if name == "" {
			name = browser.ID
		}
		choices = append(choices, PresetChoice{ID: browser.ID, Name: name})
		for _, tag := range s.managedBrowserTags(browser) {
			tagSet[tag] = true
		}
	}
	tags := make([]string, 0, len(tagSet))
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return choices, tags
}

func parseTokenScopeUI(scopesJSON string, browsers []PresetChoice) (string, string, []TokenBrowserCheck, string, string, []string) {
	nameByID := make(map[string]string, len(browsers))
	for _, b := range browsers {
		nameByID[b.ID] = b.Name
	}
	mode, singleID := "all", ""
	selectedIDs := make(map[string]bool)
	var tags []string
	var list []string
	if json.Unmarshal([]byte(scopesJSON), &list) == nil {
		for _, item := range list {
			if item == "*" {
				mode = "all"
			}
			if item != "*" {
				selectedIDs[item] = true
			}
		}
		if len(selectedIDs) > 0 {
			mode = "browsers"
		}
	}
	var scope tokenScope
	if len(list) == 0 && json.Unmarshal([]byte(scopesJSON), &scope) == nil {
		if scope.Mode != "" {
			mode = scope.Mode
		}
		if scope.BrowserID == "*" {
			mode = "all"
		}
		if scope.BrowserID != "" && scope.BrowserID != "*" {
			if mode == "all" {
				mode = "single"
			}
			singleID = scope.BrowserID
			selectedIDs[scope.BrowserID] = true
		}
		for _, id := range append(append([]string{}, scope.BrowserIDs...), scope.Browsers...) {
			if id == "*" {
				mode = "all"
			}
			if id != "*" && id != "" {
				selectedIDs[id] = true
			}
		}
		if len(scope.Tags) > 0 {
			mode = "tags"
			tags = scope.Tags
		}
		if mode == "all" && len(selectedIDs) > 0 && scope.Mode == "" {
			mode = "browsers"
		}
	}
	checks := make([]TokenBrowserCheck, 0, len(browsers))
	for _, b := range browsers {
		checks = append(checks, TokenBrowserCheck{ID: b.ID, Name: b.Name, Checked: selectedIDs[b.ID]})
	}
	summary := "全部浏览器 (*)"
	var chips []string
	if mode == "single" {
		label := nameByID[singleID]
		if label == "" {
			label = singleID
		}
		summary = "单实例"
		chips = []string{label}
	}
	if mode == "browsers" {
		summary = fmt.Sprintf("指定 %d 个浏览器", len(selectedIDs))
		for id := range selectedIDs {
			label := nameByID[id]
			if label == "" {
				label = id
			}
			chips = append(chips, label)
		}
		sort.Strings(chips)
	}
	if mode == "tags" {
		summary = "按标签动态匹配"
		for _, t := range tags {
			chips = append(chips, "#"+t)
		}
	}
	return mode, singleID, checks, strings.Join(tags, ", "), summary, chips
}

func buildTokenScopeJSON(mode, singleID string, multiIDs []string, tagsCSV string) (string, error) {
	switch mode {
	case "all", "":
		return `{"mode":"all"}`, nil
	case "single":
		id := strings.TrimSpace(singleID)
		if id == "" || id == "*" {
			return `{"mode":"all"}`, nil
		}
		encoded, err := json.Marshal(tokenScope{Mode: "single", BrowserID: id})
		return string(encoded), err
	case "browsers":
		cleaned := make([]string, 0, len(multiIDs))
		for _, id := range multiIDs {
			id = strings.TrimSpace(id)
			if id != "" {
				cleaned = append(cleaned, id)
			}
		}
		if len(cleaned) == 0 {
			return "", errors.New("请至少选择一个授权浏览器")
		}
		encoded, err := json.Marshal(tokenScope{Mode: "browsers", BrowserIDs: cleaned})
		return string(encoded), err
	case "tags":
		tags := splitTags(tagsCSV)
		if len(tags) == 0 {
			return "", errors.New("请至少填写一个授权标签")
		}
		encoded, err := json.Marshal(tokenScope{Mode: "tags", Tags: tags})
		return string(encoded), err
	}
	return "", errors.New("不支持的授权范围模式")
}

func (s *Server) renderTokens(w http.ResponseWriter, csrf string, flash centerSession) {
	browsers, allTags := s.browserChoicesAndTags()
	manualTokens, err := s.store.ListMCPTokensRich()
	if err != nil {
		http.Error(w, "MCP token list unavailable", http.StatusInternalServerError)
		return
	}
	oauthGrants, _ := s.store.ListOAuthGrants()
	endpoint := strings.TrimRight(s.cfg.PanelOrigin, "/") + "/mcp"
	discovery := strings.TrimRight(s.cfg.PanelOrigin, "/") + "/.well-known/oauth-protected-resource/mcp"
	view := TokensPageView{
		CSRF: csrf, MintedToken: flash.MintedToken, MCPEndpoint: endpoint, OAuthDiscoveryURL: discovery,
		MCPSnippet: `{"url":"` + endpoint + `","headers":{"Authorization":"Bearer bpai1.<token>"}}`,
		Browsers:   browsers, AllTags: allTags,
	}
	nowUnix := s.now().Unix()
	for _, token := range manualTokens {
		short := token.TokenHash
		if len(short) > 12 {
			short = short[:12]
		}
		label := token.Label
		if label == "" {
			label = "未命名令牌 (" + short + ")"
		}
		mode, singleID, checks, tagsCSV, summary, chips := parseTokenScopeUI(token.Scopes, browsers)
		expText, expDate := "永久有效", ""
		if token.ExpiresAt > 0 {
			t := time.Unix(token.ExpiresAt, 0).UTC()
			expText = t.Format("2006-01-02 15:04 UTC")
			expDate = t.Format("2006-01-02")
		}
		lastUsed := "从未使用"
		if token.LastUsedAt > 0 {
			lastUsed = time.Unix(token.LastUsedAt, 0).UTC().Format("2006-01-02 15:04")
		}
		createdText := "—"
		if token.CreatedAt > 0 {
			createdText = time.Unix(token.CreatedAt, 0).UTC().Format("2006-01-02 15:04")
		}
		status, tone, active := "有效", "success", true
		if token.RevokedAt > 0 {
			status, tone, active = "已吊销", "danger", false
		}
		if active && token.ExpiresAt > 0 && nowUnix >= token.ExpiresAt {
			status, tone, active = "已过期", "warning", false
		}
		view.Tokens = append(view.Tokens, TokenSummaryRow{
			Kind: "manual", ID: token.TokenHash, ShortID: short, Label: label, SourceLabel: "手动创建",
			SecretPlain: token.SecretPlain, ScopeMode: mode, ScopeBrowserID: singleID,
			ScopeBrowserChecks: checks, ScopeTagsCSV: tagsCSV, ScopeSummary: summary, ScopeChips: chips,
			AllowCredentialFill: token.AllowCredentialFill, ExpiresDate: expDate, ExpiresText: expText,
			LastUsedText: lastUsed, CreatedText: createdText, StatusText: status, StatusTone: tone,
			Revoked: token.RevokedAt > 0, Active: active,
		})
	}
	for _, grant := range oauthGrants {
		short := grant.GrantID
		if len(short) > 12 {
			short = short[:12]
		}
		label := grant.ClientName
		if label == "" {
			label = "OAuth 客户端 (" + short + ")"
		}
		mode, singleID, checks, tagsCSV, summary, chips := parseTokenScopeUI(grant.ScopesJSON, browsers)
		expText := "永久有效"
		if grant.ExpiresAt > 0 {
			expText = time.Unix(grant.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC")
		}
		lastUsed := "从未使用"
		if grant.LastUsedAt > 0 {
			lastUsed = time.Unix(grant.LastUsedAt, 0).UTC().Format("2006-01-02 15:04")
		}
		createdText := "—"
		if grant.CreatedAt > 0 {
			createdText = time.Unix(grant.CreatedAt, 0).UTC().Format("2006-01-02 15:04")
		}
		status, tone, active := "有效", "success", true
		if grant.RevokedAt > 0 {
			status, tone, active = "已吊销", "danger", false
		}
		if active && grant.ExpiresAt > 0 && nowUnix >= grant.ExpiresAt {
			status, tone, active = "已过期", "warning", false
		}
		view.Tokens = append(view.Tokens, TokenSummaryRow{
			Kind: "oauth", ID: grant.GrantID, ShortID: short, Label: label, SourceLabel: "OAuth 2.0",
			ScopeMode: mode, ScopeBrowserID: singleID, ScopeBrowserChecks: checks, ScopeTagsCSV: tagsCSV,
			ScopeSummary: summary, ScopeChips: chips, AllowCredentialFill: grant.AllowCredentialFill,
			ExpiresText: expText, LastUsedText: lastUsed, CreatedText: createdText,
			StatusText: status, StatusTone: tone, Revoked: grant.RevokedAt > 0, Active: active,
		})
	}
	meta := s.pageMeta(csrf, "tokens", "令牌管理", "统一管理手动 `bpai1.*` 令牌与 OAuth 2.0 PKCE 授权，支持按单实例/多实例/标签动态授权与随时编辑。", "/tokens", flash, nil)
	if err := RenderTokensPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) renderMCPAudit(w http.ResponseWriter, r *http.Request, csrf string, flash centerSession) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	filter := sqlstore.MCPAuditFilter{
		BrowserID: strings.TrimSpace(r.URL.Query().Get("browser_id")),
		TokenID:   strings.TrimSpace(r.URL.Query().Get("token_id")),
		Tool:      strings.TrimSpace(r.URL.Query().Get("tool")),
		Result:    strings.TrimSpace(r.URL.Query().Get("result")),
		Query:     strings.TrimSpace(r.URL.Query().Get("q")),
	}
	total, err := s.store.CountMCPAudits(filter)
	if err != nil {
		http.Error(w, "MCP audit count unavailable", http.StatusInternalServerError)
		return
	}
	totalPages := 0
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	if totalPages > 0 && page > totalPages {
		page = totalPages
	}
	filter.Limit = limit
	pageFilter := filter
	pageFilter.Offset = (page - 1) * limit
	records, err := s.store.ListMCPAudits(pageFilter)
	if err != nil {
		http.Error(w, "MCP audit list unavailable", http.StatusInternalServerError)
		return
	}
	summary := MCPAuditSummary{}
	if total <= limit && page == 1 {
		summary = SummarizeMCPAudits(records)
	}
	if total > limit || page > 1 {
		allFilter := filter
		allFilter.Limit = 0
		allFilter.Offset = 0
		allRecords, err := s.store.ListMCPAudits(allFilter)
		if err != nil {
			http.Error(w, "MCP audit list unavailable", http.StatusInternalServerError)
			return
		}
		summary = SummarizeMCPAudits(allRecords)
	}
	browsers, _ := s.browserChoicesAndTags()
	browserNames := make(map[string]string, len(browsers))
	for _, b := range browsers {
		browserNames[b.ID] = b.Name
	}
	tokenChoices := make([]PresetChoice, 0)
	if manual, listErr := s.store.ListMCPTokensRich(); listErr == nil {
		for _, tok := range manual {
			lbl := tok.Label
			if lbl == "" && len(tok.TokenHash) >= 12 {
				lbl = tok.TokenHash[:12]
			}
			tokenChoices = append(tokenChoices, PresetChoice{ID: tok.TokenHash, Name: lbl})
		}
	}
	if grants, listErr := s.store.ListOAuthGrants(); listErr == nil {
		for _, grant := range grants {
			tokenChoices = append(tokenChoices, PresetChoice{ID: grant.GrantID, Name: grant.ClientName + " (OAuth)"})
		}
	}
	rows := make([]MCPAuditRowView, 0, len(records))
	for _, rec := range records {
		tokLabel := rec.TokenLabel
		if tokLabel == "" {
			tokLabel = rec.TokenID
			if len(tokLabel) > 12 {
				tokLabel = tokLabel[:12]
			}
		}
		rows = append(rows, MCPAuditRowView{
			ID: rec.ID, TimeText: time.Unix(rec.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			TokenID: rec.TokenID, TokenLabel: tokLabel, BrowserID: rec.BrowserID,
			BrowserName: browserNames[rec.BrowserID], Tool: rec.Tool, ArgsSummary: rec.ArgsSummary,
			DurationMs: rec.DurationMs, RemoteIP: rec.RemoteIP, OK: rec.OK,
			ErrorCode: rec.ErrorCode, Summary: rec.Summary,
		})
	}
	rateText := "—"
	if summary.Total > 0 {
		rateText = fmt.Sprintf("%.1f%%", summary.SuccessRate*100)
	}
	view := MCPAuditPageView{
		CSRF: csrf, Summary: summary, SuccessRateText: rateText, Filter: filter,
		Total: total, Page: page, TotalPages: totalPages,
		Browsers: browsers, Tokens: tokenChoices, Rows: rows,
	}
	if page > 1 {
		view.FirstURL = mcpAuditPageURL(filter, 1)
		view.PrevURL = mcpAuditPageURL(filter, page-1)
	}
	if page < totalPages {
		view.NextURL = mcpAuditPageURL(filter, page+1)
		view.LastURL = mcpAuditPageURL(filter, totalPages)
	}
	meta := s.pageMeta(csrf, "audit_mcp", "MCP 调用审计", "追踪所有通过手动令牌或 OAuth 发起的 AI MCP 工具调用、耗时分布与错误码。", "/audit/mcp", flash, nil)
	if err := RenderMCPAuditPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func mcpAuditPageURL(filter sqlstore.MCPAuditFilter, page int) string {
	values := make(url.Values)
	if filter.BrowserID != "" {
		values.Set("browser_id", filter.BrowserID)
	}
	if filter.TokenID != "" {
		values.Set("token_id", filter.TokenID)
	}
	if filter.Tool != "" {
		values.Set("tool", filter.Tool)
	}
	if filter.Result != "" {
		values.Set("result", filter.Result)
	}
	if filter.Query != "" {
		values.Set("q", filter.Query)
	}
	values.Set("limit", strconv.Itoa(filter.Limit))
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	return "/audit/mcp?" + values.Encode()
}

func (s *Server) renderMigrations(w http.ResponseWriter, csrf string, flash centerSession) {
	records, err := s.store.ListMigrations()
	if err != nil {
		http.Error(w, "migration list unavailable", http.StatusInternalServerError)
		return
	}
	browsers, _ := s.store.ListBrowsers()
	names := make(map[string]string, len(browsers))
	for _, browser := range browsers {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		names[browser.ID] = snapshot.Name
	}
	view := MigrationsPageView{CSRF: csrf}
	for _, record := range records {
		tone := "info"
		stageLabel := record.Stage
		if record.Stage == "target_activated" {
			tone = "success"
			stageLabel = "已完成切换"
		}
		bName := names[record.BrowserID]
		if bName == "" {
			bName = record.BrowserID
		}
		view.Migrations = append(view.Migrations, MigrationRowView{
			ID: record.ID, BrowserID: record.BrowserID, BrowserName: bName, SourceNodeID: record.SourceNodeID,
			TargetNodeID: record.TargetNodeID, Stage: record.Stage, StageLabel: stageLabel, StageTone: tone,
			NewEpoch: record.NewEpoch, StateSeq: record.StateSeq,
			UpdatedText: time.Unix(record.UpdatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
		})
	}
	meta := s.pageMeta(csrf, "migrations", "环境迁移", "查看跨节点受控在线搬家流水记录与权属纪元交接历史。", "/migrations", flash, nil)
	if err := RenderMigrationsPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

const settingsAuditPageSize = 15

type settingsAuditPage struct {
	Page       int
	TotalPages int
	PrevPage   int
	NextPage   int
	Start      int
	End        int
}

func settingsAuditPagination(total, requestedPage int) settingsAuditPage {
	totalPages := (total + settingsAuditPageSize - 1) / settingsAuditPageSize
	page := requestedPage
	if page < 1 || totalPages == 0 {
		page = 1
	}
	if totalPages > 0 && page > totalPages {
		page = totalPages
	}
	start := (page - 1) * settingsAuditPageSize
	end := start + settingsAuditPageSize
	if end > total {
		end = total
	}
	prevPage, nextPage := 0, 0
	if page > 1 {
		prevPage = page - 1
	}
	if page < totalPages {
		nextPage = page + 1
	}
	return settingsAuditPage{
		Page: page, TotalPages: totalPages, PrevPage: prevPage, NextPage: nextPage,
		Start: start, End: end,
	}
}

func visibleCredBrokerAudits(audits []CredBrokerAudit, showSync bool) []CredBrokerAudit {
	if showSync {
		return audits
	}
	visible := make([]CredBrokerAudit, 0, len(audits))
	for _, audit := range audits {
		if audit.Action == "sync" && audit.OK {
			continue
		}
		visible = append(visible, audit)
	}
	return visible
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, sessionID, csrf string, flash centerSession) {
	auditFilter := r.URL.Query().Get("filter")
	if auditFilter != "" && auditFilter != "login" && auditFilter != "denied" {
		auditFilter = ""
	}
	requestedAuditPage, _ := strconv.Atoi(r.URL.Query().Get("sec_page"))
	audits, _ := s.store.ListSecurityAudits(auditFilter, 500)
	auditTotal := len(audits)
	auditPage := settingsAuditPagination(auditTotal, requestedAuditPage)
	allRecent, _ := s.store.ListSecurityAudits("", 200)
	cutoff := s.now().Add(-24 * time.Hour).Unix()
	loginOK24h, denied24h := 0, 0
	for _, item := range allRecent {
		if item.CreatedAt < cutoff {
			continue
		}
		if item.Event == "login_ok" && item.OK {
			loginOK24h++
		}
		if !item.OK {
			denied24h++
		}
	}
	auditRows := make([]SecurityAuditRowView, 0, auditPage.End-auditPage.Start)
	for _, item := range audits[auditPage.Start:auditPage.End] {
		auditRows = append(auditRows, SecurityAuditRowView{
			TimeText:    time.Unix(item.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			EventLabel:  securityEventLabel(item.Event),
			Actor:       item.Actor,
			MethodLabel: item.Method,
			RemoteIP:    item.RemoteIP,
			UserAgent:   item.UserAgent,
			OK:          item.OK,
			Reason:      item.Reason,
		})
	}
	totpStatus := s.TOTPStatus()
	totpEnabledText := ""
	if totpStatus.EnabledAt > 0 {
		totpEnabledText = time.Unix(totpStatus.EnabledAt, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	}
	pendingSecret, pendingFormatted, qrSVG, pendingOK := s.PendingTOTPSetup(sessionID)
	certs := s.CenterCertStatus()
	certTone, certText := "success", fmt.Sprintf("有效 · 剩 %d 天", certs.DaysLeft)
	if certs.Alert {
		certTone = "warning"
	}
	if certs.DaysLeft <= 0 {
		certTone, certText = "danger", "已过期"
	}
	nodes, _ := s.store.ListNodes()
	nodeRows := make([]NodeSummaryRow, 0, len(nodes))
	var nodeDNSRecords []NodeDNSRecordView
	for _, n := range nodes {
		row := s.nodeSummary(n, 0)
		nodeRows = append(nodeRows, row)
		if row.ManagedFQDN == "" {
			continue
		}
		nodeDNSRecords = append(nodeDNSRecords, NodeDNSRecordView{
			NodeName: row.Name, FQDN: row.ManagedFQDN, IPv4: row.ResolvedIPv4, IPv6: row.ResolvedIPv6,
			Mode: row.DirectMode, TLSCertState: row.TLSCertState,
			TLSCertNotAfterText: row.TLSCertNotAfterText, TLSCertError: row.TLSCertError,
		})
	}
	defaults, _ := s.GetBrowserDefaults()
	brokerStatus := CredBrokerStatus{Status: "unconfigured"}
	requestedCredAuditPage, _ := strconv.Atoi(r.URL.Query().Get("cred_page"))
	credAuditShowSync := r.URL.Query().Get("cred_sync") == "1"
	var brokerItems []CredBrokerItem
	var brokerAudits []CredBrokerAudit
	if s.credBroker != nil {
		brokerStatus = s.credBroker.Status(r.Context())
		if brokerStatus.Reachable {
			if !brokerStatus.Locked {
				brokerItems, _ = s.credBroker.Items(r.Context(), "", "", "")
			}
			brokerAudits, _ = s.credBroker.Audit(r.Context(), 200)
		}
	}
	brokerAudits = visibleCredBrokerAudits(brokerAudits, credAuditShowSync)
	credAuditTotal := len(brokerAudits)
	credAuditPage := settingsAuditPagination(credAuditTotal, requestedCredAuditPage)
	systemCaps := s.CenterSelfCapabilities()
	latestRelease := s.CachedPlatformRelease()
	backup := s.GetCenterBackupConfig()
	browserCapsuleBackup := s.GetBrowserCapsuleBackupConfig()
	vaultBackups := s.ListCenterVaultBackups()
	var remoteBackups []RemoteBrowserBackup
	remoteBackupScanned := false
	remoteBackupScanError := ""
	if r.URL.Query().Get("scan_remote") == "1" && backup.Kind != "none" {
		remoteBackupScanned = true
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		scanned, scanErr := s.ListRemoteBrowserBackups(ctx)
		cancel()
		if scanErr != nil {
			remoteBackupScanError = scanErr.Error()
		}
		if scanErr == nil {
			remoteBackups = scanned
		}
	}
	centerState := s.GetCenterStateBackupConfig()
	lastBackupTime, lastBackupSize := "", ""
	if centerState.LastBackupAt > 0 {
		lastBackupTime = time.Unix(centerState.LastBackupAt, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	}
	if centerState.LastSizeBytes > 0 {
		lastBackupSize = formatHumanBytes(centerState.LastSizeBytes)
	}
	view := CenterSettingsView{
		CSRF:                    csrf,
		SystemCaps:              systemCaps,
		SystemUpgrade:           s.CenterUpgradeStatus(),
		LatestRelease:           latestRelease,
		CenterUpdateAvailable:   buildinfo.IsOutdated(systemCaps.Version, latestRelease.Tag),
		CenterManualUpgradeCmd:  buildManualUpgradeCommand("center", systemCaps.DeployMode, systemCaps.BinDir, systemCaps.GOARCH, latestRelease.Tag),
		Palette:                 settingOr(s.store, "palette", "ocean"),
		Theme:                   settingOr(s.store, "theme", "light"),
		SessionMinutes:          s.LoginSessionMinutes(),
		TOTP:                    totpStatus,
		TOTPEnabledText:         totpEnabledText,
		TOTPPending:             pendingOK,
		TOTPPendingSecret:       pendingSecret,
		TOTPPendingFormatted:    pendingFormatted,
		TOTPQRSVG:               qrSVG,
		RecoveryCodes:           flash.RecoveryCodes,
		RecoveryCodesJoined:     strings.Join(flash.RecoveryCodes, "\n"),
		CenterCerts:             certs,
		CenterCertNotAfterText:  certs.NotAfter.UTC().Format("2006-01-02"),
		CenterCertTone:          certTone,
		CenterCertText:          certText,
		AuditFilter:             auditFilter,
		AuditLoginOK24h:         loginOK24h,
		AuditDenied24h:          denied24h,
		AuditTotal:              auditTotal,
		AuditPage:               auditPage.Page,
		AuditTotalPages:         auditPage.TotalPages,
		AuditPrevPage:           auditPage.PrevPage,
		AuditNextPage:           auditPage.NextPage,
		AuditRows:               auditRows,
		Backup:                  backup,
		BrowserCapsuleBackup:    browserCapsuleBackup,
		CenterVaultDir:          filepath.Join(s.cfg.Dir, "capsules"),
		VaultBackups:            vaultBackups,
		RemoteBackups:           remoteBackups,
		RemoteBackupScanned:     remoteBackupScanned,
		RemoteBackupScanError:   remoteBackupScanError,
		CenterStateBackup:       centerState,
		HasRecoveryPassphrase:   s.HasConfiguredRecoveryPassphrase(),
		CenterStateLastTimeText: lastBackupTime,
		CenterStateLastSizeText: lastBackupSize,
		CenterRestoreCmd:        buildCenterRestoreCommand(backup),
		Nodes:                   nodeRows,
		NodeDNS:                 s.GetNodeDNSConfig(),
		DNSListenAddr:           s.DNSListenAddr(),
		NodeDNSRecords:          nodeDNSRecords,
		BrowserDefaults:         defaults,
		CredBroker:              brokerStatus,
		CredBrokerItems:         brokerItems,
		CredBrokerAudits:        brokerAudits[credAuditPage.Start:credAuditPage.End],
		CredAuditShowSync:       credAuditShowSync,
		CredAuditTotal:          credAuditTotal,
		CredAuditPage:           credAuditPage.Page,
		CredAuditTotalPages:     credAuditPage.TotalPages,
		CredAuditPrevPage:       credAuditPage.PrevPage,
		CredAuditNextPage:       credAuditPage.NextPage,
	}
	meta := s.pageMeta(csrf, "settings", "管理员设置", "配置界面外观、密码与主口令、浏览器全局策略、Vaultwarden 凭据服务、安全审计与云备份。", "/settings", flash, nil)
	if err := RenderCenterSettingsPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func securityEventLabel(event string) string {
	labels := map[string]string{
		"login_ok":                    "管理员登录",
		"login_denied":                "登录拦截 / 失败",
		"logout":                      "退出登录",
		"totp_enabled":                "启用 TOTP 2FA",
		"totp_disabled":               "停用 TOTP 2FA",
		"recovery_passphrase_changed": "修改恢复主口令",
	}
	if label := labels[event]; label != "" {
		return label
	}
	return event
}

func (s *Server) templateChoices() ([]PresetChoice, error) {
	records, err := s.store.ListGlobalTemplates()
	if err != nil {
		return nil, err
	}
	choices := make([]PresetChoice, 0, len(records))
	for _, record := range records {
		choices = append(choices, PresetChoice{ID: record.ID, Name: record.Name})
	}
	return choices, nil
}

func (s *Server) proxyChoices() ([]PresetChoice, error) {
	records, err := s.ListStructuredProxies()
	if err != nil {
		return nil, err
	}
	choices := make([]PresetChoice, 0, len(records))
	for _, record := range records {
		if record.State == "disabled" {
			continue
		}
		summary := fmt.Sprintf("%s · %s:%d", strings.ToUpper(record.Protocol), record.Host, record.Port)
		if record.UsernameSuffixMode == "dot" {
			summary += " · Resin 粘性"
		}
		if record.ExitCountry != "" {
			summary += " · " + record.ExitCountry
		}
		choices = append(choices, PresetChoice{ID: record.ID, Name: record.Name, Summary: summary})
	}
	return choices, nil
}

func (s *Server) handlePagePost(w http.ResponseWriter, r *http.Request, sessionID string) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/settings/system/") || strings.HasPrefix(path, "/settings/backup/center-") ||
		strings.Contains(path, "/upgrade") || strings.Contains(path, "/docker/pull-images") {
		if !s.allowSystemUpdateOrigin(w, r) {
			return
		}
	}
	if path == "/capsules/import" {
		s.importCapsuleAction(w, r, sessionID)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	switch path {
	case "/settings/system/check":
		s.checkPlatformReleaseAction(w, r, sessionID)
		return
	case "/settings/system/upgrade":
		s.startCenterUpgradeAction(w, r, sessionID)
		return
	case "/logout":
		s.logout(w, sessionID)
		return
	case "/nodes/tokens":
		s.mintEnrollToken(w, r, sessionID)
		return
	case "/tokens":
		s.mintMCPToken(w, r, sessionID)
		return
	case "/settings/appearance":
		s.saveAppearance(w, r, sessionID)
		return
	case "/settings/dns":
		s.saveNodeDNSAction(w, r, sessionID)
		return
	case "/settings/password":
		s.changeAdminPassword(w, r, sessionID)
		return
	case "/settings/recovery-passphrase":
		s.changeRecoveryPassphraseAction(w, r, sessionID)
		return
	case "/settings/login-session":
		s.saveLoginSessionAction(w, r, sessionID)
		return
	case "/settings/totp/start":
		s.startTOTPAction(w, r, sessionID)
		return
	case "/settings/totp/cancel":
		s.cancelTOTPAction(w, r, sessionID)
		return
	case "/settings/totp/confirm":
		s.confirmTOTPAction(w, r, sessionID)
		return
	case "/settings/totp/disable":
		s.disableTOTPAction(w, r, sessionID)
		return
	case "/settings/backup/cloud":
		s.saveCloudBackupAction(w, r, sessionID)
		return
	case "/settings/backup/browser":
		s.saveBrowserBackupAction(w, r, sessionID)
		return
	case "/capsules/restore-vault":
		s.restoreVaultCapsuleAction(w, r, sessionID)
		return
	case "/capsules/restore-remote":
		s.restoreRemoteCapsuleAction(w, r, sessionID)
		return
	case "/capsules/delete-vault":
		s.deleteVaultCapsuleAction(w, r, sessionID)
		return
	case "/settings/backup/sqlite":
		s.backupDatabase(w)
		return
	case "/settings/backup/center-config":
		s.saveCenterStateBackupAction(w, r, sessionID)
		return
	case "/settings/backup/center-now":
		s.runCenterStateBackupAction(w, r, sessionID)
		return
	case "/settings/backup/center-download":
		s.downloadCenterStateBackup(w, r, sessionID)
		return
	case "/settings/policies":
		s.saveBrowserDefaultsAction(w, r, sessionID)
		return
	case "/settings/credentials/sync":
		s.syncCredBrokerAction(w, r, sessionID)
		return
	case "/settings/credentials/lock":
		s.lockCredBrokerAction(w, r, sessionID)
		return
	case "/browsers/batch":
		s.batchBrowserActionPost(w, r, sessionID)
		return
	case "/fingerprints/health/check-batch":
		s.batchFingerprintCheckAction(w, r, sessionID)
		return
	case "/presets/templates":
		s.saveGlobalTemplate(w, r, sessionID)
		return
	case "/presets/regions":
		s.saveCustomRegionAction(w, r, sessionID)
		return
	case "/presets/displays":
		s.saveCustomDisplayAction(w, r, sessionID)
		return
	case "/presets/proxies":
		s.saveGlobalProxy(w, r, sessionID)
		return
	case "/proxies/verify-batch":
		s.batchTestProxiesAction(w, r, sessionID)
		return
	case "/browsers":
		s.createBrowser(w, r, sessionID)
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 3 && parts[0] == "nodes" && parts[2] == "upgrade" && validIdentity(parts[1]) {
		s.startNodeUpgradeAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 4 && parts[0] == "nodes" && parts[2] == "docker" && parts[3] == "pull-images" && validIdentity(parts[1]) {
		s.pullNodeDockerImagesAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 4 && parts[0] == "presets" && parts[1] == "templates" && parts[3] == "delete" {
		_ = s.store.DeleteGlobalTemplate(parts[2])
		s.setFlash(sessionID, "全局指纹模板已删除", "success")
		http.Redirect(w, r, "/fingerprints", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "presets" && parts[1] == "regions" && parts[3] == "delete" {
		msg, tone := "自定义地区预设已删除", "success"
		if err := s.DeleteCustomRegion(parts[2]); err != nil {
			msg, tone = "删除地区预设失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/fingerprints?tab=regions", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "presets" && parts[1] == "displays" && parts[3] == "delete" {
		msg, tone := "自定义屏幕预设已删除", "success"
		if err := s.DeleteCustomDisplay(parts[2]); err != nil {
			msg, tone = "删除屏幕预设失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/fingerprints?tab=displays", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "presets" && parts[1] == "proxies" && parts[3] == "delete" {
		msg, tone := "全局代理已删除", "success"
		if err := s.DeleteStructuredProxy(parts[2]); err != nil {
			msg, tone = "删除代理失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "presets" && parts[1] == "proxies" && parts[3] == "toggle" {
		nextState := r.FormValue("state")
		msg, tone := "代理状态已更新", "success"
		if err := s.SetStructuredProxyState(parts[2], nextState); err != nil {
			msg, tone = "切换代理状态失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "presets" && parts[1] == "proxies" && parts[3] == "test" {
		s.testSingleProxyAction(w, r, sessionID, parts[2])
		return
	}
	if len(parts) == 3 && parts[0] == "nodes" && parts[2] == "renew-cert" {
		s.renewNodeCert(w, sessionID, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "nodes" && parts[2] == "direct" {
		s.saveNodeDirect(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "nodes" && parts[2] == "report" {
		s.triggerNodeReportAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "nodes" && parts[2] == "engines" {
		s.saveNodeEngineAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 4 && parts[0] == "nodes" && parts[2] == "engines" && parts[3] == "delete" {
		s.deleteNodeEngineAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 4 && parts[0] == "nodes" && parts[2] == "engines" && parts[3] == "install" && validIdentity(parts[1]) {
		s.startNodeEngineInstallAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 5 && parts[0] == "nodes" && parts[2] == "engines" && parts[3] == "install" && parts[4] == "cancel" && validIdentity(parts[1]) {
		s.cancelNodeEngineInstallAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "tokens" && parts[2] == "edit" {
		s.editMCPTokenAction(w, r, sessionID, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "tokens" && parts[2] == "revoke" {
		msg, tone := "全局 MCP 令牌已吊销", "success"
		if err := s.store.RevokeMCPTokenByPrefix(parts[1], s.now().Unix()); err != nil {
			msg, tone = "令牌吊销失败", "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if len(parts) == 3 && parts[0] == "tokens" && parts[2] == "delete" {
		msg, tone := "手动 MCP 令牌已永久删除", "success"
		if err := s.store.DeleteMCPToken(parts[1]); err != nil {
			msg, tone = "删除令牌失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "tokens" && parts[1] == "oauth" && parts[3] == "revoke" {
		msg, tone := "OAuth 授权已吊销", "success"
		if err := s.store.RevokeOAuthGrant(parts[2], s.now().Unix()); err != nil {
			msg, tone = "OAuth 授权吊销失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if len(parts) == 4 && parts[0] == "tokens" && parts[1] == "oauth" && parts[3] == "delete" {
		msg, tone := "OAuth 授权记录已删除", "success"
		if err := s.store.DeleteOAuthGrant(parts[2]); err != nil {
			msg, tone = "删除 OAuth 授权失败："+err.Error(), "danger"
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if len(parts) >= 3 && parts[0] == "browsers" {
		if s.handleBrowserP2Post(w, r, sessionID, parts[1], parts[2:]) {
			return
		}
	}
	if len(parts) == 3 && parts[0] == "browsers" {
		switch parts[2] {
		case "open":
			s.openBrowserView(w, r, sessionID, parts[1])
		case "launch":
			s.launchBrowserView(w, r, sessionID, parts[1])
		case "start":
			s.startBrowserAction(w, r, sessionID, parts[1])
		case "stop":
			s.stopBrowserAction(w, r, sessionID, parts[1])
		case "config":
			s.updateBrowserConfigAction(w, r, sessionID, parts[1])
		case "delete":
			s.deleteBrowserAction(w, r, sessionID, parts[1])
		case "move":
			s.moveBrowser(w, r, sessionID, parts[1])
		case "failover":
			s.failoverBrowser(w, r, sessionID, parts[1])
		case "resolve-conflict":
			s.resolveConflict(w, r, sessionID, parts[1])
		case "fingerprint-check":
			s.runBrowserFP5Action(w, r, sessionID, parts[1])
		case "collab":
			s.browserCollabAction(w, r, sessionID, parts[1])
		default:
			http.NotFound(w, r)
		}
		return
	}
	http.NotFound(w, r)
}

func (s *Server) startNodeEngineInstallAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	request := engines.InstallRequest{
		Engine: strings.TrimSpace(r.FormValue("engine")), Version: strings.TrimSpace(r.FormValue("version")),
		URL: strings.TrimSpace(r.FormValue("url")), SHA256: strings.TrimSpace(r.FormValue("sha256")),
		ProxyURL: strings.TrimSpace(r.FormValue("proxy_url")), InstallDir: strings.TrimSpace(r.FormValue("install_dir")),
	}
	progress, status, err := s.StartNodeEngineInstall(r.Context(), nodeID, request)
	if err == nil {
		if wantsJSONResponse(r) {
			writeJSON(w, status, progress)
			return
		}
		s.setFlash(sessionID, "节点引擎安装任务已启动", "success")
		http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
		return
	}
	if wantsJSONResponse(r) {
		responseStatus := http.StatusBadGateway
		if status == http.StatusBadRequest {
			responseStatus = http.StatusBadRequest
		}
		if status == http.StatusConflict {
			responseStatus = http.StatusConflict
		}
		writeJSON(w, responseStatus, struct {
			Error string `json:"error"`
		}{err.Error()})
		return
	}
	s.setFlash(sessionID, "启动节点引擎安装失败："+err.Error(), "danger")
	http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
}

func (s *Server) cancelNodeEngineInstallAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	engine := strings.TrimSpace(r.FormValue("engine"))
	progress, err := s.CancelNodeEngineInstall(r.Context(), nodeID, engine)
	if err == nil {
		if wantsJSONResponse(r) {
			writeJSON(w, http.StatusOK, progress)
			return
		}
		s.setFlash(sessionID, "节点引擎安装任务已取消", "success")
		http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
		return
	}
	if wantsJSONResponse(r) {
		status := http.StatusBadGateway
		var remoteErr nodeRemoteHTTPError
		if errors.As(err, &remoteErr) && remoteErr.StatusCode == http.StatusNotFound {
			status = http.StatusNotFound
		}
		writeJSON(w, status, struct {
			Error string `json:"error"`
		}{err.Error()})
		return
	}
	s.setFlash(sessionID, "取消节点引擎安装失败："+err.Error(), "danger")
	http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
}

func wantsJSONResponse(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || r.Header.Get("X-Requested-With") == "fetch"
}

func (s *Server) openBrowserView(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	node, _ := s.store.GetNode(browser.OwnerNodeID)
	label := snapshot.Name
	if label == "" {
		label = browserID
	}
	title, subtitle := "正在启动浏览器", "正在准备隔离环境、初始化显示驱动并建立远程会话，请稍候…"
	if snapshot.RunState == "running" {
		title, subtitle = "正在连接远程画面", "实例已就绪，正在建立安全看屏会话，请稍候…"
	}
	modeBadge := "TigerVNC / Xvnc"
	if snapshot.DisplayDriver == "selkies" {
		modeBadge = "正版 Selkies 2.2"
	}
	hidden := map[string]string{"csrf": r.FormValue("csrf")}
	if passphrase := r.FormValue("passphrase"); passphrase != "" {
		hidden["passphrase"] = passphrase
	}
	if mode := r.FormValue("mode"); mode != "" {
		hidden["mode"] = mode
	}
	_ = uikit.RenderHandoff(w, http.StatusOK, uikit.HandoffView{
		Title: title, Subtitle: subtitle, ButtonLabel: "继续进入远程画面",
		Label: label, BrowserID: browserID, NodeLabel: node.Name, ModeBadge: modeBadge,
		SessionMode: snapshot.SessionMode, ActionURL: "/browsers/" + browserID + "/launch",
		HiddenFields: hidden, Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
	})
}

func (s *Server) launchBrowserView(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	if snapshot.RunState != "running" {
		if _, err := s.StartManagedBrowser(browserID, r.FormValue("passphrase")); err != nil {
			s.setFlash(sessionID, "自动启动浏览器失败："+err.Error(), "danger")
			http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
			return
		}
	}
	directCfg, _ := s.NodeDirectConfig(browser.OwnerNodeID)
	mode := r.FormValue("mode")
	if mode == "" && directCfg.DirectOrigin != "" && directCfg.PreferDirect {
		mode = "direct"
	}
	if mode == "direct" && directCfg.DirectOrigin != "" {
		ticket, err := s.IssueDirectViewTicket(browser.OwnerNodeID, browserID, 45*time.Second)
		if err != nil {
			http.Error(w, "direct ticket issue failed", http.StatusInternalServerError)
			return
		}
		node, _ := s.store.GetNode(browser.OwnerNodeID)
		label := snapshot.Name
		if label == "" {
			label = browserID
		}
		actionURL := strings.TrimRight(directCfg.DirectOrigin, "/") + "/view/center-handoff?ticket=" + url.QueryEscape(ticket)
		_ = uikit.RenderHandoff(w, http.StatusOK, uikit.HandoffView{
			Title: "正在建立节点直连会话", Subtitle: "正在验证一次性短期票据并连接节点直连看屏通道…",
			ButtonLabel: "立即进入远程画面", Label: label, BrowserID: browserID, NodeLabel: node.Name, ModeBadge: "节点直连",
			SessionMode: snapshot.SessionMode, ActionURL: actionURL,
			Palette: settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
		})
		return
	}
	http.Redirect(w, r, "/view/"+browserID+"/", http.StatusSeeOther)
}

func (s *Server) startBrowserAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/")
	if _, err := s.StartManagedBrowser(browserID, r.FormValue("passphrase")); err != nil {
		s.setFlash(sessionID, "启动失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "浏览器已启动，点击「打开」即可查看实时画面", "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) stopBrowserAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/")
	if _, err := s.StopManagedBrowser(browserID); err != nil {
		s.setFlash(sessionID, "停止失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "浏览器已停止并完成胶囊封存", "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) updateBrowserConfigAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	proxyMode := r.FormValue("proxy_mode")
	if proxyMode == "" {
		proxyMode = "keep"
	}
	policyJSON := ""
	if browser, bErr := s.store.GetBrowser(browserID); bErr == nil {
		policy, _ := s.managedBrowserPolicy(browser)
		if sm := strings.TrimSpace(r.FormValue("session_mode")); sm == "persistent" || sm == "account_round" {
			policy.SessionMode = sm
		}
		policy.StartURL = strings.TrimSpace(r.FormValue("start_url"))
		if encoded, mErr := json.Marshal(policy); mErr == nil {
			policyJSON = string(encoded)
		}
	}
	cfg := ManagedBrowserConfig{
		Name: strings.TrimSpace(r.FormValue("name")), DisplayDriver: r.FormValue("display_driver"),
		OSPersona: r.FormValue("os_persona"), RegionID: r.FormValue("region_id"), DisplayID: r.FormValue("display_id"),
		PolicyJSON: policyJSON, ProxyMode: proxyMode, ProxyURL: strings.TrimSpace(r.FormValue("proxy_url")),
		GlobalProxyID: r.FormValue("global_proxy_id"), CacheMode: r.FormValue("cache_mode"),
		LeasePolicy: r.FormValue("lease_policy"), Tags: splitTags(r.FormValue("tags")), Notes: r.FormValue("notes"),
	}
	if _, err := s.UpdateManagedBrowserConfig(browserID, cfg); err != nil {
		s.setFlash(sessionID, "更新配置失败（请先停止浏览器并确认节点在线）："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=edit", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "浏览器配置已同步更新", "success")
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) deleteBrowserAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !s.HasNodeTunnel(browser.OwnerNodeID) && browser.LatestStateSeq == 0 {
		if err := s.rememberDeletedBrowserName(browser); err != nil {
			s.setFlash(sessionID, "移除目录记录失败："+err.Error(), "danger")
			http.Redirect(w, r, safeReturnPath(r.FormValue("return"), "/"), http.StatusSeeOther)
			return
		}
		if err := s.store.DeleteBrowser(browserID); err != nil {
			s.setFlash(sessionID, "移除目录记录失败："+err.Error(), "danger")
			http.Redirect(w, r, safeReturnPath(r.FormValue("return"), "/"), http.StatusSeeOther)
			return
		}
		s.setFlash(sessionID, "未落地目录记录已移除", "success")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := s.DeleteManagedBrowser(browserID); err != nil {
		s.setFlash(sessionID, "删除失败（请确认实例已停止且节点在线）："+err.Error(), "danger")
		http.Redirect(w, r, safeReturnPath(r.FormValue("return"), "/"), http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "浏览器实例已删除", "success")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) saveNodeDirect(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	heartbeatSeconds := 0
	heartbeatRaw := strings.TrimSpace(r.FormValue("heartbeat_interval_seconds"))
	if heartbeatRaw != "" {
		var err error
		heartbeatSeconds, err = strconv.Atoi(heartbeatRaw)
		if err != nil {
			s.setFlash(sessionID, "心跳周期必须是 10 到 300 秒，或留空跟随全局", "danger")
			http.Redirect(w, r, "/nodes", http.StatusSeeOther)
			return
		}
	}
	if name := strings.TrimSpace(r.FormValue("node_name")); name != "" {
		if err := s.RenameNode(nodeID, name); err != nil {
			s.setFlash(sessionID, "节点重命名失败："+err.Error(), "danger")
			http.Redirect(w, r, "/nodes", http.StatusSeeOther)
			return
		}
	}
	origin := strings.TrimRight(strings.TrimSpace(r.FormValue("direct_origin")), "/")
	prefer := r.FormValue("prefer_direct") == "1"
	var err error
	if r.Form.Has("direct_mode") {
		tlsPort := 0
		if raw := strings.TrimSpace(r.FormValue("tls_port")); raw != "" {
			tlsPort, err = strconv.Atoi(raw)
			if err != nil {
				s.setFlash(sessionID, "TLS 端口格式无效", "danger")
				http.Redirect(w, r, "/nodes", http.StatusSeeOther)
				return
			}
		}
		err = s.SaveNodeDirectSettings(nodeID, NodeDirectSettings{
			DirectOrigin: origin, PreferDirect: prefer, HeartbeatIntervalSeconds: heartbeatSeconds,
			DirectMode: strings.TrimSpace(r.FormValue("direct_mode")), DNSLabel: strings.TrimSpace(r.FormValue("dns_label")),
			PublicIPv4: strings.TrimSpace(r.FormValue("public_ipv4")), PublicIPv6: strings.TrimSpace(r.FormValue("public_ipv6")),
			TLSPort: tlsPort,
		})
	}
	if !r.Form.Has("direct_mode") {
		err = s.SaveNodeSettings(nodeID, origin, prefer, heartbeatSeconds)
	}
	if err != nil {
		s.setFlash(sessionID, "节点设置保存失败："+err.Error(), "danger")
		http.Redirect(w, r, "/nodes", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "节点配置（名称、看屏与心跳策略）已更新", "success")
	http.Redirect(w, r, "/nodes", http.StatusSeeOther)
}

func (s *Server) saveNodeDNSAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	cfg := NodeDNSConfig{
		Enabled: r.FormValue("enabled") == "1" || strings.EqualFold(r.FormValue("enabled"), "true") || strings.EqualFold(r.FormValue("enabled"), "on"),
		Zone:    strings.TrimSpace(r.FormValue("zone")), NSHost: strings.TrimSpace(r.FormValue("ns_host")),
		NSIPv4: strings.TrimSpace(r.FormValue("ns_ipv4")), NSIPv6: strings.TrimSpace(r.FormValue("ns_ipv6")),
		ACMEDirectoryURL: strings.TrimSpace(r.FormValue("acme_directory_url")), ACMEEmail: strings.TrimSpace(r.FormValue("acme_email")),
	}
	if err := s.SaveNodeDNSConfig(cfg); err != nil {
		s.setFlash(sessionID, "托管 DNS 设置保存失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=dns", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "托管 DNS 设置已保存", "success")
	http.Redirect(w, r, "/settings?tab=dns", http.StatusSeeOther)
}

func (s *Server) triggerNodeReportAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	next := safeReturnPath(r.FormValue("return"), "/nodes")
	if err := s.TriggerNodeReport(r.Context(), nodeID); err != nil {
		s.setFlash(sessionID, "触发节点上报失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "节点已立即完成一次最新状态与遥测上报", "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) saveNodeEngineAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	engine := strings.TrimSpace(r.FormValue("engine"))
	version := strings.TrimSpace(r.FormValue("version"))
	goos := strings.TrimSpace(r.FormValue("goos"))
	goarch := strings.TrimSpace(r.FormValue("goarch"))
	installDir := strings.TrimSpace(r.FormValue("install_dir"))
	if err := s.SaveNodeEngine(r.Context(), nodeID, engine, version, goos, goarch, installDir); err != nil {
		s.setFlash(sessionID, "登记节点引擎失败："+err.Error(), "danger")
		http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
		return
	}
	_ = s.TriggerNodeReport(r.Context(), nodeID)
	s.setFlash(sessionID, fmt.Sprintf("引擎 %s %s 已登记到节点并刷新状态", engine, version), "success")
	http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
}

func (s *Server) deleteNodeEngineAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	engine := strings.TrimSpace(r.FormValue("engine"))
	version := strings.TrimSpace(r.FormValue("version"))
	goos := strings.TrimSpace(r.FormValue("goos"))
	goarch := strings.TrimSpace(r.FormValue("goarch"))
	if err := s.DeleteNodeEngine(r.Context(), nodeID, engine, version, goos, goarch); err != nil {
		s.setFlash(sessionID, "移除引擎登记失败："+err.Error(), "danger")
		http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
		return
	}
	_ = s.TriggerNodeReport(r.Context(), nodeID)
	s.setFlash(sessionID, "已从节点引擎清单中移除登记记录", "success")
	http.Redirect(w, r, "/nodes/"+nodeID+"/engines", http.StatusSeeOther)
}

func (s *Server) changeRecoveryPassphraseAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	current := r.FormValue("current_password")
	hash, err := s.store.GetSetting("admin_password_hash")
	if err != nil || !checkPassword(current, hash) {
		s.setFlash(sessionID, "当前管理员密码不正确，已拒绝修改恢复主口令", "danger")
		http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
		return
	}
	passphrase := r.FormValue("recovery_passphrase")
	if passphrase != r.FormValue("confirm_recovery_passphrase") {
		s.setFlash(sessionID, "两次输入的恢复主口令不一致", "danger")
		http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
		return
	}
	syncNodes := r.FormValue("sync_nodes") == "1"
	synced, failed, err := s.UpdateRecoveryPassphrase(passphrase, syncNodes)
	if err != nil {
		s.setFlash(sessionID, "修改恢复主口令失败（需至少 12 位且包含 6 个以上不同字符）："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
		return
	}
	msg := "中心恢复主口令已重新封装更新"
	if syncNodes {
		msg = fmt.Sprintf("恢复主口令已更新（同步在线节点成功 %d 台，失败 %d 台）", synced, failed)
	}
	s.setFlash(sessionID, msg, "success")
	http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
}

func (s *Server) saveLoginSessionAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	minutes, err := strconv.Atoi(strings.TrimSpace(r.FormValue("minutes")))
	if err != nil || s.SaveLoginSessionMinutes(minutes) != nil {
		s.setFlash(sessionID, "登录有效期须为 5～10080 分钟（最长 7 天）", "danger")
		http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("登录会话有效期已更新为 %d 分钟（对后续新登录生效）", minutes), "success")
	http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
}

func (s *Server) startTOTPAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	if _, _, _, _, err := s.StartTOTPSetup(sessionID); err != nil {
		s.setFlash(sessionID, "启动 TOTP 绑定失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "请使用手机认证器扫描二维码并输入 6 位动态码完成绑定", "info")
	http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
}

func (s *Server) cancelTOTPAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	s.CancelTOTPSetup(sessionID)
	s.setFlash(sessionID, "已取消 TOTP 双重认证绑定", "info")
	http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
}

func (s *Server) confirmTOTPAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	codes, err := s.ConfirmTOTPSetup(sessionID, r.FormValue("code"))
	if err != nil {
		s.setFlash(sessionID, "验证动态码失败，请确认设备时间准确并重试", "danger")
		http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
		return
	}
	s.setRecoveryCodesFlash(sessionID, codes)
	s.setFlash(sessionID, "管理员 TOTP 双重认证已启用！请立即离线保存下方 8 个一次性备用恢复码", "success")
	http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
}

func (s *Server) disableTOTPAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	if err := s.DisableTOTP(r.FormValue("current_password"), r.FormValue("code")); err != nil {
		s.setFlash(sessionID, "停用双重认证失败：请检查当前密码与动态验证码", "danger")
		http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "管理员 TOTP 双重认证已停用", "success")
	http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
}

func (s *Server) saveCloudBackupAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	cfg := CenterBackupConfig{
		Kind:      strings.TrimSpace(r.FormValue("kind")),
		LocalDir:  strings.TrimSpace(r.FormValue("local_dir")),
		Endpoint:  strings.TrimSpace(r.FormValue("endpoint")),
		Region:    strings.TrimSpace(r.FormValue("region")),
		Bucket:    strings.TrimSpace(r.FormValue("bucket")),
		Prefix:    strings.TrimSpace(r.FormValue("prefix")),
		AccessKey: strings.TrimSpace(r.FormValue("access_key")),
	}
	if cfg.Region == "" && cfg.Kind == "s3" {
		cfg.Region = "auto"
	}
	syncNodes := r.FormValue("sync_nodes") != "0"
	synced, failed, err := s.SaveAndSyncBackupConfig(cfg, r.FormValue("secret_key"), syncNodes)
	if err != nil {
		s.setFlash(sessionID, "保存备份存储目标配置失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=storage", http.StatusSeeOther)
		return
	}
	msg := "备份存储目标配置已保存"
	if syncNodes {
		msg = fmt.Sprintf("备份存储目标配置已保存并同步（在线节点成功 %d 台，失败 %d 台）", synced, failed)
	}
	s.setFlash(sessionID, msg, "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=storage", http.StatusSeeOther)
}

func (s *Server) saveBrowserBackupAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	keepCount, err := strconv.Atoi(strings.TrimSpace(r.FormValue("keep_count")))
	if err != nil {
		s.setFlash(sessionID, "保存浏览器胶囊备份配置失败：保留份数须为整数", "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=browser", http.StatusSeeOther)
		return
	}
	centerKeepCount := s.GetBrowserCapsuleBackupConfig().CenterKeepCount
	if value := strings.TrimSpace(r.FormValue("center_keep_count")); value != "" {
		centerKeepCount, err = strconv.Atoi(value)
		if err != nil {
			s.setFlash(sessionID, "保存浏览器胶囊备份配置失败：中心本地金库保留份数须为整数", "danger")
			http.Redirect(w, r, "/settings?tab=backup&subtab=browser", http.StatusSeeOther)
			return
		}
	}
	enabled := r.FormValue("enabled") == "1" || r.FormValue("enabled") == "on"
	synced, failed, err := s.SaveBrowserCapsuleBackupConfig(enabled, keepCount, centerKeepCount)
	if err != nil {
		s.setFlash(sessionID, "保存浏览器胶囊备份配置失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=browser", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("浏览器胶囊备份配置已保存并同步（在线节点成功 %d 台，失败 %d 台）", synced, failed), "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=browser", http.StatusSeeOther)
}

func (s *Server) importCapsuleAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.setFlash(sessionID, "读取上传胶囊失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	targetNode := strings.TrimSpace(r.FormValue("target_node_id"))
	file, _, err := r.FormFile("capsule")
	if err != nil {
		s.setFlash(sessionID, "请选择要导入恢复的 .bpbundle 胶囊文件", "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	defer file.Close()
	browserID, err := s.ImportCapsuleToNode(targetNode, file, r.FormValue("passphrase"))
	if err != nil {
		s.setFlash(sessionID, "胶囊恢复失败（如为外部节点导出包请填写恢复主口令）："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("胶囊 %s 已解包恢复到目标节点，可直接打开使用", browserID), "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
}

func (s *Server) restoreVaultCapsuleAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	seq, err := strconv.ParseUint(capsuleSequenceFormValue(r), 10, 64)
	if err != nil {
		s.setFlash(sessionID, "中心本地金库恢复失败：无效胶囊序号", "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	browserID, err := s.RestoreFromCenterVault(r.FormValue("browser_id"), seq, r.FormValue("target_node_id"), r.FormValue("passphrase"))
	if err != nil {
		s.setFlash(sessionID, "中心本地金库恢复失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("中心本地金库中的胶囊 %s 已恢复到目标节点", browserID), "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
}

func (s *Server) restoreRemoteCapsuleAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	seq, err := strconv.ParseUint(capsuleSequenceFormValue(r), 10, 64)
	if err != nil {
		s.setFlash(sessionID, "外部存储恢复失败：无效胶囊序号", "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	browserID, err := s.RestoreFromRemoteSink(r.Context(), r.FormValue("browser_id"), seq,
		r.FormValue("target_node_id"), r.FormValue("passphrase"))
	if err != nil {
		s.setFlash(sessionID, "外部存储恢复失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("外部存储中的胶囊 %s 已恢复到目标节点", browserID), "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
}

func (s *Server) deleteVaultCapsuleAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	seq := uint64(0)
	if value := capsuleSequenceFormValue(r); value != "" {
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			s.setFlash(sessionID, "删除中心本地胶囊失败：无效胶囊序号", "danger")
			http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
			return
		}
		seq = parsed
	}
	if err := s.DeleteCenterVaultBackup(r.FormValue("browser_id"), seq); err != nil {
		s.setFlash(sessionID, "删除中心本地胶囊失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "中心本地金库胶囊已删除", "success")
	http.Redirect(w, r, "/settings?tab=backup&subtab=import", http.StatusSeeOther)
}

func capsuleSequenceFormValue(r *http.Request) string {
	sequence := strings.TrimSpace(r.FormValue("state_seq"))
	if sequence != "" {
		return sequence
	}
	return strings.TrimSpace(r.FormValue("seq"))
}

func (s *Server) mintEnrollToken(w http.ResponseWriter, r *http.Request, sessionID string) {
	suffix, err := randomToken(24)
	if err != nil {
		http.Error(w, "token generation failed", http.StatusInternalServerError)
		return
	}
	token := "bpenroll1." + suffix
	if err := s.store.SaveEnrollToken(token, s.now().Add(30*time.Minute).Unix()); err != nil {
		http.Error(w, "token persistence failed", http.StatusInternalServerError)
		return
	}
	s.setEnrollFlash(sessionID, token)
	http.Redirect(w, r, safeReturnPath(r.FormValue("return"), "/nodes/enroll"), http.StatusSeeOther)
}

func parseTokenExpiry(mode, dateStr string) (int64, error) {
	if mode != "date" || strings.TrimSpace(dateStr) == "" {
		return 0, nil
	}
	parsed, err := time.Parse("2006-01-02", strings.TrimSpace(dateStr))
	if err != nil {
		return 0, errors.New("过期日期格式须为 YYYY-MM-DD")
	}
	return parsed.Add(24*time.Hour - time.Second).Unix(), nil
}

func (s *Server) mintMCPToken(w http.ResponseWriter, r *http.Request, sessionID string) {
	suffix, err := randomToken(32)
	if err != nil {
		http.Error(w, "token generation failed", http.StatusInternalServerError)
		return
	}
	token := "bpai1." + suffix
	mode := strings.TrimSpace(r.FormValue("scope_mode"))
	singleID := strings.TrimSpace(r.FormValue("scope_browser_id"))
	if mode == "" {
		mode = "all"
		if singleID != "" && singleID != "*" {
			mode = "single"
		}
	}
	scopeJSON, err := buildTokenScopeJSON(mode, singleID, r.Form["scope_browser_ids"], r.FormValue("scope_tags"))
	if err != nil {
		s.setFlash(sessionID, "签发令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	expiresAt, err := parseTokenExpiry(r.FormValue("expiry_mode"), r.FormValue("expires_date"))
	if err != nil {
		s.setFlash(sessionID, "签发令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	allowCred := r.FormValue("allow_credential_fill") == "1" || r.FormValue("allow_credential_fill") == "true"
	if err := s.store.SaveMCPTokenRich(token, label, scopeJSON, expiresAt, allowCred); err != nil {
		http.Error(w, "token persistence failed", http.StatusInternalServerError)
		return
	}
	s.setMCPFlash(sessionID, token)
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

func (s *Server) editMCPTokenAction(w http.ResponseWriter, r *http.Request, sessionID, tokenHash string) {
	scopeJSON, err := buildTokenScopeJSON(strings.TrimSpace(r.FormValue("scope_mode")), r.FormValue("scope_browser_id"), r.Form["scope_browser_ids"], r.FormValue("scope_tags"))
	if err != nil {
		s.setFlash(sessionID, "更新令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	expiresAt, err := parseTokenExpiry(r.FormValue("expiry_mode"), r.FormValue("expires_date"))
	if err != nil {
		s.setFlash(sessionID, "更新令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	allowCred := r.FormValue("allow_credential_fill") == "1" || r.FormValue("allow_credential_fill") == "true"
	if err := s.store.UpdateMCPToken(tokenHash, label, scopeJSON, expiresAt, allowCred); err != nil {
		s.setFlash(sessionID, "更新令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "MCP 令牌配置已更新", "success")
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

func (s *Server) saveAppearance(w http.ResponseWriter, r *http.Request, sessionID string) {
	palette := settingOr(s.store, "palette", "ocean")
	if r.FormValue("palette") != "" {
		palette = uikit.NormalizePalette(r.FormValue("palette"))
	}
	theme := settingOr(s.store, "theme", "light")
	if r.FormValue("theme") != "" {
		theme = uikit.NormalizeTheme(r.FormValue("theme"))
	}
	if r.FormValue("theme") == "toggle" {
		theme = uikit.ToggleTheme(settingOr(s.store, "theme", "light"))
	}
	if err := s.store.SetSetting("palette", palette); err != nil {
		http.Error(w, "appearance update failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.SetSetting("theme", theme); err != nil {
		http.Error(w, "appearance update failed", http.StatusInternalServerError)
		return
	}
	s.setFlash(sessionID, "界面外观已保存", "success")
	http.Redirect(w, r, safeReturnPath(r.FormValue("return"), "/settings?tab=appearance"), http.StatusSeeOther)
}

func (s *Server) changeAdminPassword(w http.ResponseWriter, r *http.Request, sessionID string) {
	current := r.FormValue("current_password")
	nextPassword := r.FormValue("new_password")
	hash, err := s.store.GetSetting("admin_password_hash")
	if err != nil || !checkPassword(current, hash) {
		s.setFlash(sessionID, "当前密码不正确", "danger")
		http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
		return
	}
	if len(nextPassword) < 8 {
		s.setFlash(sessionID, "新密码长度至少 8 位", "danger")
		http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
		return
	}
	newHash, err := hashPassword(nextPassword)
	if err != nil || s.store.SetSetting("admin_password_hash", newHash) != nil {
		http.Error(w, "password update failed", http.StatusInternalServerError)
		return
	}
	s.setFlash(sessionID, "中心管理员密码已更新", "success")
	http.Redirect(w, r, "/settings?tab=password", http.StatusSeeOther)
}

func (s *Server) backupDatabase(w http.ResponseWriter) {
	name, err := randomToken(8)
	if err != nil {
		http.Error(w, "backup name generation failed", http.StatusInternalServerError)
		return
	}
	path := filepath.Join(s.cfg.Dir, "center-backup-"+name+".db")
	if err := s.store.BackupVacuumInto(path); err != nil {
		http.Error(w, "database backup failed", http.StatusInternalServerError)
		return
	}
	defer os.Remove(path)
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Disposition", "attachment; filename=\"center.db\"")
	http.ServeFile(w, &http.Request{URL: rURL(path)}, path)
}

func (s *Server) saveGlobalTemplate(w http.ResponseWriter, r *http.Request, sessionID string) {
	region, regionOK := s.FindRegion(r.FormValue("region_id"))
	display, displayOK := s.FindDisplay(r.FormValue("display_id"))
	if strings.TrimSpace(r.FormValue("name")) == "" || !regionOK || !displayOK {
		s.setFlash(sessionID, "模板名称或预设无效", "danger")
		http.Redirect(w, r, "/fingerprints", http.StatusSeeOther)
		return
	}
	osPersona := r.FormValue("os_persona")
	if osPersona != "macos" && osPersona != "linux" {
		osPersona = "windows"
	}
	configJSON, _ := json.Marshal(globalTemplateConfig{RegionID: region.ID, DisplayID: display.ID, OSPersona: osPersona})
	id, err := randomToken(12)
	if err != nil {
		http.Error(w, "template ID generation failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.SaveGlobalTemplate(id, strings.TrimSpace(r.FormValue("name")), string(configJSON)); err != nil {
		http.Error(w, "template save failed", http.StatusInternalServerError)
		return
	}
	s.setFlash(sessionID, "全局指纹模板已保存", "success")
	http.Redirect(w, r, "/fingerprints", http.StatusSeeOther)
}

func (s *Server) saveCustomRegionAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	region := fptemplates.RegionTemplate{
		ID:        strings.TrimSpace(r.FormValue("id")),
		Name:      strings.TrimSpace(r.FormValue("name")),
		Timezone:  strings.TrimSpace(r.FormValue("timezone")),
		Languages: splitTags(r.FormValue("languages")),
	}
	if err := s.SaveCustomRegion(region); err != nil {
		s.setFlash(sessionID, "保存自定义地区失败（ID 须为小写字母开头的 2-64 位字母数字横杠，且不能与内置 ID 冲突）："+err.Error(), "danger")
		http.Redirect(w, r, "/fingerprints?tab=regions", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("自定义地区「%s」已保存，新建或编辑浏览器时可立即选用", region.Name), "success")
	http.Redirect(w, r, "/fingerprints?tab=regions", http.StatusSeeOther)
}

func (s *Server) saveCustomDisplayAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	width, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("width")))
	height, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("height")))
	mode := strings.TrimSpace(r.FormValue("mode"))
	dpr := strings.TrimSpace(r.FormValue("dpr"))
	if mode == "auto" {
		dpr = "system"
	}
	display := fptemplates.DisplayTemplate{
		ID:     strings.TrimSpace(r.FormValue("id")),
		Name:   strings.TrimSpace(r.FormValue("name")),
		Mode:   mode,
		Width:  width,
		Height: height,
		DPR:    dpr,
	}
	if err := s.SaveCustomDisplay(display); err != nil {
		s.setFlash(sessionID, "保存自定义屏幕失败（宽 640-3840、高 480-2160，自适应模式须为 system，固定模式须为 fixed-1/2/3）："+err.Error(), "danger")
		http.Redirect(w, r, "/fingerprints?tab=displays", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("自定义屏幕「%s」已保存，新建或编辑浏览器时可立即选用", display.Name), "success")
	http.Redirect(w, r, "/fingerprints?tab=displays", http.StatusSeeOther)
}

func (s *Server) saveGlobalProxy(w http.ResponseWriter, r *http.Request, sessionID string) {
	input := StructuredProxyInput{
		ID:                 strings.TrimSpace(r.FormValue("id")),
		Name:               strings.TrimSpace(r.FormValue("name")),
		Protocol:           strings.ToLower(strings.TrimSpace(r.FormValue("protocol"))),
		Auth:               strings.TrimSpace(r.FormValue("auth")),
		Host:               strings.TrimSpace(r.FormValue("host")),
		Username:           strings.TrimSpace(r.FormValue("username")),
		Password:           r.FormValue("password"),
		ExitIPMode:         strings.TrimSpace(r.FormValue("exit_ip_mode")),
		ExitCountry:        strings.ToUpper(strings.TrimSpace(r.FormValue("exit_country"))),
		UsernameSuffixMode: strings.TrimSpace(r.FormValue("username_suffix_mode")),
		CAPEM:              strings.TrimSpace(r.FormValue("ca_pem")),
		State:              strings.TrimSpace(r.FormValue("state")),
	}
	input.Port, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if rawServer := strings.TrimSpace(r.FormValue("server")); rawServer != "" && input.Host == "" {
		if parsed, err := url.Parse(rawServer); err == nil && parsed.Hostname() != "" {
			input.Protocol = strings.ToLower(parsed.Scheme)
			input.Host = parsed.Hostname()
			input.Port, _ = strconv.Atoi(parsed.Port())
		}
	}
	if input.Auth == "" {
		input.Auth = "none"
		if input.Username != "" || input.Password != "" {
			input.Auth = "username_password"
		}
	}
	if input.ExitIPMode == "" {
		input.ExitIPMode = "dynamic"
	}
	if input.State == "" {
		input.State = "active"
	}
	if _, err := s.SaveStructuredProxy(input); err != nil {
		s.setFlash(sessionID, "保存代理失败："+err.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("全局加密代理「%s」已保存", input.Name), "success")
	http.Redirect(w, r, "/proxies", http.StatusSeeOther)
}

func (s *Server) testSingleProxyAction(w http.ResponseWriter, r *http.Request, sessionID, proxyID string) {
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	if nodeID == "" {
		s.setFlash(sessionID, "请选择执行连通性测通的在线节点", "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	res, err := s.TestProxyViaNode(r.Context(), proxyID, nodeID)
	if err != nil {
		s.setFlash(sessionID, "代理测通请求失败："+err.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	if !res.OK {
		s.setFlash(sessionID, fmt.Sprintf("代理测通失败（节点 %s）：%s", res.NodeName, res.Error), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	detail := fmt.Sprintf("代理测通成功（%d ms", res.LatencyMs)
	if res.ExitIP != "" {
		detail += " · 出口 " + res.ExitIP
	}
	if res.DetectedCountry != "" {
		detail += " · " + res.DetectedCountry
	}
	detail += "）"
	tone := "success"
	if res.CountryMismatch {
		detail += "（注意：实测国家与声明出口国家不一致）"
		tone = "warning"
	}
	s.setFlash(sessionID, detail, tone)
	http.Redirect(w, r, "/proxies", http.StatusSeeOther)
}

func (s *Server) batchTestProxiesAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	if nodeID == "" {
		s.setFlash(sessionID, "请先选择用于巡检测通的节点", "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	var ids []string
	if r.FormValue("scope") != "all" {
		ids = r.Form["proxy_ids"]
	}
	results, err := s.BatchTestProxiesViaNode(r.Context(), nodeID, ids)
	if err != nil {
		s.setFlash(sessionID, "批量巡检失败："+err.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	okCount, failCount := 0, 0
	for _, item := range results {
		if item.OK {
			okCount++
		}
		if !item.OK {
			failCount++
		}
	}
	tone := "success"
	if failCount > 0 {
		tone = "warning"
	}
	s.setFlash(sessionID, fmt.Sprintf("批量代理巡检完成：共 %d 项，成功 %d 项，失败 %d 项", len(results), okCount, failCount), tone)
	http.Redirect(w, r, "/proxies", http.StatusSeeOther)
}

func (s *Server) createBrowser(w http.ResponseWriter, r *http.Request, sessionID string) {
	ownerNodeID := r.FormValue("owner_node_id")
	if _, err := s.store.GetNode(ownerNodeID); err != nil {
		s.setFlash(sessionID, "请先接入并选择目标节点", "danger")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	id, err := randomToken(16)
	if err != nil {
		http.Error(w, "browser ID generation failed", http.StatusInternalServerError)
		return
	}
	browserID := "br-" + id
	policy := r.FormValue("lease_policy")
	if policy != "strict_lease" && policy != "offline_autonomous" {
		policy = "offline_autonomous"
	}
	displayDriver := strings.TrimSpace(r.FormValue("display_driver"))
	osPersona := r.FormValue("os_persona")
	if osPersona == "" {
		osPersona = "windows"
	}
	browserPolicy := parsePolicyForm(r)
	policyBytes, _ := json.Marshal(browserPolicy)
	created, err := s.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: browserID, OwnerNodeID: ownerNodeID, Name: strings.TrimSpace(r.FormValue("name")),
		Engine: r.FormValue("engine"), OSPersona: osPersona, DisplayDriver: displayDriver,
		RegionID: r.FormValue("region_id"), DisplayID: r.FormValue("display_id"),
		FingerprintJSON: r.FormValue("fingerprint_json"), PolicyJSON: string(policyBytes),
		ProxyURL:         strings.TrimSpace(r.FormValue("proxy_url")),
		GlobalTemplateID: r.FormValue("global_template_id"), GlobalProxyID: r.FormValue("global_proxy_id"),
		CacheMode: r.FormValue("cache_mode"), LeasePolicy: policyLease(browserPolicy, policy), Tags: splitTags(r.FormValue("tags")), Notes: r.FormValue("notes"),
	})
	if err != nil {
		s.setFlash(sessionID, "新建浏览器失败："+err.Error(), "danger")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("浏览器「%s」已创建，点击右侧「打开」即可启动并进入远程画面", r.FormValue("name")), "success")
	_ = created
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func splitTags(value string) []string {
	var tags []string
	for _, tag := range strings.Split(value, ",") {
		tag = strings.TrimSpace(tag)
		if tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}

func (s *Server) renewNodeCert(w http.ResponseWriter, sessionID, nodeID string) {
	if !validIdentity(nodeID) {
		http.NotFound(w, nil)
		return
	}
	msg, tone := "新证书已暂存，节点将在下次心跳自动无感换证", "success"
	if _, err := s.renewNodeCertificate(nodeID); err != nil {
		msg, tone = "节点证书续期签发失败", "danger"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, &http.Request{URL: rURL("/nodes")}, "/nodes", http.StatusSeeOther)
}

func (s *Server) moveBrowser(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	targetNodeID := r.FormValue("target_node_id")
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		s.setFlash(sessionID, "浏览器实例不存在", "danger")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if targetNodeID == browser.OwnerNodeID {
		s.setFlash(sessionID, "目标节点必须与当前归属不同", "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=migrate", http.StatusSeeOther)
		return
	}
	if _, err := s.store.GetNode(targetNodeID); err != nil {
		s.setFlash(sessionID, "目标节点不存在", "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=migrate", http.StatusSeeOther)
		return
	}
	if err := s.LiveMoveManagedBrowser(browserID, targetNodeID); err != nil {
		s.setFlash(sessionID, "无法完成受控搬家："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=migrate", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "受控在线搬家已完成，实例已切换至目标节点", "success")
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) failoverBrowser(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	err := s.ActivateFailoverTarget(browserID, r.FormValue("target_node_id"), r.FormValue("confirm_autonomous_force") == "1")
	if err != nil {
		status := "异地灾备接管失败：" + err.Error()
		switch {
		case errors.Is(err, sqlstore.ErrFenced):
			status = "浏览器已处于冲突围栏状态，无法接管"
		case errors.Is(err, sqlstore.ErrStateConflict):
			status = "失联租约宽限期尚未结束，或离线自治接管未确认"
		}
		s.setFlash(sessionID, status, "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=migrate", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "异地灾备接管已完成，旧节点纪元已隔离失效", "success")
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func (s *Server) resolveConflict(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	resolution := r.FormValue("resolution")
	if resolution != "accept_node" && resolution != "keep_center" {
		http.Error(w, "invalid conflict resolution", http.StatusBadRequest)
		return
	}
	msg, tone := "配置冲突已裁决", "success"
	if err := s.store.ResolveBrowserConflict(browserID, r.FormValue("op_id"), resolution == "accept_node"); err != nil {
		msg, tone = "配置冲突裁决失败", "danger"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
}

func safeReturnPath(candidate, fallback string) string {
	if strings.HasPrefix(candidate, "/") && !strings.HasPrefix(candidate, "//") {
		return candidate
	}
	return fallback
}

func settingOr(store *sqlstore.CenterStore, key, fallback string) string {
	value, err := store.GetSetting(key)
	if err != nil || value == "" {
		return fallback
	}
	return value
}

func nodeFreshness(heartbeat int64, now time.Time) string {
	if heartbeat == 0 {
		return "等待首次心跳"
	}
	age := now.Unix() - heartbeat
	if age < 0 {
		age = 0
	}
	if age < 60 {
		return fmt.Sprintf("%d 秒前", age)
	}
	if age < 3600 {
		return fmt.Sprintf("%d 分钟前", age/60)
	}
	return time.Unix(heartbeat, 0).UTC().Format("2006-01-02 15:04")
}

func leaseLabel(policy string) string {
	if policy == "strict_lease" {
		return "严格租约"
	}
	return "离线自治"
}

func rURL(path string) *url.URL {
	parsed, _ := url.Parse(path)
	return parsed
}
