package center

import (
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
		ActiveSessions: s.ListAllAutomationSessions(),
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
				DisableControlPort: row.DisableControlPort,
				TagsCSV:            row.TagsCSV, Notes: row.Notes,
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
	displayDriver := s.browserDisplayDriver(browser, snapshot)
	displayLabel := "TigerVNC / Xvnc"
	if displayDriver == "selkies" {
		displayLabel = "Selkies WebStream"
	}
	if displayDriver == "direct" {
		displayLabel = "本机桌面弹窗 (Direct)"
	}
	nodeCaps := parseNodeRuntimeCaps(node.CapabilitiesJSON)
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
	decision, hasGlobal := s.browserProxyRouteDecision(browser, browser.OwnerNodeID)
	proxyRouteSummary := ""
	if hasGlobal {
		proxyRouteSummary = decision.Summary
	}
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
	proxyJumpActive := false
	proxyJumpNodeName := ""
	proxyJumpDetail := ""
	if isRunning {
		if grant, active := s.activeBrowserJumpGrant(browser.ID); active {
			proxyJumpActive = true
			proxyJumpNodeName = grant.JumpNodeName
			if proxyJumpNodeName == "" {
				proxyJumpNodeName = grant.JumpNodeID
			}
			if grant.RouteSummary != "" {
				proxyRouteSummary = grant.RouteSummary
			}
			proxyJumpDetail = "当前运行实走跳板 " + proxyJumpNodeName + "（HTTP/2 复用）"
			if proxyRouteSummary != "" {
				proxyJumpDetail += " · " + proxyRouteSummary
			}
		}
		if !proxyJumpActive && hasGlobal && decision.JumpNodeID != "" {
			plannedName := strings.TrimSpace(strings.TrimPrefix(decision.SelectedName, "跳板 "))
			if plannedName == "" {
				plannedName = decision.JumpNodeID
			}
			proxyRouteSummary = "本次运行未走跳板（下次重启预计经跳板 " + plannedName + "：" + decision.Summary + "）"
		}
	}
	if !isRunning && hasGlobal && decision.JumpNodeID != "" {
		proxyJumpNodeName = strings.TrimSpace(strings.TrimPrefix(decision.SelectedName, "跳板 "))
		if proxyJumpNodeName == "" {
			proxyJumpNodeName = decision.JumpNodeID
		}
		proxyJumpDetail = "下次启动预计经跳板 " + proxyJumpNodeName + " 加速"
		if proxyRouteSummary != "" {
			proxyJumpDetail += " · " + proxyRouteSummary
		}
	}
	state, tone, filter := "已停止", "", "stopped"
	if isRunning {
		runState = "running"
		state, tone, filter = "运行中", "success", "running"
		if displayDriver == "direct" {
			state = "桌面运行中"
		}
	}
	if snapshot.RunState == "sealing_local" {
		state, tone, filter = "封存中", "info", "running"
	}
	if browser.EpochConflictFenced {
		state, tone, filter = "纪元围栏", "danger", "fenced"
	}
	directCfg, _ := s.NodeDirectConfig(browser.OwnerNodeID)
	hasDirectOrigin := directCfg.DirectOrigin != "" && displayDriver != "direct"
	openModeLabel := "中心转发"
	if hasDirectOrigin && directCfg.PreferDirect {
		openModeLabel = "节点直连"
	}
	if displayDriver == "direct" {
		openModeLabel = "本机窗口"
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
			if snapshot.PolicyJSON == "" {
				policy.DisableControlPort = storedPolicy.DisableControlPort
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
		ProxyRouteSummary: proxyRouteSummary, ProxyJumpActive: proxyJumpActive,
		ProxyJumpNodeName: proxyJumpNodeName, ProxyJumpDetail: proxyJumpDetail,
		CacheMode: cacheMode, CacheLabel: cacheLabel, LeasePolicy: browser.LeasePolicy, LeaseLabel: leaseLabel(browser.LeasePolicy),
		OwnerEpoch: browser.OwnerEpoch, LatestStateSeq: browser.LatestStateSeq, ConfigRev: browser.ConfigRev,
		RunState: runState, IsRunning: isRunning, StateLabel: state, StateTone: tone, FilterState: filter,
		HasDirectOrigin: hasDirectOrigin, PreferDirect: directCfg.PreferDirect, DirectOrigin: directCfg.DirectOrigin,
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
		NodeGOOS: nodeCaps.GOOS, NodeGOARCH: nodeCaps.GOARCH,
		OSPersonaMismatch:  osPersonaMismatchWarning(nodeCaps.GOOS, osPersona),
		DisableControlPort: policy.DisableControlPort,
	}
}

func (s *Server) browserDisplayDriver(browser sqlstore.CenterBrowserRecord, snapshot browserSnapshot) string {
	if snapshot.DisplayDriver != "" {
		return snapshot.DisplayDriver
	}
	if len(browser.DesiredConfigCipher) > 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err == nil {
			var desired centerDispatchedBrowser
			if json.Unmarshal([]byte(plain), &desired) == nil && desired.DisplayDriver != "" {
				return desired.DisplayDriver
			}
		}
	}
	return "xvnc"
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

func (s *Server) openBrowserView(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	displayDriver := s.browserDisplayDriver(browser, snapshot)
	node, _ := s.store.GetNode(browser.OwnerNodeID)
	label := snapshot.Name
	if label == "" {
		label = browserID
	}
	title, subtitle := "正在启动浏览器", "正在准备隔离环境、初始化显示驱动并建立远程会话，请稍候…"
	buttonLabel := "继续进入远程画面"
	if snapshot.RunState == "running" {
		title, subtitle = "正在连接远程画面", "实例已就绪，正在建立安全看屏会话，请稍候…"
	}
	modeBadge := "TigerVNC / Xvnc"
	if displayDriver == "selkies" {
		modeBadge = "正版 Selkies 2.2"
	}
	if displayDriver == "direct" {
		modeBadge = "本机桌面弹窗 (Direct)"
		buttonLabel = "进入本机协同控制"
		title, subtitle = "正在拉起本机桌面浏览器", "正在目标节点桌面直接弹出原生浏览器窗口并准备人机协同控制页，请稍候…"
		if snapshot.RunState == "running" {
			title, subtitle = "正在打开本机协同控制页", "浏览器已在目标节点本机桌面运行，正在进入中心人机协同与轮次控制页…"
		}
	}
	hidden := map[string]string{"csrf": r.FormValue("csrf")}
	if passphrase := r.FormValue("passphrase"); passphrase != "" {
		hidden["passphrase"] = passphrase
	}
	if mode := r.FormValue("mode"); mode != "" && displayDriver != "direct" {
		hidden["mode"] = mode
	}
	_ = uikit.RenderHandoff(w, http.StatusOK, uikit.HandoffView{
		Title: title, Subtitle: subtitle, ButtonLabel: buttonLabel,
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
	displayDriver := s.browserDisplayDriver(browser, snapshot)
	if snapshot.RunState != "running" {
		if _, err := s.StartManagedBrowser(browserID, r.FormValue("passphrase")); err != nil {
			s.setFlash(sessionID, "自动启动浏览器失败："+err.Error(), "danger")
			http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
			return
		}
	}
	if displayDriver == "direct" {
		http.Redirect(w, r, "/view/"+browserID+"/", http.StatusSeeOther)
		return
	}
	directCfg, _ := s.NodeDirectConfig(browser.OwnerNodeID)
	mode := r.FormValue("mode")
	if mode == "" && directCfg.DirectOrigin != "" && directCfg.PreferDirect {
		mode = "direct"
	}
	if mode == "direct" && s.renderDirectViewHandoff(w, browser, snapshot) {
		return
	}
	http.Redirect(w, r, "/view/"+browserID+"/", http.StatusSeeOther)
}

func (s *Server) renderDirectViewHandoff(w http.ResponseWriter, browser sqlstore.CenterBrowserRecord, snapshot browserSnapshot) bool {
	directCfg, _ := s.NodeDirectConfig(browser.OwnerNodeID)
	if directCfg.DirectOrigin == "" {
		return false
	}
	ticket, err := s.IssueDirectViewTicket(browser.OwnerNodeID, browser.ID, 45*time.Second)
	if err != nil {
		http.Error(w, "direct ticket issue failed", http.StatusInternalServerError)
		return true
	}
	node, _ := s.store.GetNode(browser.OwnerNodeID)
	label := snapshot.Name
	if label == "" {
		label = browser.ID
	}
	actionURL := strings.TrimRight(directCfg.DirectOrigin, "/") + "/view/center-handoff"
	_ = uikit.RenderHandoff(w, http.StatusOK, uikit.HandoffView{
		Title: "正在建立节点直连会话", Subtitle: "正在验证一次性短期票据并连接节点直连看屏通道…",
		ButtonLabel: "立即进入远程画面", Label: label, BrowserID: browser.ID, NodeLabel: node.Name, ModeBadge: "节点直连",
		SessionMode: snapshot.SessionMode, ActionURL: actionURL,
		HiddenFields: map[string]string{"ticket": ticket},
		Palette:      settingOr(s.store, "palette", "ocean"), Theme: settingOr(s.store, "theme", "light"),
	})
	return true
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
	if displayDriver != "direct" {
		browserPolicy.DisableControlPort = false
	}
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
