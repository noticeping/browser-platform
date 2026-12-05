package center

import (
	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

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

func (s *Server) nodeSummary(node sqlstore.CenterNodeRecord, browserCount int) NodeSummaryRow {
	var capabilities struct {
		Backend                string                              `json:"backend"`
		Tier                   string                              `json:"tier"`
		GOOS                   string                              `json:"goos"`
		GOARCH                 string                              `json:"goarch"`
		RemoteIP               string                              `json:"remote_ip"`
		TLSListenAddr          string                              `json:"tls_listen_addr"`
		TLSCertHost            string                              `json:"tls_cert_host"`
		TLSCertState           string                              `json:"tls_cert_state"`
		TLSCertNotAfterUnix    int64                               `json:"tls_cert_not_after_unix"`
		TLSCertError           string                              `json:"tls_cert_error"`
		CertNotAfterUnix       int64                               `json:"cert_not_after_unix"`
		ActiveBrowsers         int                                 `json:"active_browsers"`
		MemTotalMiB            uint64                              `json:"mem_total_mib"`
		MemUsedMiB             uint64                              `json:"mem_used_mib"`
		AutomationCapabilities *noderuntime.AutomationCapabilities `json:"automation_capabilities"`
		DiskTotalMiB           uint64                              `json:"disk_total_mib"`
		DiskUsedMiB            uint64                              `json:"disk_used_mib"`
		NodeVersion            string                              `json:"node_version"`
		NodeCommit             string                              `json:"node_commit"`
		DeployMode             string                              `json:"deploy_mode"`
		BinDir                 string                              `json:"bin_dir"`
		SelfUpdateSupported    bool                                `json:"self_update_supported"`
		SelfUpdateReason       string                              `json:"self_update_reason"`
		DisplayDrivers         []string                            `json:"display_drivers"`
		DockerImages           []noderuntime.DockerImageInfo       `json:"docker_images"`
		InstalledEngines       []struct {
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
	if capabilities.DeployMode == "native" && capabilities.GOOS == "darwin" {
		deployModeLabel = "macOS 原生桌面"
	}
	if capabilities.DeployMode == "native" && capabilities.GOOS == "windows" {
		deployModeLabel = "Windows 原生桌面"
	}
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
	dockerImages, dockerImagesOutdated, dockerImagesSyncing, dockerImagesSyncError, dockerSummary := buildNodeDockerImages(capabilities.DockerImages, capabilities.NodeVersion)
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
	_, jumpReady := s.jumpNodeEndpoint(node, directCfg)
	if directCfg.AllowProxyJump {
		jumpState := "已开启（待内置 TLS 就绪）"
		if jumpReady {
			jumpState = "已就绪（HTTP/2 CONNECT）"
		}
		contactLines = append(contactLines, "代理跳板："+jumpState)
	}
	if dockerSummary != "" {
		contactLines = append(contactLines, "底座镜像："+dockerSummary)
	}
	if capabilities.RemoteIP != "" {
		contactLines = append(contactLines, "来源 IP："+capabilities.RemoteIP)
	}
	capsMeta, _ := json.Marshal(struct {
		Engines []NodeEnginePill `json:"engines"`
		Drivers []string         `json:"drivers"`
		GOOS    string           `json:"goos,omitempty"`
		GOARCH  string           `json:"goarch,omitempty"`
	}{Engines: installedPills, Drivers: capabilities.DisplayDrivers, GOOS: capabilities.GOOS, GOARCH: capabilities.GOARCH})
	return NodeSummaryRow{
		ID: node.ID, Name: node.Name, HeartbeatIntervalSeconds: directCfg.HeartbeatIntervalSeconds,
		EffectiveHeartbeatSeconds: effectiveHeartbeatSeconds, GlobalHeartbeatSeconds: globalHeartbeatSeconds, TierLabel: tier, TierTone: "info",
		GOOS: capabilities.GOOS, GOARCH: capabilities.GOARCH, RemoteIP: capabilities.RemoteIP,
		NodeVersion: capabilities.NodeVersion, NodeCommit: capabilities.NodeCommit, DeployMode: capabilities.DeployMode,
		DeployModeLabel: deployModeLabel, BinDir: capabilities.BinDir, SelfUpdateSupported: capabilities.SelfUpdateSupported,
		SelfUpdateReason: capabilities.SelfUpdateReason, UpdateAvailable: updateAvailable,
		ManualUpgradeCmd: buildManualUpgradeCommand("node", capabilities.DeployMode, capabilities.BinDir, capabilities.GOOS, capabilities.GOARCH, latest.Tag),
		TunnelOnline:     tunnelOnline, CertSerial: node.CertSerial, CertSerialShort: certShort,
		PendingCertSerial: node.PendingCertSerial, CertStatusText: certStatusText, CertStatusTone: certStatusTone,
		CertNotAfterText: certNotAfterText, CertWarning: certWarning,
		FreshnessText: freshness, FreshnessTone: tone, ContactDetails: strings.Join(contactLines, "\n"),
		DirectOrigin: directOrigin, PreferDirect: directCfg.PreferDirect, AllowProxyJump: directCfg.AllowProxyJump, ProxyJumpReady: jumpReady, DirectMode: directMode,
		DNSLabel: directCfg.DNSLabel, DefaultDNSLabel: nodedns.DefaultNodeLabel(node.ID), ManagedFQDN: managedFQDN,
		PublicIPv4: directCfg.PublicIPv4, PublicIPv6: directCfg.PublicIPv6,
		ResolvedIPv4: resolvedAddressText(resolvedIPv4), ResolvedIPv6: resolvedAddressText(resolvedIPv6),
		TLSPort: directCfg.TLSPort, TLSListenAddr: capabilities.TLSListenAddr, TLSCertHost: capabilities.TLSCertHost,
		TLSCertState: capabilities.TLSCertState, TLSCertNotAfterText: tlsCertNotAfterText, TLSCertError: capabilities.TLSCertError,
		ViewModeLabel: viewModeLabel,
		BrowserCount:  browserCount, ActiveBrowsers: capabilities.ActiveBrowsers,
		MaxEphemeralSessions:    directCfg.MaxEphemeralSessions,
		ActiveEphemeralSessions: s.trackedAutomationSessions(node.ID, capabilities.AutomationCapabilities),
		InstalledEngines: installedPills, DockerImages: dockerImages, DockerImagesOutdated: dockerImagesOutdated,
		DockerImagesSyncing: dockerImagesSyncing, DockerImagesSyncError: dockerImagesSyncError,
		DisplayDrivers: capabilities.DisplayDrivers, CapabilitiesMetaJSON: string(capsMeta),
		MemText: memText, MemPct: memPct, MemTone: memTone,
		DiskText: diskText, DiskPct: diskPct, DiskTone: diskTone,
	}
}

func buildNodeDockerImages(items []noderuntime.DockerImageInfo, nodeVersion string) ([]NodeDockerImageView, bool, bool, string, string) {
	if len(items) == 0 {
		return nil, false, false, "", ""
	}
	nodeIsRelease := buildinfo.IsRelease(nodeVersion)
	roleLabels := map[string]string{
		"relay":          "bp-relay",
		"worker-xvnc":    "bp-worker (xvnc)",
		"worker-selkies": "bp-worker (selkies)",
	}
	views := make([]NodeDockerImageView, 0, len(items))
	parts := make([]string, 0, len(items))
	anyOutdated := false
	anySyncing := false
	firstSyncErr := ""
	for _, item := range items {
		roleLabel := roleLabels[item.Role]
		if roleLabel == "" {
			roleLabel = item.Role
		}
		view := NodeDockerImageView{
			Role: item.Role, RoleLabel: roleLabel, Image: item.Image,
			Present: item.Present, Version: item.Version, Revision: item.Revision,
			Syncing: item.Syncing, SyncError: item.SyncError,
		}
		if item.Syncing {
			anySyncing = true
			view.Tone = "info"
			view.StatusLabel = "同步中…"
			if item.Present && item.Version != "" {
				view.StatusLabel = item.Version + " → 同步中…"
			}
			views = append(views, view)
			parts = append(parts, roleLabel+" 同步中")
			continue
		}
		if item.SyncError != "" {
			if firstSyncErr == "" {
				firstSyncErr = roleLabel + "：" + item.SyncError
			}
			view.Tone = "danger"
			view.StatusLabel = "同步失败"
			if item.Present && item.Version != "" {
				view.StatusLabel = item.Version + " · 同步失败"
			}
			if !item.Present || (nodeIsRelease && item.Version != "" && buildinfo.IsOutdated(item.Version, nodeVersion)) {
				view.Outdated = true
				anyOutdated = true
			}
			views = append(views, view)
			parts = append(parts, roleLabel+" 同步失败")
			continue
		}
		if !item.Present {
			view.StatusLabel = "缺失"
			view.Tone = "warning"
			view.Outdated = true
			anyOutdated = true
			views = append(views, view)
			parts = append(parts, roleLabel+" 缺失")
			continue
		}
		if item.Version == "" {
			view.StatusLabel = "版本未知"
			views = append(views, view)
			parts = append(parts, roleLabel+" 版本未知")
			continue
		}
		view.StatusLabel = item.Version
		if item.Revision != "" {
			view.StatusLabel += " (" + item.Revision + ")"
		}
		view.Tone = "success"
		if nodeIsRelease && buildinfo.IsOutdated(item.Version, nodeVersion) {
			view.Tone = "warning"
			view.Outdated = true
			anyOutdated = true
		}
		views = append(views, view)
		parts = append(parts, roleLabel+" "+item.Version)
	}
	return views, anyOutdated, anySyncing, firstSyncErr, strings.Join(parts, " · ")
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

func (s *Server) renderNodeEnroll(w http.ResponseWriter, csrf string, flash centerSession) {
	dnsCfg := s.GetNodeDNSConfig()
	sizesJSON, _ := json.Marshal(selfupdate.EffectivePackageSizes(s.CachedPlatformRelease()))
	view := NodeEnrollView{
		CSRF:              csrf,
		CenterOrigin:      s.cfg.PanelOrigin,
		MintedEnrollToken: flash.MintedEnroll,
		ManagedDNSEnabled: dnsCfg.Enabled && s.DNSListenAddr() != "",
		ManagedDNSZone:    dnsCfg.Zone,
		DefaultTLSPort:    DefaultManagedTLSPort,
		PackageSizesJSON:  string(sizesJSON),
	}
	meta := s.pageMeta(csrf, "nodes", "接入新节点向导", "签发一次性注册令牌并按环境生成部署与 mTLS 注册命令。", "/nodes/enroll", flash, nil)
	if err := RenderNodeEnrollPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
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
	maxSessions := 0
	if r.Form.Has("max_ephemeral_sessions") {
		var err error
		maxSessions, err = strconv.Atoi(strings.TrimSpace(r.FormValue("max_ephemeral_sessions")))
		if err != nil || maxSessions < 0 || maxSessions > 64 {
			s.setFlash(sessionID, "临时会话配额必须是 0 到 64", "danger")
			http.Redirect(w, r, "/nodes", http.StatusSeeOther)
			return
		}
	}
	settings, settingsErr := s.NodeDirectConfig(nodeID)
	if settingsErr != nil {
		s.setFlash(sessionID, "读取节点设置失败："+settingsErr.Error(), "danger")
		http.Redirect(w, r, "/nodes", http.StatusSeeOther)
		return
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
	allowJump := r.FormValue("allow_proxy_jump") == "1"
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
			MaxEphemeralSessions: settings.MaxEphemeralSessions,
			DirectMode:           strings.TrimSpace(r.FormValue("direct_mode")), DNSLabel: strings.TrimSpace(r.FormValue("dns_label")),
			PublicIPv4: strings.TrimSpace(r.FormValue("public_ipv4")), PublicIPv6: strings.TrimSpace(r.FormValue("public_ipv6")),
			TLSPort: tlsPort, AllowProxyJump: allowJump,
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
	if r.Form.Has("max_ephemeral_sessions") {
		if err := s.SaveNodeAutomationLimit(nodeID, maxSessions); err != nil {
			s.setFlash(sessionID, "节点临时会话配额保存失败："+err.Error(), "danger")
			http.Redirect(w, r, "/nodes", http.StatusSeeOther)
			return
		}
	}
	if allowJump {
		_, _ = s.RefreshJumpProbes(r.Context(), false)
	}
	s.setFlash(sessionID, "节点配置（名称、看屏、跳板与心跳策略）已更新", "success")
	http.Redirect(w, r, "/nodes", http.StatusSeeOther)
}

func (s *Server) refreshJumpProbesAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	next := safeReturnPath(r.FormValue("return"), "/nodes")
	count, err := s.RefreshJumpProbes(r.Context(), true)
	if err != nil {
		s.setFlash(sessionID, "刷新节点间跳板延迟失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	if count == 0 {
		s.setFlash(sessionID, "当前暂无可测通的在线跳板链路（请先为在线且内置 TLS 就绪的节点开启「代理跳板」）", "info")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已刷新节点间跳板延迟（完成 %d 条链路实测）", count), "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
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
