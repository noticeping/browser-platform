package center

import (
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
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
	case "/audit/sessions":
		s.renderSessionAudit(w, r, csrf, flash)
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
	case "/nodes/jump-probes":
		s.refreshJumpProbesAction(w, r, sessionID)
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
	case "/settings/automation-sessions":
		s.saveAutomationSessionsToggleAction(w, r, sessionID)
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
		record, getErr := s.store.GetMCPToken(parts[1])
		if getErr != nil {
			msg, tone = "令牌吊销失败", "danger"
		}
		if getErr == nil {
			revokeErr := s.store.RevokeMCPTokenByPrefix(record.TokenHash, s.now().Unix())
			if revokeErr != nil {
				msg, tone = "令牌吊销失败", "danger"
			}
			if revokeErr == nil {
				s.RevokeAutomationSessionsForToken(record.TokenHash)
			}
		}
		s.setFlash(sessionID, msg, tone)
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if len(parts) == 3 && parts[0] == "tokens" && parts[2] == "delete" {
		msg, tone := "手动 MCP 令牌已永久删除", "success"
		record, getErr := s.store.GetMCPToken(parts[1])
		if getErr != nil {
			msg, tone = "删除令牌失败", "danger"
		}
		if getErr == nil {
			deleteErr := s.store.DeleteMCPToken(record.TokenHash)
			if deleteErr != nil {
				msg, tone = "删除令牌失败："+deleteErr.Error(), "danger"
			}
			if deleteErr == nil {
				s.RevokeAutomationSessionsForToken(record.TokenHash)
			}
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

func wantsJSONResponse(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || r.Header.Get("X-Requested-With") == "fetch"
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
