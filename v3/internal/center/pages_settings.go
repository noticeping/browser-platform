package center

import (
	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/uikit"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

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
	allReleasesURL := "https://github.com/noticeping/browser-platform/releases"
	if repo := strings.TrimSpace(latestRelease.Repo); repo != "" {
		allReleasesURL = "https://github.com/" + repo + "/releases"
	}
	releaseNotes, releaseSizeRows := parseReleaseNoteLines(latestRelease.Notes)
	view := CenterSettingsView{
		CSRF:                      csrf,
		SystemCaps:                systemCaps,
		SystemUpgrade:             s.CenterUpgradeStatus(),
		LatestRelease:             latestRelease,
		LatestReleaseNotes:        releaseNotes,
		LatestReleaseSizeRows:     releaseSizeRows,
		AllReleasesURL:            allReleasesURL,
		CenterUpdateAvailable:     buildinfo.IsOutdated(systemCaps.Version, latestRelease.Tag),
		CenterManualUpgradeCmd:    buildManualUpgradeCommand("center", systemCaps.DeployMode, systemCaps.BinDir, systemCaps.GOOS, systemCaps.GOARCH, latestRelease.Tag),
		Palette:                   settingOr(s.store, "palette", "ocean"),
		Theme:                     settingOr(s.store, "theme", "light"),
		SessionMinutes:            s.LoginSessionMinutes(),
		AutomationSessionsEnabled: s.AutomationSessionsEnabled(),
		ActiveAutomationSessions:  len(s.ListAllAutomationSessions()),
		TOTP:                      totpStatus,
		TOTPEnabledText:           totpEnabledText,
		TOTPPending:               pendingOK,
		TOTPPendingSecret:         pendingSecret,
		TOTPPendingFormatted:      pendingFormatted,
		TOTPQRSVG:                 qrSVG,
		RecoveryCodes:             flash.RecoveryCodes,
		RecoveryCodesJoined:       strings.Join(flash.RecoveryCodes, "\n"),
		CenterCerts:               certs,
		CenterCertNotAfterText:    certs.NotAfter.UTC().Format("2006-01-02"),
		CenterCertTone:            certTone,
		CenterCertText:            certText,
		AuditFilter:               auditFilter,
		AuditLoginOK24h:           loginOK24h,
		AuditDenied24h:            denied24h,
		AuditTotal:                auditTotal,
		AuditPage:                 auditPage.Page,
		AuditTotalPages:           auditPage.TotalPages,
		AuditPrevPage:             auditPage.PrevPage,
		AuditNextPage:             auditPage.NextPage,
		AuditRows:                 auditRows,
		Backup:                    backup,
		BrowserCapsuleBackup:      browserCapsuleBackup,
		CenterVaultDir:            filepath.Join(s.cfg.Dir, "capsules"),
		VaultBackups:              vaultBackups,
		RemoteBackups:             remoteBackups,
		RemoteBackupScanned:       remoteBackupScanned,
		RemoteBackupScanError:     remoteBackupScanError,
		CenterStateBackup:         centerState,
		HasRecoveryPassphrase:     s.HasConfiguredRecoveryPassphrase(),
		CenterStateLastTimeText:   lastBackupTime,
		CenterStateLastSizeText:   lastBackupSize,
		CenterRestoreCmd:          buildCenterRestoreCommand(backup),
		Nodes:                     nodeRows,
		NodeDNS:                   s.GetNodeDNSConfig(),
		DNSListenAddr:             s.DNSListenAddr(),
		NodeDNSRecords:            nodeDNSRecords,
		BrowserDefaults:           defaults,
		CredBroker:                brokerStatus,
		CredBrokerItems:           brokerItems,
		CredBrokerAudits:          brokerAudits[credAuditPage.Start:credAuditPage.End],
		CredAuditShowSync:         credAuditShowSync,
		CredAuditTotal:            credAuditTotal,
		CredAuditPage:             credAuditPage.Page,
		CredAuditTotalPages:       credAuditPage.TotalPages,
		CredAuditPrevPage:         credAuditPage.PrevPage,
		CredAuditNextPage:         credAuditPage.NextPage,
	}
	meta := s.pageMeta(csrf, "settings", "管理员设置", "配置界面外观、密码与主口令、浏览器全局策略、Vaultwarden 凭据服务、安全审计与云备份。", "/settings", flash, nil)
	if err := RenderCenterSettingsPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) saveAutomationSessionsToggleAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	enabled := r.FormValue("enabled") == "1"
	terminated, err := s.SetAutomationSessionsEnabled(enabled)
	if err != nil {
		s.setFlash(sessionID, "保存临时自动化会话协议设置失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=policies", http.StatusSeeOther)
		return
	}
	if enabled {
		s.setFlash(sessionID, "临时自动化会话协议已启用", "success")
		http.Redirect(w, r, "/settings?tab=policies", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("临时自动化会话协议已关闭，已终止 %d 个会话", terminated), "success")
	http.Redirect(w, r, "/settings?tab=policies", http.StatusSeeOther)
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

func cleanReleaseInline(raw string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "**", ""), "`", ""))
}

func isMarkdownTableSeparator(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		trimmed := strings.Trim(cell, ":- ")
		if trimmed != "" {
			return false
		}
	}
	return true
}

func isDetailsWrapperLine(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	return lower == "<details>" || lower == "</details>" ||
		(strings.HasPrefix(lower, "<summary>") && strings.HasSuffix(lower, "</summary>"))
}

func parseReleaseNoteLines(raw string) ([]ReleaseNoteLine, []ReleaseNoteLine) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	lines := strings.Split(trimmed, "\n")
	notes := make([]ReleaseNoteLine, 0, len(lines))
	sizeRows := make([]ReleaseNoteLine, 0, 8)
	inTable := false
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" || isDetailsWrapperLine(s) {
			inTable = false
			continue
		}
		if strings.HasPrefix(s, "|") && strings.HasSuffix(s, "|") && len(s) > 2 {
			parts := strings.Split(s[1:len(s)-1], "|")
			cells := make([]string, 0, len(parts))
			for _, p := range parts {
				cells = append(cells, cleanReleaseInline(p))
			}
			if isMarkdownTableSeparator(cells) {
				continue
			}
			kind := "table_row"
			if !inTable {
				kind = "table_head"
				inTable = true
			}
			sizeRows = append(sizeRows, ReleaseNoteLine{Kind: kind, Cells: cells})
			continue
		}
		inTable = false
		if strings.HasPrefix(s, ">") {
			notes = append(notes, ReleaseNoteLine{Kind: "callout", Text: cleanReleaseInline(strings.TrimPrefix(s, ">"))})
			continue
		}
		if strings.HasPrefix(s, "#") {
			heading := cleanReleaseInline(strings.TrimLeft(s, "#"))
			if strings.Contains(heading, "体积速览") {
				continue
			}
			notes = append(notes, ReleaseNoteLine{Kind: "heading", Text: heading})
			continue
		}
		if strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "* ") {
			notes = append(notes, ReleaseNoteLine{Kind: "bullet", Text: cleanReleaseInline(s[2:])})
			continue
		}
		notes = append(notes, ReleaseNoteLine{Kind: "text", Text: cleanReleaseInline(s)})
	}
	return notes, sizeRows
}
