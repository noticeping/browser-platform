package center

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/noderuntime"
)

func parsePolicyForm(r *http.Request) noderuntime.BrowserPolicy {
	sessionMode := strings.TrimSpace(r.FormValue("session_mode"))
	if sessionMode != "account_round" {
		sessionMode = "persistent"
	}
	idleMode := strings.TrimSpace(r.FormValue("idle_mode"))
	if idleMode != "off" && idleMode != "disconnected" {
		idleMode = "inherit"
	}
	idleMin, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("idle_minutes")))
	if idleMode == "disconnected" && (idleMin < 1 || idleMin > 1440) {
		idleMin = 30
	}
	if idleMode != "disconnected" {
		idleMin = 0
	}
	cacheMode := strings.TrimSpace(r.FormValue("cache_limit_mode"))
	if cacheMode != "unlimited" && cacheMode != "limit" {
		cacheMode = "inherit"
	}
	cacheMiB, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("cache_limit_mib")))
	if cacheMode != "limit" {
		cacheMiB = 0
	}
	if cacheMode == "limit" && (cacheMiB < noderuntime.MinCacheLimitMiB || cacheMiB > noderuntime.MaxCacheLimitMiB) {
		cacheMiB = 512
	}
	diskWarnMode := strings.TrimSpace(r.FormValue("disk_warn_mode"))
	if diskWarnMode != "off" && diskWarnMode != "custom" {
		diskWarnMode = "inherit"
	}
	diskWarnMiB, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("disk_warn_mib")))
	if diskWarnMode != "custom" {
		diskWarnMiB = 0
	}
	if diskWarnMode == "custom" && (diskWarnMiB < noderuntime.MinCacheLimitMiB || diskWarnMiB > noderuntime.MaxProfileDiskWarnMiB) {
		diskWarnMiB = noderuntime.DefaultProfileDiskWarnMiB
	}
	disableControlPort := strings.TrimSpace(r.FormValue("disable_control_port"))
	return noderuntime.BrowserPolicy{
		SessionMode:        sessionMode,
		StartURL:           strings.TrimSpace(r.FormValue("start_url")),
		IdleMode:           idleMode,
		IdleMinutes:        idleMin,
		CacheLimitMode:     cacheMode,
		CacheLimitMiB:      cacheMiB,
		DiskWarnMode:       diskWarnMode,
		DiskWarnMiB:        diskWarnMiB,
		DisableControlPort: disableControlPort == "1" || disableControlPort == "on" || disableControlPort == "true",
	}
}

func policyLease(_ noderuntime.BrowserPolicy, raw string) string {
	if raw == "strict_lease" {
		return "strict_lease"
	}
	return "offline_autonomous"
}

func (s *Server) handleBrowserP2Post(w http.ResponseWriter, r *http.Request, sessionID, browserID string, tail []string) bool {
	if len(tail) == 1 {
		switch tail[0] {
		case "clean-cache":
			s.cleanBrowserCacheAction(w, r, sessionID, browserID)
			return true
		case "clean-downloads":
			s.cleanBrowserDownloadsAction(w, r, sessionID, browserID)
			return true
		case "policy":
			s.updateBrowserPolicyAction(w, r, sessionID, browserID)
			return true
		case "snapshots":
			s.createSnapshotAction(w, r, sessionID, browserID)
			return true
		}
	}
	if len(tail) == 2 && tail[0] == "snapshots" {
		if tail[1] == "restore" {
			s.restoreSnapshotAction(w, r, sessionID, browserID)
			return true
		}
		if tail[1] == "delete" {
			s.deleteSnapshotAction(w, r, sessionID, browserID)
			return true
		}
	}
	if len(tail) == 2 && tail[0] == "round" {
		if tail[1] == "open" {
			s.openBrowserRoundAction(w, r, sessionID, browserID)
			return true
		}
		if tail[1] == "close" {
			s.closeBrowserRoundAction(w, r, sessionID, browserID)
			return true
		}
	}
	if len(tail) == 2 && tail[0] == "accounts" {
		switch tail[1] {
		case "add":
			s.addManualAccountAction(w, r, sessionID, browserID)
			return true
		case "bind-broker":
			s.bindBrokerAccountAction(w, r, sessionID, browserID)
			return true
		case "toggle":
			s.toggleBrowserAccountAction(w, r, sessionID, browserID)
			return true
		case "delete":
			s.deleteBrowserAccountAction(w, r, sessionID, browserID)
			return true
		case "pool-folder":
			s.setAccountPoolFolderAction(w, r, sessionID, browserID)
			return true
		}
	}
	return false
}

func (s *Server) batchBrowserActionPost(w http.ResponseWriter, r *http.Request, sessionID string) {
	ids := r.Form["browser_ids"]
	action := strings.TrimSpace(r.FormValue("batch_action"))
	if len(ids) == 0 || action == "" {
		s.setFlash(sessionID, "请先勾选至少一个浏览器并选择批量操作", "warning")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	tags := splitTags(r.FormValue("batch_tags"))
	proxyID := strings.TrimSpace(r.FormValue("batch_global_proxy_id"))
	proxyMode := "set"
	if proxyID == "__direct__" || proxyID == "" {
		proxyMode = "clear"
		proxyID = ""
	}
	res := s.BatchBrowserAction(r.Context(), action, ids, tags, proxyID, proxyMode)
	tone := "success"
	if res.Failed > 0 {
		tone = "warning"
	}
	s.setFlash(sessionID, fmt.Sprintf("批量操作（%s）完成：成功 %d 项，失败 %d 项", action, res.Succeeded, res.Failed), tone)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) cleanBrowserCacheAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/browsers/"+browserID+"?tab=policy")
	freed, diskMiB, err := s.CleanBrowserCache(r.Context(), browserID)
	if err != nil {
		s.setFlash(sessionID, "清理缓存失败（请先停止浏览器并确认节点在线）："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已清理浏览器缓存 %.2f MiB（Cookie 与登录态完整保留，当前目录 %d MiB）", float64(freed)/(1024*1024), diskMiB), "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) cleanBrowserDownloadsAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/browsers/"+browserID+"?tab=policy")
	freed, diskMiB, err := s.CleanBrowserDownloads(r.Context(), browserID)
	if err != nil {
		s.setFlash(sessionID, "清理 Downloads 下载目录失败（请先停止浏览器并确认节点在线）："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已清空浏览器 Downloads 下载目录 %.2f MiB（Cookie、登录态与扩展完整保留，当前目录 %d MiB）", float64(freed)/(1024*1024), diskMiB), "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) updateBrowserPolicyAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	parsed := parsePolicyForm(r)
	hasDirectPolicy := r.FormValue("has_direct_policy") == "1"
	controlPortChanged := false
	_, err := s.UpdateBrowserPolicy(r.Context(), browserID, func(p *noderuntime.BrowserPolicy) error {
		p.IdleMode = parsed.IdleMode
		p.IdleMinutes = parsed.IdleMinutes
		p.CacheLimitMode = parsed.CacheLimitMode
		p.CacheLimitMiB = parsed.CacheLimitMiB
		p.DiskWarnMode = parsed.DiskWarnMode
		p.DiskWarnMiB = parsed.DiskWarnMiB
		if hasDirectPolicy {
			controlPortChanged = p.DisableControlPort != parsed.DisableControlPort
			p.DisableControlPort = parsed.DisableControlPort
		}
		return nil
	})
	if err != nil {
		s.setFlash(sessionID, "保存运行策略失败："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=policy", http.StatusSeeOther)
		return
	}
	notice := "浏览器空闲自动停止与缓存限额策略已生效"
	if controlPortChanged {
		notice = "浏览器运行策略已保存（纯净人工模式开关将在下次启动/重启浏览器后生效）"
	}
	s.setFlash(sessionID, notice, "success")
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=policy", http.StatusSeeOther)
}

func (s *Server) addManualAccountAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	site := strings.TrimSpace(r.FormValue("site"))
	account := strings.TrimSpace(r.FormValue("account"))
	status := strings.TrimSpace(r.FormValue("status"))
	if status != "invalid" {
		status = "active"
	}
	if site == "" || account == "" {
		s.setFlash(sessionID, "站点与账号名称必填", "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
		return
	}
	id, err := randomToken(8)
	if err != nil {
		http.Error(w, "account ID failed", http.StatusInternalServerError)
		return
	}
	_, err = s.UpdateBrowserPolicy(r.Context(), browserID, func(p *noderuntime.BrowserPolicy) error {
		p.Accounts = append(p.Accounts, noderuntime.BrowserAccount{
			ID: "acc-" + id, Site: site, Account: account, Status: status, Source: "manual", UpdatedAt: s.now().UTC(),
		})
		return nil
	})
	if err != nil {
		s.setFlash(sessionID, "登记账号失败："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已登记站点「%s」账号（将随加密胶囊一同迁移备份）", site), "success")
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
}

func (s *Server) bindBrokerAccountAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	itemID := strings.TrimSpace(r.FormValue("item_id"))
	if s.credBroker == nil || itemID == "" {
		s.setFlash(sessionID, "请选择要绑定的 Vaultwarden 凭据条目", "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
		return
	}
	item, err := s.credBroker.Item(r.Context(), itemID)
	if err != nil {
		s.setFlash(sessionID, "读取凭据服务条目失败："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
		return
	}
	accountName := item.Username
	if accountName == "" {
		accountName = item.Name
	}
	id, _ := randomToken(8)
	_, err = s.UpdateBrowserPolicy(r.Context(), browserID, func(p *noderuntime.BrowserPolicy) error {
		for idx, existing := range p.Accounts {
			if existing.Source == "broker" && existing.ItemID == item.ID {
				p.Accounts[idx].Site = item.SiteLabel()
				p.Accounts[idx].Account = accountName
				p.Accounts[idx].Folder = item.Folder
				p.Accounts[idx].HasSecret = item.HasPassword
				p.Accounts[idx].HasTOTP = item.HasTOTP
				p.Accounts[idx].UpdatedAt = s.now().UTC()
				return nil
			}
		}
		p.Accounts = append(p.Accounts, noderuntime.BrowserAccount{
			ID: "vw-" + id, Site: item.SiteLabel(), Account: accountName, Status: "active",
			Source: "broker", ItemID: item.ID, Folder: item.Folder,
			HasSecret: item.HasPassword, HasTOTP: item.HasTOTP, UpdatedAt: s.now().UTC(),
		})
		return nil
	})
	if err != nil {
		s.setFlash(sessionID, "绑定 Vaultwarden 凭据失败："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已绑定 Vaultwarden 条目「%s」（密码与 2FA 仅在中心实时解析，零明文落盘）", item.Name), "success")
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
}

func (s *Server) toggleBrowserAccountAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	accID := strings.TrimSpace(r.FormValue("account_id"))
	_, err := s.UpdateBrowserPolicy(r.Context(), browserID, func(p *noderuntime.BrowserPolicy) error {
		for idx := range p.Accounts {
			if p.Accounts[idx].ID != accID {
				continue
			}
			next := "invalid"
			if p.Accounts[idx].Status == "invalid" {
				next = "active"
			}
			p.Accounts[idx].Status = next
			p.Accounts[idx].UpdatedAt = s.now().UTC()
			return nil
		}
		return nil
	})
	msg, tone := "账号登录态已切换", "success"
	if err != nil {
		msg, tone = "切换账号状态失败："+err.Error(), "danger"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
}

func (s *Server) deleteBrowserAccountAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	accID := strings.TrimSpace(r.FormValue("account_id"))
	_, err := s.UpdateBrowserPolicy(r.Context(), browserID, func(p *noderuntime.BrowserPolicy) error {
		remaining := make([]noderuntime.BrowserAccount, 0, len(p.Accounts))
		for _, item := range p.Accounts {
			if item.ID != accID {
				remaining = append(remaining, item)
			}
		}
		p.Accounts = remaining
		return nil
	})
	msg, tone := "账号绑定已移除", "success"
	if err != nil {
		msg, tone = "移除账号失败："+err.Error(), "danger"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
}

func (s *Server) setAccountPoolFolderAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	folder := strings.TrimSpace(r.FormValue("account_pool_folder"))
	_, err := s.UpdateBrowserPolicy(r.Context(), browserID, func(p *noderuntime.BrowserPolicy) error {
		p.AccountPoolFolder = folder
		return nil
	})
	msg, tone := "多账号池凭据目录已保存", "success"
	if err != nil {
		msg, tone = "保存账号池目录失败："+err.Error(), "danger"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=accounts", http.StatusSeeOther)
}

func (s *Server) createSnapshotAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	note := strings.TrimSpace(r.FormValue("note"))
	if note == "" {
		note = "手动快照 " + time.Now().UTC().Format("01-02 15:04")
	}
	snap, err := s.CreateBrowserSnapshot(r.Context(), browserID, note)
	if err != nil {
		s.setFlash(sessionID, "创建命名快照失败（请确保实例已停止且固定快照未超过 5 个）："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已封存并固定快照 Seq #%d（%s）", snap.StateSeq, snap.Note), "success")
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
}

func (s *Server) restoreSnapshotAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	targetSeq, err := strconv.ParseUint(strings.TrimSpace(r.FormValue("target_seq")), 10, 64)
	if err != nil || targetSeq == 0 || r.FormValue("confirm_restore") != "1" {
		s.setFlash(sessionID, "请勾选确认项后再执行快照回滚", "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
		return
	}
	state, err := s.RestoreBrowserSnapshot(r.Context(), browserID, targetSeq, r.FormValue("passphrase"))
	if err != nil {
		s.setFlash(sessionID, "回滚快照失败（请确保实例已停止）："+err.Error(), "danger")
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已原子回滚至快照 Seq #%d，并单调递增封存最新状态 Seq #%d", targetSeq, state.StateSeq), "success")
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
}

func (s *Server) deleteSnapshotAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	targetSeq, err := strconv.ParseUint(strings.TrimSpace(r.FormValue("target_seq")), 10, 64)
	if err != nil || targetSeq == 0 {
		http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
		return
	}
	msg, tone := fmt.Sprintf("已取消固定快照 Seq #%d", targetSeq), "success"
	if err := s.DeleteBrowserSnapshot(r.Context(), browserID, targetSeq); err != nil {
		msg, tone = "取消固定快照失败："+err.Error(), "danger"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, r, "/browsers/"+browserID+"?tab=snapshots", http.StatusSeeOther)
}

func (s *Server) openBrowserRoundAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/browsers/"+browserID)
	accountKey := strings.TrimSpace(r.FormValue("account_key"))
	roundID := strings.TrimSpace(r.FormValue("round_id"))
	if roundID == "" {
		roundID = "r-" + strconv.FormatInt(s.now().Unix(), 10)
	}
	if accountKey == "" {
		s.setFlash(sessionID, "请填写本轮次的粘性账号标识 (account_key)", "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	status, err := s.OpenBrowserRound(r.Context(), browserID, roundID, accountKey, r.FormValue("passphrase"))
	if err != nil {
		s.setFlash(sessionID, "开启轮转轮次失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已开启新轮次 %s（粘性标识：%s）", status.RoundID, status.AccountKey), "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) closeBrowserRoundAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/browsers/"+browserID)
	if _, err := s.CloseBrowserRound(r.Context(), browserID); err != nil {
		s.setFlash(sessionID, "关闭轮转轮次失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "当前轮次已关闭，临时轮转目录已清空且未污染基线胶囊", "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) saveBrowserDefaultsAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	currentDefaults, err := s.GetBrowserDefaults()
	if err != nil {
		s.setFlash(sessionID, "读取当前全局浏览器策略失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=policies", http.StatusSeeOther)
		return
	}
	idleMin, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("global_idle_minutes")))
	cacheMiB, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("global_cache_limit_mib")))
	mult, _ := strconv.ParseFloat(strings.TrimSpace(r.FormValue("cache_stop_multiplier")), 64)
	heartbeatSeconds := currentDefaults.HeartbeatIntervalSeconds
	if heartbeatRaw := strings.TrimSpace(r.FormValue("heartbeat_interval_seconds")); heartbeatRaw != "" {
		heartbeatSeconds, _ = strconv.Atoi(heartbeatRaw)
	}
	profileDiskWarnMiB := currentDefaults.ProfileDiskWarnMiB
	if raw := strings.TrimSpace(r.FormValue("profile_disk_warn_mib")); raw != "" {
		profileDiskWarnMiB, _ = strconv.Atoi(raw)
	}
	minFreeDiskMiB := currentDefaults.MinFreeDiskMiB
	if raw := strings.TrimSpace(r.FormValue("min_free_disk_mib")); raw != "" {
		minFreeDiskMiB, _ = strconv.Atoi(raw)
	}
	minFreeMemMiB := currentDefaults.MinFreeMemMiB
	if raw := strings.TrimSpace(r.FormValue("min_free_mem_mib")); raw != "" {
		minFreeMemMiB, _ = strconv.Atoi(raw)
	}
	if mult == 0 {
		mult = 1.5
	}
	defaults := noderuntime.BrowserDefaults{
		DefaultStartURL:          strings.TrimSpace(r.FormValue("default_start_url")),
		GlobalIdleMode:           strings.TrimSpace(r.FormValue("global_idle_mode")),
		GlobalIdleMinutes:        idleMin,
		GlobalCacheLimitMiB:      cacheMiB,
		CacheStopMultiplier:      mult,
		HeartbeatIntervalSeconds: heartbeatSeconds,
		ProfileDiskWarnMiB:       profileDiskWarnMiB,
		MinFreeDiskMiB:           minFreeDiskMiB,
		MinFreeMemMiB:            minFreeMemMiB,
	}
	syncNodes := r.FormValue("sync_nodes") == "1"
	synced, failed, err := s.SaveAndSyncBrowserDefaults(defaults, syncNodes)
	if err != nil {
		s.setFlash(sessionID, "保存全局浏览器策略失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=policies", http.StatusSeeOther)
		return
	}
	msg := "全局浏览器默认策略已保存"
	if syncNodes {
		msg = fmt.Sprintf("全局浏览器策略已保存并同步（在线节点成功 %d 台，失败 %d 台）", synced, failed)
	}
	s.setFlash(sessionID, msg, "success")
	http.Redirect(w, r, "/settings?tab=policies", http.StatusSeeOther)
}

func (s *Server) syncCredBrokerAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	if s.credBroker == nil || !s.credBroker.Configured() {
		s.setFlash(sessionID, "未检测到 cred-broker.service 凭据服务配置", "warning")
		http.Redirect(w, r, "/settings?tab=credentials", http.StatusSeeOther)
		return
	}
	status, err := s.credBroker.Sync(r.Context())
	if err != nil {
		s.setFlash(sessionID, "同步 Vaultwarden 凭据库失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=credentials", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("已同步 Vaultwarden 凭据库，当前可用条目 %d 个", status.ItemCount), "success")
	http.Redirect(w, r, "/settings?tab=credentials", http.StatusSeeOther)
}

func (s *Server) lockCredBrokerAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	if s.credBroker == nil || !s.credBroker.Configured() {
		s.setFlash(sessionID, "未检测到 cred-broker.service 凭据服务配置", "warning")
		http.Redirect(w, r, "/settings?tab=credentials", http.StatusSeeOther)
		return
	}
	if _, err := s.credBroker.Lock(r.Context()); err != nil {
		s.setFlash(sessionID, "锁定 Vaultwarden 保险库失败："+err.Error(), "danger")
		http.Redirect(w, r, "/settings?tab=credentials", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, "已通知 cred-broker.service 立即锁定保险库", "success")
	http.Redirect(w, r, "/settings?tab=credentials", http.StatusSeeOther)
}
