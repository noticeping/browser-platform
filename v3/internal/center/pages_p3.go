package center

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"browser-platform/v3/internal/uikit"
)

func (s *Server) renderFingerprintHealth(w http.ResponseWriter, _ *http.Request, csrf string, flash centerSession) {
	report, err := s.BuildFingerprintHealth()
	if err != nil {
		http.Error(w, "fingerprint health unavailable", http.StatusInternalServerError)
		return
	}
	riskTone := ""
	if report.Summary.Risk > 0 || report.Summary.EngineDrift {
		riskTone = "amber"
	}
	driftTone := ""
	if report.Summary.RegionDrift > 0 {
		driftTone = "amber"
	}
	meta := s.pageMeta(csrf, "fp_health", "指纹健康总览", "跨节点内核版本对齐、代理出口 GeoIP 与地区时区漂移检测，以及 FP5 实时 JS 指纹体检。", "/fingerprints/health", flash, []uikit.StatCard{
		{Label: "受管实例总数", Value: strconv.Itoa(report.Summary.Total), Sub: fmt.Sprintf("运行中 %d 个", report.Summary.Running), Icon: "browser"},
		{Label: "体检健康", Value: strconv.Itoa(report.Summary.Healthy), Sub: "信号与代理一致", Icon: "shield", Tone: "green"},
		{Label: "存在风险 / 漂移", Value: strconv.Itoa(report.Summary.Risk), Sub: fmt.Sprintf("待检测 %d 个", report.Summary.Unmeasured), Icon: "fingerprint", Tone: riskTone},
		{Label: "地区 / 代理漂移", Value: strconv.Itoa(report.Summary.RegionDrift), Sub: "GeoIP 出口与时区核验", Icon: "proxy", Tone: driftTone},
	})
	if err := RenderFingerprintHealthPage(w, http.StatusOK, meta, FingerprintHealthPageView{CSRF: csrf, Report: report}); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) batchFingerprintCheckAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	ids := r.Form["browser_ids"]
	if len(ids) == 0 {
		browsers, err := s.store.ListBrowsers()
		if err == nil {
			for _, b := range browsers {
				ids = append(ids, b.ID)
			}
		}
	}
	reports, err := s.BatchRunFingerprintCheck(r.Context(), ids)
	tone := "success"
	msg := fmt.Sprintf("已完成 %d 个运行中实例的 FP5 实时 JS 指纹体检", len(reports))
	if err != nil {
		tone = "warning"
		msg = fmt.Sprintf("批量体检完成（成功 %d 项，部分失败：%v）", len(reports), err)
	}
	if len(reports) == 0 && err == nil {
		tone = "warning"
		msg = "当前没有处于运行中且通道在线的实例可供 FP5 实时体检"
	}
	s.setFlash(sessionID, msg, tone)
	http.Redirect(w, r, "/fingerprints/health", http.StatusSeeOther)
}

func (s *Server) runBrowserFP5Action(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/browsers/"+browserID+"?tab=fingerprint")
	report, err := s.RunFingerprintCheck(r.Context(), browserID)
	if err != nil {
		s.setFlash(sessionID, "执行 FP5 实时指纹自检失败（请确认实例正在运行且节点在线）："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	tone := "success"
	if report.Level == "warn" {
		tone = "warning"
	}
	if report.Level == "error" {
		tone = "danger"
	}
	s.setFlash(sessionID, "FP5 实时指纹体检完成："+report.Summary, tone)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) browserCollabAction(w http.ResponseWriter, r *http.Request, sessionID, browserID string) {
	next := safeReturnPath(r.FormValue("return"), "/browsers/"+browserID+"?tab=collab")
	action := strings.TrimSpace(r.FormValue("action"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if action == "" {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	state, err := s.ApplyCollabAction(r.Context(), browserID, action, reason)
	if err != nil {
		s.setFlash(sessionID, "更新人机协同状态失败："+err.Error(), "danger")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	label := "人机协同状态已更新"
	if state.Owner == "human" {
		label = "已切换为人工接管控制（AI 视觉输入已暂停）"
	}
	if state.Active && state.Owner == "ai" {
		label = "已交回 AI 继续执行"
	}
	if action == "abort" {
		label = "已中止当前 AI 协同任务"
	}
	if action == "toggle_readonly" {
		label = "已切换看屏只读观察模式"
	}
	if action == "set_allowed" {
		label = "已切换人机协同允许策略"
	}
	s.setFlash(sessionID, label, "success")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func buildDisplayDriverOptions(capabilitiesJSON, current string) ([]DisplayDriverOption, bool, bool) {
	caps := parseNodeRuntimeCaps(capabilitiesJSON)
	known := len(caps.DisplayDrivers) > 0
	supportedSet := make(map[string]bool, len(caps.DisplayDrivers))
	for _, drv := range caps.DisplayDrivers {
		supportedSet[drv] = true
	}
	catalog := []struct {
		value string
		label string
	}{
		{value: "xvnc", label: "TigerVNC / Xvnc"},
		{value: "selkies", label: "Selkies WebStream"},
		{value: "direct", label: "本机桌面弹窗 (Direct)"},
	}
	options := make([]DisplayDriverOption, 0, len(catalog))
	currentUnsupported := false
	for _, item := range catalog {
		supported := !known || supportedSet[item.value]
		selected := current == item.value
		label := item.label
		if !supported {
			label += "（当前节点未启用）"
			if selected {
				currentUnsupported = true
			}
		}
		options = append(options, DisplayDriverOption{Value: item.value, Label: label, Supported: supported, Selected: selected})
	}
	return options, currentUnsupported, known
}
