package center

import (
	"browser-platform/v3/internal/sqlstore"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
		if scope.Mode == "none" {
			mode = "none"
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
	if mode == "none" {
		summary = "仅临时会话（不授权受管浏览器）"
		chips = nil
	}
	return mode, singleID, checks, strings.Join(tags, ", "), summary, chips
}

func buildTokenScopeJSON(mode, singleID string, multiIDs []string, tagsCSV string) (string, error) {
	switch mode {
	case "all", "":
		return `{"mode":"all"}`, nil
	case "none":
		return `{"mode":"none"}`, nil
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
			AllowAutomationSessions: token.AllowAutomationSessions,
			MaxAutomationSessions:   token.MaxAutomationSessions,
			LastUsedText:            lastUsed, CreatedText: createdText, StatusText: status, StatusTone: tone,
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

func (s *Server) renderSessionAudit(w http.ResponseWriter, r *http.Request, csrf string, flash centerSession) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	filter := sqlstore.SessionAuditFilter{
		TokenID: strings.TrimSpace(r.URL.Query().Get("token_id")),
		NodeID:  strings.TrimSpace(r.URL.Query().Get("node_id")),
		Engine:  strings.TrimSpace(r.URL.Query().Get("engine")),
		Result:  strings.TrimSpace(r.URL.Query().Get("result")),
		Query:   strings.TrimSpace(r.URL.Query().Get("q")),
	}
	total, err := s.store.CountSessionAudits(filter)
	if err != nil {
		http.Error(w, "session audit count unavailable", http.StatusInternalServerError)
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
	records, err := s.store.ListSessionAudits(pageFilter)
	if err != nil {
		http.Error(w, "session audit list unavailable", http.StatusInternalServerError)
		return
	}
	summary := SessionAuditSummary{}
	if total <= limit && page == 1 {
		summary = summarizeSessionAudits(records)
	}
	if total > limit || page > 1 {
		allFilter := filter
		allFilter.Limit = 0
		allFilter.Offset = 0
		allRecords, err := s.store.ListSessionAudits(allFilter)
		if err != nil {
			http.Error(w, "session audit list unavailable", http.StatusInternalServerError)
			return
		}
		summary = summarizeSessionAudits(allRecords)
	}
	nodeChoices := make([]PresetChoice, 0)
	if nodes, listErr := s.store.ListNodes(); listErr == nil {
		for _, node := range nodes {
			nodeChoices = append(nodeChoices, PresetChoice{ID: node.ID, Name: node.Name})
		}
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
	nowUnix := s.now().Unix()
	rows := make([]SessionAuditRowView, 0, len(records))
	for _, rec := range records {
		tokLabel := rec.TokenLabel
		if tokLabel == "" {
			tokLabel = rec.TokenID
			if len(tokLabel) > 12 {
				tokLabel = tokLabel[:12]
			}
		}
		if tokLabel == "" {
			tokLabel = "—"
		}
		running := rec.OK && rec.EndedAt == 0
		statusText, statusTone := formatSessionEndReason(rec.EndReason)
		durationText := formatSessionDurationMs(rec.DurationMs)
		if running {
			statusText, statusTone = "运行中", "info"
			elapsed := nowUnix - rec.CreatedAt
			if elapsed < 0 {
				elapsed = 0
			}
			durationText = formatSessionDurationMs(elapsed * 1000)
		}
		if !rec.OK {
			statusText, statusTone = "失败 "+rec.ErrorCode, "danger"
		}
		rows = append(rows, SessionAuditRowView{
			ID: rec.ID, SessionID: rec.SessionID,
			TimeText: time.Unix(rec.CreatedAt, 0).UTC().Format("2006-01-02 15:04:05"),
			TokenID:  rec.TokenID, TokenLabel: tokLabel,
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Engine: rec.Engine, Protocol: rec.Protocol, DisplayMode: rec.DisplayMode,
			Label: rec.Label, DurationText: durationText, RemoteIP: rec.RemoteIP,
			OK: rec.OK, Running: running, StatusText: statusText, StatusTone: statusTone,
			ErrorCode: rec.ErrorCode, Summary: rec.Summary,
		})
	}
	rateText := "—"
	if summary.Total > 0 {
		rateText = fmt.Sprintf("%.1f%%", summary.SuccessRate*100)
	}
	view := SessionAuditPageView{
		CSRF: csrf, Summary: summary, SuccessRateText: rateText, Filter: filter,
		Total: total, Page: page, TotalPages: totalPages,
		Nodes: nodeChoices, Tokens: tokenChoices, Rows: rows,
	}
	if page > 1 {
		view.FirstURL = sessionAuditPageURL(filter, 1)
		view.PrevURL = sessionAuditPageURL(filter, page-1)
	}
	if page < totalPages {
		view.NextURL = sessionAuditPageURL(filter, page+1)
		view.LastURL = sessionAuditPageURL(filter, totalPages)
	}
	meta := s.pageMeta(csrf, "audit_sessions", "临时会话审计", "追踪外部脚本通过 /api/v1/sessions 创建的临时自动化会话生命周期、节点与内核分布及失败错误码。", "/audit/sessions", flash, nil)
	if err := RenderSessionAuditPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func summarizeSessionAudits(rows []sqlstore.SessionAuditRecord) SessionAuditSummary {
	summary := SessionAuditSummary{
		Total:       len(rows),
		AvgDuration: "—",
		TopEngines:  []MCPAuditCount{},
		TopErrors:   []MCPAuditCount{},
	}
	if len(rows) == 0 {
		return summary
	}
	enginesCount := make(map[string]int)
	errorsCount := make(map[string]int)
	var finishedDurationMs int64
	for _, row := range rows {
		if row.Engine != "" {
			key := row.Engine
			if row.Protocol != "" {
				key += " · " + row.Protocol
			}
			enginesCount[key]++
		}
		if !row.OK {
			summary.Failed++
			if row.ErrorCode != "" {
				errorsCount[row.ErrorCode]++
			}
			continue
		}
		summary.Succeeded++
		if row.EndedAt == 0 {
			summary.Running++
			continue
		}
		summary.Finished++
		finishedDurationMs += row.DurationMs
	}
	summary.SuccessRate = float64(summary.Succeeded) / float64(summary.Total)
	if summary.Finished > 0 {
		summary.AvgDuration = formatSessionDurationMs(finishedDurationMs / int64(summary.Finished))
	}
	summary.TopEngines = topAuditCounts(enginesCount)
	summary.TopErrors = topAuditCounts(errorsCount)
	return summary
}

func sessionAuditPageURL(filter sqlstore.SessionAuditFilter, page int) string {
	values := make(url.Values)
	if filter.TokenID != "" {
		values.Set("token_id", filter.TokenID)
	}
	if filter.NodeID != "" {
		values.Set("node_id", filter.NodeID)
	}
	if filter.Engine != "" {
		values.Set("engine", filter.Engine)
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
	return "/audit/sessions?" + values.Encode()
}

func formatSessionDurationMs(durationMs int64) string {
	if durationMs <= 0 {
		return "0 ms"
	}
	if durationMs < 1000 {
		return fmt.Sprintf("%d ms", durationMs)
	}
	seconds := durationMs / 1000
	if seconds < 60 {
		return fmt.Sprintf("%d 秒", seconds)
	}
	minutes := seconds / 60
	remSec := seconds % 60
	if minutes < 60 {
		if remSec == 0 {
			return fmt.Sprintf("%d 分", minutes)
		}
		return fmt.Sprintf("%d 分 %d 秒", minutes, remSec)
	}
	hours := minutes / 60
	remMin := minutes % 60
	if remMin == 0 {
		return fmt.Sprintf("%d 小时", hours)
	}
	return fmt.Sprintf("%d 小时 %d 分", hours, remMin)
}

func formatSessionEndReason(reason string) (string, string) {
	switch reason {
	case "client_delete":
		return "客户端删除", "success"
	case "admin_stop":
		return "管理员强杀", "warning"
	case "token_revoked":
		return "令牌吊销终止", "warning"
	case "protocol_disabled":
		return "总开关停用", "warning"
	case "ttl_expired":
		return "TTL 到期", "muted"
	case "closed_or_idle":
		return "正常关闭 / 宽限回收", "success"
	}
	return "已结束", "muted"
}

func parseMaxAutomationSessions(raw string, allowAutomation bool) (int, error) {
	if !allowAutomation {
		return 0, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(trimmed)
	if err != nil || value < 0 || value > 64 {
		return 0, errors.New("单令牌并发上限须为 0–64 之间的整数（0 表示不限）")
	}
	return value, nil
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
	allowAutomation := r.FormValue("allow_automation_sessions") == "1" || r.FormValue("allow_automation_sessions") == "true"
	noManagedBrowsers := scopeDeniesManagedBrowsers(scopeJSON)
	if noManagedBrowsers && !allowAutomation {
		s.setFlash(sessionID, "不授权受管浏览器时必须开启临时自动化会话，否则该令牌无任何权限", "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if noManagedBrowsers {
		allowCred = false
	}
	maxAutoSessions, err := parseMaxAutomationSessions(r.FormValue("max_automation_sessions"), allowAutomation)
	if err != nil {
		s.setFlash(sessionID, "签发令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if err := s.store.SaveMCPTokenRich(token, label, scopeJSON, expiresAt, allowCred, allowAutomation, maxAutoSessions); err != nil {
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
	allowAutomation := r.FormValue("allow_automation_sessions") == "1" || r.FormValue("allow_automation_sessions") == "true"
	noManagedBrowsers := scopeDeniesManagedBrowsers(scopeJSON)
	if noManagedBrowsers && !allowAutomation {
		s.setFlash(sessionID, "不授权受管浏览器时必须开启临时自动化会话，否则该令牌无任何权限", "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if noManagedBrowsers {
		allowCred = false
	}
	maxAutoSessions, err := parseMaxAutomationSessions(r.FormValue("max_automation_sessions"), allowAutomation)
	if err != nil {
		s.setFlash(sessionID, "更新令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	record, getErr := s.store.GetMCPToken(tokenHash)
	if getErr != nil {
		s.setFlash(sessionID, "更新令牌失败：令牌不存在", "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if err := s.store.UpdateMCPToken(record.TokenHash, label, scopeJSON, expiresAt, allowCred, allowAutomation, maxAutoSessions); err != nil {
		s.setFlash(sessionID, "更新令牌失败："+err.Error(), "danger")
		http.Redirect(w, r, "/tokens", http.StatusSeeOther)
		return
	}
	if !allowAutomation || expiresAt > 0 && expiresAt <= s.now().Unix() {
		s.RevokeAutomationSessionsForToken(record.TokenHash)
	}
	s.setFlash(sessionID, "MCP 令牌配置已更新", "success")
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}
