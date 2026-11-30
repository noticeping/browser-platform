package center

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func TestMCPAuditPagePagination(t *testing.T) {
	test := newCenterTest(t)
	for i := 1; i <= 5; i++ {
		record := sqlstore.MCPAuditRecord{
			CreatedAt: test.now.Unix() + int64(i), TokenID: "token-a", TokenLabel: "test token",
			BrowserID: "browser-a", Tool: "click", ArgsSummary: fmt.Sprintf("call-%d", i),
			DurationMs: int64(i * 10), OK: true,
		}
		if i == 5 {
			record.OK = false
			record.ErrorCode = "-32001"
			record.Summary = "tool failed"
		}
		if err := test.server.store.AppendMCPAudit(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := test.server.store.AppendMCPAudit(sqlstore.MCPAuditRecord{
		CreatedAt: test.now.Unix() + 6, Tool: "scroll", ArgsSummary: "other-tool", OK: true,
	}); err != nil {
		t.Fatal(err)
	}
	client, _ := test.login(t)
	response, err := client.Get(test.http.URL + "/audit/mcp?tool=click&limit=2&page=2")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("MCP audit page status/body read = %d, %v", response.StatusCode, err)
	}
	page := string(body)
	for _, expected := range []string{
		"call-3", "call-2", "<strong class=\"tabular\">5</strong>", "click (5)", "-32001 (1)",
		"第 2 / 3 页（共 5 条）", `href="/audit/mcp?limit=2&amp;tool=click"`,
		`href="/audit/mcp?limit=2&amp;page=3&amp;tool=click"`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("MCP audit page is missing %q", expected)
		}
	}
	for _, unexpected := range []string{"call-5", "call-4", "other-tool"} {
		if strings.Contains(page, unexpected) {
			t.Errorf("MCP audit page unexpectedly contains %q", unexpected)
		}
	}

	response, err = client.Get(test.http.URL + "/audit/mcp?tool=click&limit=2&page=99")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("clamped MCP audit page status/body read = %d, %v", response.StatusCode, err)
	}
	page = string(body)
	for _, expected := range []string{"call-1", "第 3 / 3 页（共 5 条）", `href="/audit/mcp?limit=2&amp;page=2&amp;tool=click"`} {
		if !strings.Contains(page, expected) {
			t.Errorf("clamped MCP audit page is missing %q", expected)
		}
	}
}

func TestSecurityAuditPagination(t *testing.T) {
	audits := make([]sqlstore.SecurityAuditRecord, 31)
	for i := range audits {
		audits[i].Actor = fmt.Sprintf("actor-%02d", i)
	}

	for _, test := range []struct {
		requestedPage int
		page          int
		totalPages    int
		prevPage      int
		nextPage      int
		start         int
		end           int
		firstActor    string
		lastActor     string
	}{
		{requestedPage: 1, page: 1, totalPages: 3, nextPage: 2, start: 0, end: 15, firstActor: "actor-00", lastActor: "actor-14"},
		{requestedPage: 2, page: 2, totalPages: 3, prevPage: 1, nextPage: 3, start: 15, end: 30, firstActor: "actor-15", lastActor: "actor-29"},
		{requestedPage: 3, page: 3, totalPages: 3, prevPage: 2, start: 30, end: 31, firstActor: "actor-30", lastActor: "actor-30"},
		{requestedPage: 0, page: 1, totalPages: 3, nextPage: 2, start: 0, end: 15, firstActor: "actor-00", lastActor: "actor-14"},
		{requestedPage: 99, page: 3, totalPages: 3, prevPage: 2, start: 30, end: 31, firstActor: "actor-30", lastActor: "actor-30"},
	} {
		page := settingsAuditPagination(len(audits), test.requestedPage)
		if page.Page != test.page || page.TotalPages != test.totalPages || page.PrevPage != test.prevPage || page.NextPage != test.nextPage {
			t.Errorf("settingsAuditPagination(%d, %d) = %#v", len(audits), test.requestedPage, page)
			continue
		}
		rows := audits[page.Start:page.End]
		if len(rows) != test.end-test.start || rows[0].Actor != test.firstActor || rows[len(rows)-1].Actor != test.lastActor {
			t.Errorf("page %d rows = %v through %v, want %v through %v", page.Page, rows[0].Actor, rows[len(rows)-1].Actor, test.firstActor, test.lastActor)
		}
	}

	emptyPage := settingsAuditPagination(0, 1)
	if emptyPage.Page != 1 || emptyPage.TotalPages != 0 || emptyPage.PrevPage != 0 || emptyPage.NextPage != 0 || emptyPage.Start != 0 || emptyPage.End != 0 {
		t.Errorf("empty audit page = %#v", emptyPage)
	}
}

func TestCredBrokerAuditFilteringAndPagination(t *testing.T) {
	audits := []CredBrokerAudit{
		{Timestamp: "sync-ok", Action: "sync", OK: true},
		{Timestamp: "sync-failed", Action: "sync", OK: false},
		{Timestamp: "resolve", Action: "resolve", OK: true},
	}
	for i := len(audits); i < 20; i++ {
		audits = append(audits, CredBrokerAudit{Timestamp: fmt.Sprintf("resolve-%02d", i), Action: "resolve", OK: true})
	}

	visible := visibleCredBrokerAudits(audits, false)
	if len(visible) != 19 || visible[0].Timestamp != "sync-failed" || visible[1].Timestamp != "resolve" {
		t.Fatalf("default visible credential audits = %#v", visible)
	}
	defaultPage := settingsAuditPagination(len(visible), 1)
	defaultRows := visible[defaultPage.Start:defaultPage.End]
	if len(defaultRows) != 15 || defaultRows[0].Timestamp != "sync-failed" {
		t.Errorf("default credential audit page = %#v", defaultRows)
	}
	defaultLastPage := settingsAuditPagination(len(visible), 2)
	if rows := visible[defaultLastPage.Start:defaultLastPage.End]; len(rows) != 4 {
		t.Errorf("default credential audit last page has %d rows, want 4", len(rows))
	}

	all := visibleCredBrokerAudits(audits, true)
	if len(all) != 20 || all[0].Timestamp != "sync-ok" {
		t.Fatalf("credential audits with sync enabled = %#v", all)
	}
	allLastPage := settingsAuditPagination(len(all), 2)
	if rows := all[allLastPage.Start:allLastPage.End]; len(rows) != 5 {
		t.Errorf("all credential audit last page has %d rows, want 5", len(rows))
	}
}

func TestParsePolicyFormCacheLimitCeiling(t *testing.T) {
	makeReq := func(limit string) *http.Request {
		form := url.Values{
			"session_mode":     {"persistent"},
			"idle_mode":        {"inherit"},
			"cache_limit_mode": {"limit"},
			"cache_limit_mib":  {limit},
		}
		req := httptest.NewRequest(http.MethodPost, "/browsers/b1/policy", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	if got := parsePolicyForm(makeReq("16384")).CacheLimitMiB; got != noderuntime.MaxCacheLimitMiB {
		t.Errorf("16384 MiB parsed as %d, want %d", got, noderuntime.MaxCacheLimitMiB)
	}
	if got := parsePolicyForm(makeReq("16385")).CacheLimitMiB; got != 512 {
		t.Errorf("16385 MiB fallback = %d, want 512", got)
	}

	makeDiskWarnReq := func(mode, mib string) *http.Request {
		form := url.Values{
			"session_mode":   {"persistent"},
			"idle_mode":      {"inherit"},
			"disk_warn_mode": {mode},
			"disk_warn_mib":  {mib},
		}
		req := httptest.NewRequest(http.MethodPost, "/browsers/b1/policy", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	for _, test := range []struct {
		mode string
		mib  string
		want noderuntime.BrowserPolicy
	}{
		{mode: "custom", mib: "8192", want: noderuntime.BrowserPolicy{DiskWarnMode: "custom", DiskWarnMiB: 8192}},
		{mode: "off", mib: "8192", want: noderuntime.BrowserPolicy{DiskWarnMode: "off"}},
		{mode: "unknown", mib: "8192", want: noderuntime.BrowserPolicy{DiskWarnMode: "inherit"}},
		{mode: "custom", mib: "63", want: noderuntime.BrowserPolicy{DiskWarnMode: "custom", DiskWarnMiB: noderuntime.DefaultProfileDiskWarnMiB}},
	} {
		got := parsePolicyForm(makeDiskWarnReq(test.mode, test.mib))
		if got.DiskWarnMode != test.want.DiskWarnMode || got.DiskWarnMiB != test.want.DiskWarnMiB {
			t.Errorf("parsePolicyForm(%q, %q) disk warning = %q/%d, want %q/%d", test.mode, test.mib,
				got.DiskWarnMode, got.DiskWarnMiB, test.want.DiskWarnMode, test.want.DiskWarnMiB)
		}
	}
}

func TestRenderSettingsAuditPaginationAndCredDisplay(t *testing.T) {
	rec := httptest.NewRecorder()
	meta := PageMeta{PageTitle: "管理员设置", ActiveNav: "settings"}
	view := CenterSettingsView{
		AuditFilter:         "login",
		AuditTotal:          20,
		AuditPage:           2,
		AuditTotalPages:     2,
		AuditPrevPage:       1,
		AuditRows:           []SecurityAuditRowView{{TimeText: "2026-11-29 10:00:00", EventLabel: "登录成功", OK: true}},
		BrowserDefaults:     noderuntime.ParseBrowserDefaults(""),
		CredAuditShowSync:   true,
		CredAuditTotal:      18,
		CredAuditPage:       1,
		CredAuditTotalPages: 2,
		CredAuditNextPage:   2,
		CredBrokerAudits: []CredBrokerAudit{
			{Timestamp: "2026-11-29T10:00:00Z", Action: "sync", OK: true, DurationMs: 12},
			{Timestamp: "2026-11-29T10:01:00Z", Action: "resolve", Folder: "prod", ItemID: "item-1", Field: "totp", OK: true, DurationMs: 5},
		},
	}
	if err := RenderCenterSettingsPage(rec, http.StatusOK, meta, view); err != nil {
		t.Fatalf("RenderCenterSettingsPage failed: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`max="16384"`,
		`name="profile_disk_warn_mib"`,
		`name="min_free_disk_mib"`,
		`name="min_free_mem_mib"`,
		`href="/settings?tab=security&amp;filter=login&amp;sec_page=1"`,
		`第 2 / 2 页（共 20 条）`,
		`href="/settings?tab=credentials&amp;cred_sync=1&amp;cred_page=2"`,
		`第 1 / 2 页（共 18 条）`,
		`<span class="badge">prod</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered settings page missing %q", want)
		}
	}
	if strings.Contains(body, `<span class="badge"></span>`) {
		t.Errorf("rendered settings page still contains empty badge oval")
	}
	policiesTabIdx := strings.Index(body, `data-tab-target="policies"`)
	appearanceTabIdx := strings.Index(body, `data-tab-target="appearance"`)
	if policiesTabIdx < 0 || appearanceTabIdx < 0 || policiesTabIdx >= appearanceTabIdx {
		t.Errorf("expected policies tab before appearance tab, got %d vs %d", policiesTabIdx, appearanceTabIdx)
	}
}

func TestBrowserSummaryDiskWarningThreshold(t *testing.T) {
	test := newCenterTest(t)
	browser := sqlstore.CenterBrowserRecord{ID: "browser-disk-warning"}
	defaults := noderuntime.BrowserDefaults{GlobalCacheLimitMiB: 256, CacheStopMultiplier: 1.5, ProfileDiskWarnMiB: 4096}
	for _, item := range []struct {
		profileMiB          uint64
		warnMode            string
		warnMiB             int
		cacheMode           string
		cacheMiB            int
		wantWarn            bool
		wantThreshold       int
		wantWarnSummary     string
		wantCacheLimit      int
		wantCacheBurst      int
		wantCacheLimitBrief string
	}{
		{profileMiB: 4095, warnMode: "inherit", cacheMode: "inherit", wantThreshold: 4096,
			wantWarnSummary: "跟随全局 (4096 MiB)", wantCacheLimit: 256, wantCacheBurst: 384,
			wantCacheLimitBrief: "跟随全局 256 MiB · 停机兜底 384 MiB"},
		{profileMiB: 4096, warnMode: "inherit", cacheMode: "limit", cacheMiB: 512, wantWarn: true, wantThreshold: 4096,
			wantWarnSummary: "跟随全局 (4096 MiB)", wantCacheLimit: 512, wantCacheBurst: 768,
			wantCacheLimitBrief: "上限 512 MiB · 停机兜底 768 MiB"},
		{profileMiB: 8192, warnMode: "off", warnMiB: 4096, cacheMode: "unlimited",
			wantWarnSummary: "已关闭预警", wantCacheLimitBrief: "不限制缓存"},
		{profileMiB: 8192, warnMode: "custom", warnMiB: 8192, cacheMode: "inherit",
			wantWarn: true, wantThreshold: 8192, wantWarnSummary: "自定义 8192 MiB",
			wantCacheLimit: 256, wantCacheBurst: 384, wantCacheLimitBrief: "跟随全局 256 MiB · 停机兜底 384 MiB"},
	} {
		snapshot := browserSnapshot{ProfileDiskMiB: item.profileMiB, DiskWarnMode: item.warnMode, DiskWarnMiB: item.warnMiB,
			CacheLimitMode: item.cacheMode, CacheLimitMiB: item.cacheMiB}
		row := test.server.browserSummary(browser, sqlstore.CenterNodeRecord{}, snapshot, defaults)
		if row.DiskWarn != item.wantWarn {
			t.Errorf("DiskWarn for %d MiB in mode %s = %t, want %t", item.profileMiB, item.warnMode, row.DiskWarn, item.wantWarn)
		}
		if row.DiskWarnThresholdMiB != item.wantThreshold {
			t.Errorf("DiskWarnThresholdMiB = %d, want %d", row.DiskWarnThresholdMiB, item.wantThreshold)
		}
		if row.DiskWarnMode != item.warnMode || row.DiskWarnMiB != item.warnMiB || row.DiskWarnSummary != item.wantWarnSummary {
			t.Errorf("disk warning view = %q/%d/%q", row.DiskWarnMode, row.DiskWarnMiB, row.DiskWarnSummary)
		}
		if row.EffectiveCacheLimitMiB != item.wantCacheLimit || row.EffectiveCacheBurstMiB != item.wantCacheBurst || row.CacheLimitSummary != item.wantCacheLimitBrief {
			t.Errorf("cache limit view = %d/%d/%q", row.EffectiveCacheLimitMiB, row.EffectiveCacheBurstMiB, row.CacheLimitSummary)
		}
	}
	unlimitedDefaults := defaults
	unlimitedDefaults.GlobalCacheLimitMiB = 0
	row := test.server.browserSummary(browser, sqlstore.CenterNodeRecord{}, browserSnapshot{CacheLimitMode: "inherit", DiskWarnMode: "inherit"}, unlimitedDefaults)
	if row.EffectiveCacheLimitMiB != 0 || row.EffectiveCacheBurstMiB != 0 || row.CacheLimitSummary != "不限制（跟随全局）" {
		t.Errorf("unlimited inherited cache view = %d/%d/%q", row.EffectiveCacheLimitMiB, row.EffectiveCacheBurstMiB, row.CacheLimitSummary)
	}

	if err := test.server.store.CreateBrowser("browser-stored-warning", "node-warning", "offline_autonomous", 0); err != nil {
		t.Fatal(err)
	}
	storedPolicy := noderuntime.BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", DiskWarnMode: "custom", DiskWarnMiB: 16384}
	encodedPolicy, err := json.Marshal(storedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	encodedDesired, err := json.Marshal(centerDispatchedBrowser{PolicyJSON: string(encodedPolicy)})
	if err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.SaveDesiredBrowserConfig("browser-stored-warning", string(encodedDesired)); err != nil {
		t.Fatal(err)
	}
	storedBrowser, err := test.server.store.GetBrowser("browser-stored-warning")
	if err != nil {
		t.Fatal(err)
	}
	row = test.server.browserSummary(storedBrowser, sqlstore.CenterNodeRecord{}, browserSnapshot{ProfileDiskMiB: 8192}, defaults)
	if row.DiskWarnMode != "custom" || row.DiskWarnMiB != 16384 || row.DiskWarnThresholdMiB != 16384 || row.DiskWarnSummary != "自定义 16384 MiB" || row.DiskWarn {
		t.Errorf("stored policy disk warning view = %#v", row)
	}
}

func TestBrowserSummaryProxyNames(t *testing.T) {
	test := newCenterTest(t)
	const (
		proxyID      = "proxy-office"
		proxyName    = "Office Exit"
		proxyServer  = "http://72.1.180.20:5914"
		proxySummary = "http 72.1.180.20:5914"
	)
	if err := test.server.store.SaveGlobalProxy(proxyID, proxyName, proxyServer, "", ""); err != nil {
		t.Fatal(err)
	}
	saveBrowser := func(browserID, summary string, desired centerDispatchedBrowser) {
		t.Helper()
		snapshotJSON, err := json.Marshal(browserSnapshot{Name: browserID, ProxySummary: summary})
		if err != nil {
			t.Fatal(err)
		}
		if err := test.server.store.RegisterNodeBrowser(browserID, "node-proxy-names", 1, "offline_autonomous", 0, string(snapshotJSON)); err != nil {
			t.Fatal(err)
		}
		desiredJSON, err := json.Marshal(desired)
		if err != nil {
			t.Fatal(err)
		}
		if err := test.server.store.SaveDesiredBrowserConfig(browserID, string(desiredJSON)); err != nil {
			t.Fatal(err)
		}
	}
	saveBrowser("proxy-bound", proxySummary, centerDispatchedBrowser{GlobalProxyID: proxyID, ProxyURL: proxyServer})
	saveBrowser("proxy-host-match", proxySummary, centerDispatchedBrowser{ProxyURL: proxyServer})
	saveBrowser("proxy-custom", "http 72.1.180.21:5914", centerDispatchedBrowser{ProxyURL: "http://72.1.180.21:5914"})
	saveBrowser("proxy-direct", "direct", centerDispatchedBrowser{})

	for _, testCase := range []struct {
		browserID string
		wantName  string
		wantProxy string
	}{
		{browserID: "proxy-bound", wantName: proxyName, wantProxy: proxySummary},
		{browserID: "proxy-host-match", wantName: proxyName, wantProxy: proxySummary},
		{browserID: "proxy-custom", wantProxy: "http 72.1.180.21:5914"},
		{browserID: "proxy-direct", wantProxy: "直连 (Direct)"},
	} {
		browser, err := test.server.store.GetBrowser(testCase.browserID)
		if err != nil {
			t.Fatal(err)
		}
		var snapshot browserSnapshot
		if err := json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot); err != nil {
			t.Fatal(err)
		}
		row := test.server.browserSummary(browser, sqlstore.CenterNodeRecord{}, snapshot, noderuntime.BrowserDefaults{})
		if row.ProxyName != testCase.wantName || row.ProxySummary != testCase.wantProxy {
			t.Errorf("browser %s proxy summary = %q / %q, want %q / %q", testCase.browserID, row.ProxyName, row.ProxySummary, testCase.wantName, testCase.wantProxy)
		}
	}

	client, _ := test.login(t)
	response, err := client.Get(test.http.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("named proxy directory status/body read = %d, %v", response.StatusCode, err)
	}
	if !strings.Contains(string(page), `title="Office Exit · http 72.1.180.20:5914">Office Exit</span>`) {
		t.Errorf("browser directory did not show the named proxy with its summary title")
	}
	response, err = client.Get(test.http.URL + "/browsers/proxy-bound")
	if err != nil {
		t.Fatal(err)
	}
	detail, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("named proxy browser detail status/body read = %d, %v", response.StatusCode, err)
	}
	if !strings.Contains(string(detail), `<strong>Office Exit</strong>`) || !strings.Contains(string(detail), "(http 72.1.180.20:5914)") {
		t.Errorf("browser detail did not show both proxy name and summary")
	}

	if err := test.server.store.DeleteGlobalProxy(proxyID); err != nil {
		t.Fatal(err)
	}
	for _, browserID := range []string{"proxy-bound", "proxy-host-match", "proxy-custom", "proxy-direct"} {
		browser, err := test.server.store.GetBrowser(browserID)
		if err != nil {
			t.Fatal(err)
		}
		var snapshot browserSnapshot
		if err := json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot); err != nil {
			t.Fatal(err)
		}
		if row := test.server.browserSummary(browser, sqlstore.CenterNodeRecord{}, snapshot, noderuntime.BrowserDefaults{}); row.ProxyName != "" {
			t.Errorf("browser %s retained deleted or unmatched proxy name %q", browserID, row.ProxyName)
		}
	}
	response, err = client.Get(test.http.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("fallback proxy directory status/body read = %d, %v", response.StatusCode, err)
	}
	for _, want := range []string{
		`title="http 72.1.180.20:5914">http 72.1.180.20:5914</span>`,
		`title="http 72.1.180.21:5914">http 72.1.180.21:5914</span>`,
		`title="直连 (Direct)">直连 (Direct)</span>`,
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("fallback browser directory missing %q", want)
		}
	}
}

func TestNodeSummaryIncludesRemoteIPInContactDetails(t *testing.T) {
	test := newCenterTest(t)
	node := sqlstore.CenterNodeRecord{ID: "node-remote-ip", CapabilitiesJSON: `{"remote_ip":"203.0.113.7"}`}
	row := test.server.nodeSummary(node, 0)
	if !strings.Contains(row.ContactDetails, "来源 IP：203.0.113.7") {
		t.Fatalf("node contact details = %q", row.ContactDetails)
	}
}

func TestSaveBrowserDefaultsActionResourceThresholds(t *testing.T) {
	test := newCenterTest(t)
	current := noderuntime.ParseBrowserDefaults("")
	current.ProfileDiskWarnMiB = 8192
	current.MinFreeDiskMiB = 4096
	current.MinFreeMemMiB = 1024
	if _, _, err := test.server.SaveAndSyncBrowserDefaults(current, false); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"global_idle_mode":           {"off"},
		"global_idle_minutes":        {"30"},
		"global_cache_limit_mib":     {"0"},
		"cache_stop_multiplier":      {"1.5"},
		"heartbeat_interval_seconds": {"60"},
		"profile_disk_warn_mib":      {"0"},
		"min_free_disk_mib":          {"2048"},
		"min_free_mem_mib":           {""},
	}
	request := httptest.NewRequest(http.MethodPost, "/settings/policies", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	test.server.saveBrowserDefaultsAction(response, request, "settings-test")
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save response status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	got, err := test.server.GetBrowserDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if got.ProfileDiskWarnMiB != 0 || got.MinFreeDiskMiB != 2048 || got.MinFreeMemMiB != 1024 {
		t.Fatalf("saved resource thresholds = %#v", got)
	}
}

func TestRenderCenterBrowserPolicyAndDownloadsUI(t *testing.T) {
	rec := httptest.NewRecorder()
	meta := PageMeta{PageTitle: "浏览器详情", ActiveNav: "browsers"}
	defaults := noderuntime.ParseBrowserDefaults("")
	defaults.GlobalCacheLimitMiB = 512
	view := CenterBrowserDetailView{
		CSRF:     "csrf-token",
		Defaults: defaults,
		Browser: BrowserSummaryRow{
			ID:                     "br-ui-policy",
			Name:                   "Test Profile",
			IdleMode:               "inherit",
			CacheLimitMode:         "inherit",
			CacheLimitSummary:      "跟随全局 512 MiB · 停机兜底 768 MiB",
			DiskWarnMode:           "custom",
			DiskWarnMiB:            8192,
			DiskWarnThresholdMiB:   8192,
			DiskWarnSummary:        "自定义 8192 MiB",
			ProfileDiskMiB:         9000,
			DiskWarn:               true,
			EffectiveCacheLimitMiB: 512,
			EffectiveCacheBurstMiB: 768,
		},
	}
	if err := RenderCenterBrowserPage(rec, http.StatusOK, meta, view); err != nil {
		t.Fatalf("RenderCenterBrowserPage failed: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`Home 9000 MiB / 预警 8192 MiB`,
		`跟随全局 512 MiB · 停机兜底 768 MiB`,
		`name="disk_warn_mode"`,
		`name="disk_warn_mib"`,
		`自定义 8192 MiB`,
		`data-modal-open="clean-downloads-modal"`,
		`action="/browsers/br-ui-policy/clean-downloads"`,
		`清空 Downloads`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered browser detail page missing %q", want)
		}
	}
}
