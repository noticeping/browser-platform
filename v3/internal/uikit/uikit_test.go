package uikit

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"browser-platform/v3/internal/buildinfo"
)

func TestShellLoginHandoffAndAssets(t *testing.T) {
	rec := httptest.NewRecorder()
	err := RenderShell(rec, http.StatusOK, Shell{
		RoleTitle: "多节点管理中心",
		Palette:   "emerald",
		Theme:     "dark",
		ActiveNav: "browsers",
		PageTitle: "浏览器管理",
		Groups: []NavGroup{{
			Title: "工作空间",
			Items: []NavItem{{Key: "browsers", Label: "浏览器管理", Href: "/", Icon: "browser"}},
		}},
		Stats:    []StatCard{{Label: "实例数", Value: "3", Sub: "跨节点受管环境", Icon: "browser"}},
		BodyHTML: template.HTML(`<section class="panel"><div class="panel-body">ready</div></section>`),
	})
	if err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `data-palette="emerald"`) || !strings.Contains(body, `data-theme="dark"`) || !strings.Contains(body, "多节点管理中心") {
		t.Fatalf("unexpected shell output: %s", body)
	}

	cssURL := AssetURL("uikit.css")
	assetReq := httptest.NewRequest(http.MethodGet, cssURL, nil)
	assetRec := httptest.NewRecorder()
	ServeAsset(assetRec, assetReq)
	if assetRec.Code != http.StatusOK || !strings.Contains(assetRec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("unexpected css asset response: %d %v", assetRec.Code, assetRec.Header())
	}

	loginRec := httptest.NewRecorder()
	if err := RenderLogin(loginRec, http.StatusOK, LoginView{
		RoleTitle: "多节点管理中心",
		PageTitle: "欢迎登录",
		Subtitle:  "请输入管理员密码",
		Palette:   "claude",
		Theme:     "dark",
	}); err != nil {
		t.Fatal(err)
	}
	loginBody := loginRec.Body.String()
	if !strings.Contains(loginBody, `data-palette="claude"`) || !strings.Contains(loginBody, `data-theme="dark"`) || !strings.Contains(loginBody, "欢迎登录") {
		t.Fatalf("unexpected login html: %s", loginBody)
	}
}

func TestRenderDefaultsUseBuildVersion(t *testing.T) {
	originalVersion := buildinfo.Version
	buildinfo.Version = "v3.4.5"
	t.Cleanup(func() { buildinfo.Version = originalVersion })

	shellRec := httptest.NewRecorder()
	if err := RenderShell(shellRec, http.StatusOK, Shell{PageTitle: "版本测试"}); err != nil {
		t.Fatal(err)
	}
	shellHTML := shellRec.Body.String()
	if !strings.Contains(shellHTML, `<span class="brand-title">管理中心</span>`) || !strings.Contains(shellHTML, `<small class="brand-version">v3.4.5</small>`) || !strings.Contains(shellHTML, `<span class="mono">v3.4.5</span>`) || strings.Contains(shellHTML, "Browser Platform") {
		t.Fatalf("shell did not render default brand and build version: %s", shellHTML)
	}

	loginRec := httptest.NewRecorder()
	if err := RenderLogin(loginRec, http.StatusOK, LoginView{PageTitle: "登录"}); err != nil {
		t.Fatal(err)
	}
	loginHTML := loginRec.Body.String()
	if !strings.Contains(loginHTML, `Browser Platform · v3.4.5`) {
		t.Fatalf("login did not render default brand and build version: %s", loginHTML)
	}
}
