package uikit

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"net/http"
	"strings"

	"browser-platform/v3/internal/buildinfo"
)

//go:embed assets/* templates/*.html
var embeddedFS embed.FS

type assetEntry struct {
	raw         []byte
	etag        string
	hash        string
	contentType string
}

var (
	assets    map[string]assetEntry
	templates *template.Template
)

func init() {
	specs := []struct {
		name        string
		path        string
		contentType string
	}{
		{name: "uikit.css", path: "assets/uikit.css", contentType: "text/css; charset=utf-8"},
		{name: "uikit.js", path: "assets/uikit.js", contentType: "text/javascript; charset=utf-8"},
		{name: "favicon.svg", path: "assets/favicon.svg", contentType: "image/svg+xml"},
	}
	assets = make(map[string]assetEntry, len(specs))
	for _, spec := range specs {
		raw, err := embeddedFS.ReadFile(spec.path)
		if err != nil {
			panic("missing uikit asset: " + spec.path)
		}
		sum := sha256.Sum256(raw)
		hash := hex.EncodeToString(sum[:6])
		assets[spec.name] = assetEntry{
			raw:         raw,
			hash:        hash,
			etag:        `"` + hash + `"`,
			contentType: spec.contentType,
		}
	}
	templates = template.Must(template.New("uikit").Funcs(template.FuncMap{
		"assetURL": AssetURL,
		"icon":     Icon,
	}).ParseFS(embeddedFS, "templates/*.html"))
}

type NavItem struct {
	Key   string
	Label string
	Href  string
	Icon  string
	Badge string
}

type NavGroup struct {
	Title string
	Items []NavItem
}

type StatCard struct {
	Label string
	Value string
	Sub   string
	Icon  string
	Tone  string
}

type Shell struct {
	AppTitle     string
	RoleTitle    string
	FooterText   string
	Version      string
	Palette      string
	Theme        string
	ActiveNav    string
	PageTitle    string
	Description  string
	Notice       string
	NoticeTone   string
	CSRF         string
	RefreshURL   string
	ThemePostURL string
	UserName     string
	UserRole     string
	UserInitials string
	Groups       []NavGroup
	Stats        []StatCard
	HeaderHTML   template.HTML
	BodyHTML     template.HTML
}

type LoginView struct {
	AppTitle          string
	RoleTitle         string
	PageTitle         string
	Subtitle          string
	ActionURL         string
	Next              string
	ShowUsername      bool
	AccountLabel      string
	DefaultUser       string
	InputLabel        string
	InputPlaceholder  string
	InputType         string
	InputAutocomplete string
	ButtonLabel       string
	Error             string
	Palette           string
	Theme             string
	Version           string
}

type HandoffView struct {
	Title        string
	Subtitle     string
	ButtonLabel  string
	Label        string
	BrowserID    string
	NodeLabel    string
	ModeBadge    string
	SessionMode  string
	ActionURL    string
	HiddenFields map[string]string
	Nonce        string
	Palette      string
	Theme        string
}

func NormalizePalette(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "claude", "emerald", "twilight", "ocean":
		return strings.ToLower(strings.TrimSpace(value))
	}
	return "ocean"
}

func NormalizeTheme(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "dark") {
		return "dark"
	}
	return "light"
}

func ToggleTheme(current string) string {
	if NormalizeTheme(current) == "dark" {
		return "light"
	}
	return "dark"
}

func AssetURL(name string) string {
	entry, ok := assets[name]
	if !ok {
		return "/assets/" + name
	}
	return "/assets/" + name + "?v=" + entry.hash
}

func ServeAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	if r.URL.Path == "/favicon.ico" {
		name = "favicon.svg"
	}
	entry, ok := assets[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", entry.etag)
	cacheControl := "public, max-age=3600"
	if r.URL.Query().Get("v") == entry.hash {
		cacheControl = "public, max-age=31536000, immutable"
	}
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("Content-Type", entry.contentType)
	if r.Header.Get("If-None-Match") == entry.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(entry.raw)
}

func RenderShell(w http.ResponseWriter, status int, shell Shell) error {
	if shell.AppTitle == "" {
		shell.AppTitle = "Browser Platform"
	}
	if shell.Version == "" {
		shell.Version = buildinfo.Short()
	}
	shell.Palette = NormalizePalette(shell.Palette)
	shell.Theme = NormalizeTheme(shell.Theme)
	if shell.UserName == "" {
		shell.UserName = "admin"
	}
	if shell.UserInitials == "" {
		shell.UserInitials = "AD"
	}
	return executeHTML(w, status, "shell", shell)
}

func RenderLogin(w http.ResponseWriter, status int, view LoginView) error {
	if view.AppTitle == "" {
		view.AppTitle = "Browser Platform"
	}
	if view.Version == "" {
		view.Version = buildinfo.Short()
	}
	if view.ActionURL == "" {
		view.ActionURL = "/login"
	}
	if view.AccountLabel == "" {
		view.AccountLabel = "管理员账号"
	}
	if view.InputLabel == "" {
		view.InputLabel = "访问密码"
	}
	if view.InputPlaceholder == "" {
		view.InputPlaceholder = "••••••••"
	}
	if view.InputType == "" {
		view.InputType = "password"
	}
	if view.InputAutocomplete == "" {
		view.InputAutocomplete = "current-password"
	}
	if view.ButtonLabel == "" {
		view.ButtonLabel = "登录"
	}
	view.Palette = NormalizePalette(view.Palette)
	view.Theme = NormalizeTheme(view.Theme)
	return executeHTML(w, status, "login", view)
}

func RenderHandoff(w http.ResponseWriter, status int, view HandoffView) error {
	view.Palette = NormalizePalette(view.Palette)
	view.Theme = NormalizeTheme(view.Theme)
	if view.Title == "" {
		view.Title = "正在建立安全看屏会话"
	}
	if view.Subtitle == "" {
		view.Subtitle = "正在验证一次性短期票据并连接实例显示通道…"
	}
	if view.ButtonLabel == "" {
		view.ButtonLabel = "立即进入远程画面"
	}
	w.Header().Set("Cache-Control", "no-store")
	return executeHTML(w, status, "handoff", view)
}

func executeHTML[T Shell | LoginView | HandoffView](w http.ResponseWriter, status int, name string, data T) error {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

func Icon(name string) template.HTML {
	if svg, ok := iconTable[name]; ok {
		return template.HTML(svg)
	}
	return template.HTML(iconTable["browser"])
}

var iconTable = map[string]string{
	"brand":       `<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="8.8" stroke="currentColor" stroke-opacity="0.95" stroke-width="2.1"/><path d="M17.1 6.9L14 14L10 10Z" fill="currentColor"/><path d="M6.9 17.1L10 10L14 14Z" fill="currentColor" fill-opacity="0.58"/><circle cx="12" cy="12" r="1.35" fill="#0369a1"/></svg>`,
	"browser":     `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01"/></svg>`,
	"node":        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="3" width="16" height="7" rx="2"/><rect x="4" y="14" width="16" height="7" rx="2"/><path d="M8 6.5h.01M8 17.5h.01M12 6.5h5M12 17.5h5"/></svg>`,
	"fingerprint": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>`,
	"proxy":       `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M11.5 3a17 17 0 0 0 0 18M12.5 3a17 17 0 0 1 0 18"/></svg>`,
	"migrate":     `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16m-4-4 4 4-4 4M20 17H4m4-4-4 4 4 4"/></svg>`,
	"command":     `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>`,
	"settings":    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
	"token":       `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="m11 12 8-8m-3 0h3v3m-4-1 2 2"/></svg>`,
	"menu":        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>`,
	"search":      `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>`,
	"theme":       `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
	"refresh":     `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>`,
	"logout":      `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
	"play":        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>`,
	"stop":        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>`,
	"shield":      `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
	"external":    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
	"upload":      `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`,
	"download":    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
	"plus":        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
	"edit":        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>`,
	"trash":       `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>`,
	"cloud":       `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>`,
	"sidebar":     `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="9" y1="4" x2="9" y2="20"/></svg>`,
	"eye":         `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`,
	"cpu":         `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>`,
}
