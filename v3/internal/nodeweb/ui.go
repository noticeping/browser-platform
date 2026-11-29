package nodeweb

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/uikit"
)

//go:embed templates/*.html
var pageFS embed.FS

var pageTemplates = template.Must(template.New("nodeweb").Funcs(template.FuncMap{
	"icon": uikit.Icon,
}).ParseFS(pageFS, "templates/*.html"))

type PageMeta struct {
	Palette    string
	Theme      string
	ActiveNav  string
	PageTitle  string
	Subtitle   string
	Notice     string
	NoticeTone string
	CSRF       string
	RefreshURL string
	ModeBadge  string
	Stats      []uikit.StatCard
}

type BrowserRowView struct {
	ID              string
	Name            string
	Engine          string
	EngineLabel     string
	EngineVersion   string
	DisplayDriver   string
	DisplayLabel    string
	RegionName      string
	DisplayModeName string
	OSPersona       string
	ProxySummary    string
	CacheMode       string
	CacheLabel      string
	LeasePolicy     string
	LeaseLabel      string
	RunState        string
	StateLabel      string
	StateTone       string
	Tags            []string
	TagsCSV         string
	Notes           string
	StateSeq        uint64
	OwnerEpoch      uint64
	ConfigRev       uint64
	Fenced          bool
	NeedsPassphrase bool
}

type PresetOption struct {
	ID      string
	Name    string
	Summary string
}

type WorkbenchView struct {
	CSRF            string
	IsolationLabel  string
	Browsers        []BrowserRowView
	AllTags         []string
	Regions         []fptemplates.RegionTemplate
	Displays        []fptemplates.DisplayTemplate
	CustomTemplates []PresetOption
	LocalProxies    []PresetOption
}

type CapsuleRowView struct {
	StateSeq     uint64
	FileName     string
	SHA256Short  string
	SizeText     string
	CreatedText  string
	CenterSynced bool
	S3Synced     bool
}

type BrowserDetailView struct {
	CSRF              string
	Browser           BrowserRowView
	Timezone          string
	Languages         string
	Resolution        string
	HardwareSummary   string
	ActiveRoundID     string
	ActiveAccountKey  string
	SupportsWebStream bool
	SupportsScaling   bool
	ScalingPercent    int
	ScalingRevision   uint64
	Regions           []fptemplates.RegionTemplate
	Displays          []fptemplates.DisplayTemplate
	LocalProxies      []PresetOption
	Capsules          []CapsuleRowView
}

type LocalTemplateRow struct {
	ID          string
	Name        string
	Summary     string
	UpdatedText string
}

type LocalProxyRow struct {
	ID          string
	Name        string
	Server      string
	Username    string
	UpdatedText string
}

type PresetsView struct {
	CSRF      string
	Regions   []fptemplates.RegionTemplate
	Displays  []fptemplates.DisplayTemplate
	Templates []LocalTemplateRow
	Proxies   []LocalProxyRow
}

type EngineRow struct {
	Engine        string
	Version       string
	GOOS          string
	GOARCH        string
	InstallDir    string
	InstalledText string
}

type EnginesBackupView struct {
	CSRF           string
	HostGOOS       string
	HostGOARCH     string
	BackupKind     string
	LocalBackupDir string
	S3Endpoint     string
	S3Region       string
	S3Bucket       string
	S3Prefix       string
	S3AccessKey    string
	S3HasSecret    bool
	Enrolled       bool
	CenterURL      string
	NodeID         string
	EnrollHint     string
	Engines        []EngineRow
}

type TokenRow struct {
	TokenHash      string
	TokenHashShort string
	ScopesText     string
	StatusText     string
	StatusTone     string
	Revoked        bool
}

type SettingsView struct {
	CSRF        string
	Palette     string
	Theme       string
	MintedToken string
	MCPEndpoint string
	MCPSnippet  string
	Browsers    []PresetOption
	Tokens      []TokenRow
}

func NodeNavGroups(modeBadge string) []uikit.NavGroup {
	return []uikit.NavGroup{
		{
			Title: "节点工作空间",
			Items: []uikit.NavItem{
				{Key: "browsers", Label: "浏览器工作台", Href: "/", Icon: "browser"},
				{Key: "presets", Label: "本地模板与代理", Href: "/presets", Icon: "fingerprint"},
			},
		},
		{
			Title: "运行底座与自动化",
			Items: []uikit.NavItem{
				{Key: "engines", Label: "引擎与云备份", Href: "/engines", Icon: "cloud", Badge: modeBadge},
				{Key: "settings", Label: "MCP 令牌与外观", Href: "/settings", Icon: "token"},
			},
		},
	}
}

func RenderWorkbenchPage(w http.ResponseWriter, status int, meta PageMeta, view WorkbenchView) error {
	header, err := renderFragment("workbench-header", view)
	if err != nil {
		return err
	}
	body, err := renderFragment("workbench-body", view)
	if err != nil {
		return err
	}
	return renderNodeShell(w, status, meta, header, body)
}

func RenderBrowserDetailPage(w http.ResponseWriter, status int, meta PageMeta, view BrowserDetailView) error {
	header, err := renderFragment("browser-detail-header", view)
	if err != nil {
		return err
	}
	body, err := renderFragment("browser-detail-body", view)
	if err != nil {
		return err
	}
	return renderNodeShell(w, status, meta, header, body)
}

func RenderPresetsPage(w http.ResponseWriter, status int, meta PageMeta, view PresetsView) error {
	body, err := renderFragment("presets-body", view)
	if err != nil {
		return err
	}
	return renderNodeShell(w, status, meta, "", body)
}

func RenderEnginesPage(w http.ResponseWriter, status int, meta PageMeta, view EnginesBackupView) error {
	body, err := renderFragment("engines-body", view)
	if err != nil {
		return err
	}
	return renderNodeShell(w, status, meta, "", body)
}

func RenderSettingsPage(w http.ResponseWriter, status int, meta PageMeta, view SettingsView) error {
	body, err := renderFragment("settings-body", view)
	if err != nil {
		return err
	}
	return renderNodeShell(w, status, meta, "", body)
}

func renderNodeShell(w http.ResponseWriter, status int, meta PageMeta, header, body template.HTML) error {
	return uikit.RenderShell(w, status, uikit.Shell{
		AppTitle:     "Browser Platform",
		RoleTitle:    "自治节点工作台",
		FooterText:   "Browser Platform · 独立自治浏览器节点 (bp-node)",
		Version:      "v3.0",
		Palette:      meta.Palette,
		Theme:        meta.Theme,
		ActiveNav:    meta.ActiveNav,
		PageTitle:    meta.PageTitle,
		Description:  meta.Subtitle,
		Notice:       meta.Notice,
		NoticeTone:   meta.NoticeTone,
		CSRF:         meta.CSRF,
		RefreshURL:   meta.RefreshURL,
		ThemePostURL: "/settings/appearance",
		UserName:     "node-admin",
		UserRole:     "本地节点管理员",
		UserInitials: "ND",
		Groups:       NodeNavGroups(meta.ModeBadge),
		Stats:        meta.Stats,
		HeaderHTML:   header,
		BodyHTML:     body,
	})
}

func renderFragment[T WorkbenchView | BrowserDetailView | PresetsView | EnginesBackupView | SettingsView](name string, data T) (template.HTML, error) {
	var buf bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		return "", err
	}
	return template.HTML(buf.String()), nil
}
