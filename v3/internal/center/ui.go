package center

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"

	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/selfupdate"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/uikit"
)

//go:embed templates/*.html
var centerPageFS embed.FS

var centerTemplates = template.Must(template.New("center").Funcs(template.FuncMap{
	"icon": uikit.Icon,
}).ParseFS(centerPageFS, "templates/*.html"))

type PageMeta struct {
	Palette       string
	Theme         string
	ActiveNav     string
	PageTitle     string
	Subtitle      string
	Notice        string
	NoticeTone    string
	CSRF          string
	RefreshURL    string
	ConflictBadge string
	Stats         []uikit.StatCard
}

type BrowserSummaryRow struct {
	ID                     string
	Name                   string
	OwnerNodeID            string
	OwnerNodeName          string
	NodeOnline             bool
	NodeFreshness          string
	Engine                 string
	EngineLabel            string
	EngineVersion          string
	DisplayDriver          string
	DisplayLabel           string
	RegionID               string
	RegionName             string
	OSPersona              string
	OSLabel                string
	DisplayID              string
	DisplayModeName        string
	Resolution             string
	FingerprintText        string
	ProxySummary           string
	ProxyName              string
	ProxyRouteSummary      string
	ProxyJumpActive        bool
	ProxyJumpNodeName      string
	ProxyJumpDetail        string
	CacheMode              string
	CacheLabel             string
	LeasePolicy            string
	LeaseLabel             string
	OwnerEpoch             uint64
	LatestStateSeq         uint64
	ConfigRev              uint64
	RunState               string
	IsRunning              bool
	StateLabel             string
	StateTone              string
	FilterState            string
	HasDirectOrigin        bool
	PreferDirect           bool
	DirectOrigin           string
	OpenModeLabel          string
	Tags                   []string
	TagsCSV                string
	Notes                  string
	HasConflict            bool
	Fenced                 bool
	SessionMode            string
	SessionModeLabel       string
	StartURL               string
	IdleMode               string
	IdleMinutes            int
	IdleSummary            string
	CacheLimitMode         string
	CacheLimitMiB          int
	CacheLimitSummary      string
	EffectiveCacheLimitMiB int
	EffectiveCacheBurstMiB int
	DiskWarnMode           string
	DiskWarnMiB            int
	DiskWarnSummary        string
	AccountPoolFolder      string
	Accounts               []noderuntime.BrowserAccount
	AccountPreview         []noderuntime.BrowserAccount
	ExtraAccountsCount     int
	ProfileDiskMiB         uint64
	DiskWarn               bool
	DiskWarnThresholdMiB   int
	ProcessMemMiB          uint64
	ActiveRound            bool
	PinnedSnapshotsCount   int
	Collab                 noderuntime.CollabState
	NodeGOOS               string
	NodeGOARCH             string
	OSPersonaMismatch      string
	DisableControlPort     bool
}

type DirectBrowserControlView struct {
	CSRF    string
	Browser BrowserSummaryRow
	Node    NodeSummaryRow
	Collab  noderuntime.CollabState
	Round   noderuntime.RoundStatus
}

type NodeEnginePill struct {
	Engine          string
	Version         string
	UpstreamVersion string `json:"upstream_version,omitempty"`
	UpdateRelation  string `json:"update_relation,omitempty"`
}

type NodeDockerImageView struct {
	Role        string
	RoleLabel   string
	Image       string
	Present     bool
	Version     string
	Revision    string
	Syncing     bool
	SyncError   string
	StatusLabel string
	Tone        string
	Outdated    bool
}

type NodeSummaryRow struct {
	ID                        string
	Name                      string
	HeartbeatIntervalSeconds  int
	EffectiveHeartbeatSeconds int
	GlobalHeartbeatSeconds    int
	TierLabel                 string
	TierTone                  string
	GOOS                      string
	GOARCH                    string
	NodeVersion               string
	NodeCommit                string
	DeployMode                string
	DeployModeLabel           string
	BinDir                    string
	SelfUpdateSupported       bool
	SelfUpdateReason          string
	UpdateAvailable           bool
	ManualUpgradeCmd          string
	RemoteIP                  string
	TunnelOnline              bool
	CertSerial                string
	CertSerialShort           string
	PendingCertSerial         string
	CertStatusText            string
	CertStatusTone            string
	CertNotAfterText          string
	CertWarning               bool
	FreshnessText             string
	FreshnessTone             string
	ContactDetails            string
	DirectOrigin              string
	PreferDirect              bool
	AllowProxyJump            bool
	ProxyJumpReady            bool
	DirectMode                string
	DNSLabel                  string
	DefaultDNSLabel           string
	ManagedFQDN               string
	PublicIPv4                string
	PublicIPv6                string
	ResolvedIPv4              string
	ResolvedIPv6              string
	TLSPort                   int
	TLSListenAddr             string
	TLSCertHost               string
	TLSCertState              string
	TLSCertNotAfterText       string
	TLSCertError              string
	ViewModeLabel             string
	BrowserCount              int
	ActiveBrowsers            int
	MaxEphemeralSessions      int
	ActiveEphemeralSessions   int
	InstalledEngines          []NodeEnginePill
	DockerImages              []NodeDockerImageView
	DockerImagesOutdated      bool
	DockerImagesSyncing       bool
	DockerImagesSyncError     string
	DisplayDrivers            []string
	CapabilitiesMetaJSON      string
	MemText                   string
	MemPct                    int
	MemTone                   string
	DiskText                  string
	DiskPct                   int
	DiskTone                  string
}

type PresetChoice struct {
	ID      string
	Name    string
	Summary string
}

type ClonePrefill struct {
	Active        bool
	SourceName    string
	Name          string
	OwnerNodeID   string
	Engine        string
	OSPersona     string
	DisplayDriver string
	RegionID      string
	DisplayID     string
	CacheMode     string
	LeasePolicy   string
	SessionMode        string
	StartURL           string
	DisableControlPort bool
	TagsCSV            string
	Notes              string
}

type DirectoryView struct {
	CSRF            string
	HasTransitional bool
	Browsers        []BrowserSummaryRow
	ActiveSessions  []ActiveSessionRow
	Nodes           []NodeSummaryRow
	AllTags         []string
	Regions         []fptemplates.RegionTemplate
	Displays        []fptemplates.DisplayTemplate
	GlobalTemplates []PresetChoice
	GlobalProxies   []PresetChoice
	Defaults        noderuntime.BrowserDefaults
	Clone           ClonePrefill
}

type ConflictItemView struct {
	BaseRev      uint64
	NewRev       uint64
	OpID         string
	SnapshotJSON string
}

type SnapshotRowView struct {
	StateSeq    uint64
	Note        string
	SizeText    string
	CreatedText string
}

type DisplayDriverOption struct {
	Value     string
	Label     string
	Supported bool
	Selected  bool
}

type CenterBrowserDetailView struct {
	CSRF                     string
	Browser                  BrowserSummaryRow
	CenterVaultDir           string
	LatestCapsuleFile        string
	Timezone                 string
	CapsuleTimeText          string
	CapsuleSHA256            string
	LeaseDeadlineText        string
	CurrentSnapshotJSON      string
	Conflicts                []ConflictItemView
	Regions                  []fptemplates.RegionTemplate
	Displays                 []fptemplates.DisplayTemplate
	GlobalProxies            []PresetChoice
	TargetNodes              []NodeSummaryRow
	AllTags                  []string
	Defaults                 noderuntime.BrowserDefaults
	Snapshots                []SnapshotRowView
	Round                    noderuntime.RoundStatus
	CredBroker               CredBrokerStatus
	BrokerItems              []CredBrokerItem
	Collab                   noderuntime.CollabState
	Fingerprint              noderuntime.FingerprintConfig
	FP5                      *noderuntime.FP5Report
	FP5ObservedText          string
	LanguagesCSV             string
	DisplayDriverOptions     []DisplayDriverOption
	CurrentDriverUnsupported bool
	OwnerDriversKnown        bool
}

type FingerprintHealthPageView struct {
	CSRF   string
	Report FingerprintHealthReport
}

type NodesPageView struct {
	CSRF            string
	HasCertAlert    bool
	HasRotatingCert bool
	CenterCertAlert bool
	CenterVersion   string
	LatestRelease   selfupdate.ReleaseInfo
	OutdatedCount   int
	NodeDNS         NodeDNSConfig
	DNSListenAddr   string
	Nodes           []NodeSummaryRow
}

type NodeEngineRowView struct {
	Engine        string
	Version       string
	GOOS          string
	GOARCH        string
	InstallDir    string
	InstalledText string
}

type NodeEnginesPageView struct {
	CSRF              string
	Node              NodeSummaryRow
	Online            bool
	LoadError         string
	GOOS              string
	GOARCH            string
	EngineRoot        string
	Engines           []NodeEngineRowView
	Catalog           []engines.CatalogEntry
	InstallJobs       map[string]engines.InstallProgress
	HasActiveInstall  bool
	HasCachedUpdates  bool
	InstalledVersions map[string]string
}

type CommandLogRowView struct {
	ID          int64
	TimeText    string
	Actor       string
	Action      string
	ActionLabel string
	NodeID      string
	NodeName    string
	BrowserID   string
	BrowserName string
	State       string
	StateTone   string
	ResultCode  string
}

type CommandsPageView struct {
	CSRF         string
	Rows         []CommandLogRowView
	NextBeforeID int64
}

type NodeEnrollView struct {
	CSRF              string
	CenterOrigin      string
	MintedEnrollToken string
	ManagedDNSEnabled bool
	ManagedDNSZone    string
	DefaultTLSPort    int
	PackageSizesJSON  string
}

type GlobalTemplateRowView struct {
	ID          string
	Name        string
	RegionName  string
	DisplayName string
	OSPersona   string
	UpdatedText string
}

type RegionRowView struct {
	ID           string
	Name         string
	Timezone     string
	LanguagesCSV string
	IsCustom     bool
}

type DisplayRowView struct {
	ID       string
	Name     string
	Mode     string
	Width    int
	Height   int
	DPR      string
	IsCustom bool
}

type FingerprintsPageView struct {
	CSRF        string
	Templates   []GlobalTemplateRowView
	RegionRows  []RegionRowView
	DisplayRows []DisplayRowView
	Regions     []fptemplates.RegionTemplate
	Displays    []fptemplates.DisplayTemplate
}

type ProxyNodeProbeView struct {
	NodeID          string
	NodeName        string
	OK              bool
	DialMs          int64
	LatencyMs       int64
	Tone            string
	SelectedName    string
	RouteReason     string
	RouteSummary    string
	DetailTitle     string
	ExitIP          string
	DetectedCountry string
	CountryMismatch bool
	TimeText        string
	Error           string
}

type ProxyJumpOverrideView struct {
	FromNodeID   string
	FromNodeName string
	JumpNodeID   string
	JumpNodeName string
	JumpEnabled  bool
	JumpReady    bool
}

type GlobalProxyRowView struct {
	ID                  string
	Name                string
	Protocol            string
	ProtocolLabel       string
	Auth                string
	AuthLabel           string
	Host                string
	Port                int
	Server              string
	Username            string
	HasPassword         bool
	ExitIPMode          string
	ExitIPModeLabel     string
	ExitCountry         string
	UsernameSuffixMode  string
	IsStickyResin       bool
	CAPEM               string
	State               string
	IsActive            bool
	RouteMode           string
	RouteModeLabel      string
	AlternateEndpoints  []ProxyEndpoint
	JumpOverrides       []ProxyJumpOverrideView
	UpdatedText         string
	HasProbe            bool
	ProbeOK             bool
	ProbeDialMs         int64
	ProbeLatencyMs      int64
	ProbeExitIP         string
	ProbeCountry        string
	ProbeMismatch       bool
	ProbeNodeName       string
	ProbeTimeText       string
	ProbeError          string
	NodeProbes          []ProxyNodeProbeView
	ReferencingBrowsers []PresetChoice
}

type ProxiesPageView struct {
	CSRF             string
	Proxies          []GlobalProxyRowView
	Nodes            []NodeSummaryRow
	OnlineNodes      []NodeSummaryRow
	JumpNodes        []NodeSummaryRow
	AllOnlineNodesID string
	GeoIPEnabled     bool
	GeoIPSource      string
	GeoIPDefault     string
	CountryOptions   []PresetChoice
}

type TokenBrowserCheck struct {
	ID      string
	Name    string
	Checked bool
}

type TokenSummaryRow struct {
	Kind                    string
	ID                      string
	ShortID                 string
	Label                   string
	SourceLabel             string
	SecretPlain             string
	ScopeMode               string
	ScopeBrowserID          string
	ScopeBrowserChecks      []TokenBrowserCheck
	ScopeTagsCSV            string
	ScopeSummary            string
	ScopeChips              []string
	AllowCredentialFill     bool
	AllowAutomationSessions bool
	MaxAutomationSessions   int
	ExpiresDate             string
	ExpiresText             string
	LastUsedText            string
	CreatedText             string
	StatusText              string
	StatusTone              string
	Revoked                 bool
	Active                  bool
}

type TokensPageView struct {
	CSRF              string
	MintedToken       string
	MCPEndpoint       string
	OAuthDiscoveryURL string
	MCPSnippet        string
	Browsers          []PresetChoice
	AllTags           []string
	Tokens            []TokenSummaryRow
}

type MCPAuditRowView struct {
	ID          int64
	TimeText    string
	TokenID     string
	TokenLabel  string
	BrowserID   string
	BrowserName string
	Tool        string
	ArgsSummary string
	DurationMs  int64
	RemoteIP    string
	OK          bool
	ErrorCode   string
	Summary     string
}

type MCPAuditPageView struct {
	CSRF            string
	Summary         MCPAuditSummary
	SuccessRateText string
	Filter          sqlstore.MCPAuditFilter
	Total           int
	Page            int
	TotalPages      int
	FirstURL        string
	PrevURL         string
	NextURL         string
	LastURL         string
	Browsers        []PresetChoice
	Tokens          []PresetChoice
	Rows            []MCPAuditRowView
}

type SessionAuditSummary struct {
	Total       int
	Succeeded   int
	Failed      int
	Running     int
	Finished    int
	SuccessRate float64
	AvgDuration string
	TopEngines  []MCPAuditCount
	TopErrors   []MCPAuditCount
}

type SessionAuditRowView struct {
	ID           int64
	SessionID    string
	TimeText     string
	TokenID      string
	TokenLabel   string
	NodeID       string
	NodeName     string
	Engine       string
	Protocol     string
	DisplayMode  string
	Label        string
	DurationText string
	RemoteIP     string
	OK           bool
	Running      bool
	StatusText   string
	StatusTone   string
	ErrorCode    string
	Summary      string
}

type SessionAuditPageView struct {
	CSRF            string
	Summary         SessionAuditSummary
	SuccessRateText string
	Filter          sqlstore.SessionAuditFilter
	Total           int
	Page            int
	TotalPages      int
	FirstURL        string
	PrevURL         string
	NextURL         string
	LastURL         string
	Nodes           []PresetChoice
	Tokens          []PresetChoice
	Rows            []SessionAuditRowView
}

type OAuthAuthorizePageView struct {
	CSRF        string
	ClientName  string
	ClientID    string
	RedirectURI string
	State       string
	Challenge   string
	Resource    string
	ScopeJSON   string
	Browsers    []PresetChoice
	AllTags     []string
}

type MigrationRowView struct {
	ID           string
	BrowserID    string
	BrowserName  string
	SourceNodeID string
	TargetNodeID string
	Stage        string
	StageLabel   string
	StageTone    string
	NewEpoch     uint64
	StateSeq     uint64
	UpdatedText  string
}

type MigrationsPageView struct {
	CSRF       string
	Migrations []MigrationRowView
}

type SecurityAuditRowView struct {
	TimeText    string
	EventLabel  string
	Actor       string
	MethodLabel string
	RemoteIP    string
	UserAgent   string
	OK          bool
	Reason      string
}

type ReleaseNoteLine struct {
	Kind  string
	Text  string
	Cells []string
}

type CenterSettingsView struct {
	CSRF                      string
	SystemCaps                selfupdate.Capabilities
	SystemUpgrade             selfupdate.UpgradeStatus
	LatestRelease             selfupdate.ReleaseInfo
	LatestReleaseNotes        []ReleaseNoteLine
	LatestReleaseSizeRows     []ReleaseNoteLine
	AllReleasesURL            string
	CenterUpdateAvailable     bool
	CenterManualUpgradeCmd    string
	Palette                   string
	Theme                     string
	SessionMinutes            int
	AutomationSessionsEnabled bool
	ActiveAutomationSessions  int
	TOTP                      TOTPStatus
	TOTPEnabledText           string
	TOTPPending               bool
	TOTPPendingSecret         string
	TOTPPendingFormatted      string
	TOTPQRSVG                 template.HTML
	RecoveryCodes             []string
	RecoveryCodesJoined       string
	CenterCerts               CenterCertsView
	CenterCertNotAfterText    string
	CenterCertTone            string
	CenterCertText            string
	AuditFilter               string
	AuditLoginOK24h           int
	AuditDenied24h            int
	AuditTotal                int
	AuditPage                 int
	AuditTotalPages           int
	AuditPrevPage             int
	AuditNextPage             int
	AuditRows                 []SecurityAuditRowView
	Backup                    CenterBackupConfig
	BrowserCapsuleBackup      BrowserCapsuleBackupConfig
	CenterVaultDir            string
	VaultBackups              []VaultBrowserBackup
	RemoteBackups             []RemoteBrowserBackup
	RemoteBackupScanned       bool
	RemoteBackupScanError     string
	CenterStateBackup         CenterStateBackupConfig
	HasRecoveryPassphrase     bool
	CenterStateLastTimeText   string
	CenterStateLastSizeText   string
	CenterRestoreCmd          string
	Nodes                     []NodeSummaryRow
	NodeDNS                   NodeDNSConfig
	DNSListenAddr             string
	NodeDNSRecords            []NodeDNSRecordView
	BrowserDefaults           noderuntime.BrowserDefaults
	CredBroker                CredBrokerStatus
	CredBrokerItems           []CredBrokerItem
	CredBrokerAudits          []CredBrokerAudit
	CredAuditShowSync         bool
	CredAuditTotal            int
	CredAuditPage             int
	CredAuditTotalPages       int
	CredAuditPrevPage         int
	CredAuditNextPage         int
}

type NodeDNSRecordView struct {
	NodeName            string
	FQDN                string
	IPv4                string
	IPv6                string
	Mode                string
	TLSCertState        string
	TLSCertNotAfterText string
	TLSCertError        string
}

func CenterNavGroups(conflictBadge string) []uikit.NavGroup {
	return []uikit.NavGroup{
		{
			Title: "工作空间",
			Items: []uikit.NavItem{
				{Key: "browsers", Label: "浏览器管理", Href: "/", Icon: "browser", Badge: conflictBadge},
				{Key: "nodes", Label: "节点管理", Href: "/nodes", Icon: "node"},
			},
		},
		{
			Title: "配置与安全",
			Items: []uikit.NavItem{
				{Key: "fingerprints", Label: "指纹模板", Href: "/fingerprints", Icon: "fingerprint"},
				{Key: "fp_health", Label: "指纹健康总览", Href: "/fingerprints/health", Icon: "shield"},
				{Key: "proxies", Label: "网络代理", Href: "/proxies", Icon: "proxy"},
				{Key: "tokens", Label: "令牌管理", Href: "/tokens", Icon: "token"},
				{Key: "audit_mcp", Label: "MCP 调用审计", Href: "/audit/mcp", Icon: "eye"},
				{Key: "audit_sessions", Label: "临时会话审计", Href: "/audit/sessions", Icon: "command"},
			},
		},
		{
			Title: "运维与管理",
			Items: []uikit.NavItem{
				{Key: "migrations", Label: "环境迁移", Href: "/migrations", Icon: "migrate"},
				{Key: "commands", Label: "操作记录", Href: "/commands", Icon: "command"},
				{Key: "settings", Label: "管理员设置", Href: "/settings", Icon: "settings"},
			},
		},
	}
}

func RenderDirectoryPage(w http.ResponseWriter, status int, meta PageMeta, view DirectoryView) error {
	header, err := renderCenterFragment("directory-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("directory-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderCenterBrowserPage(w http.ResponseWriter, status int, meta PageMeta, view CenterBrowserDetailView) error {
	header, err := renderCenterFragment("center-browser-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("center-browser-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderNodesPage(w http.ResponseWriter, status int, meta PageMeta, view NodesPageView) error {
	header, err := renderCenterFragment("nodes-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("nodes-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderNodeEnginesPage(w http.ResponseWriter, status int, meta PageMeta, view NodeEnginesPageView) error {
	header, err := renderCenterFragment("node-engines-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("node-engines-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderCommandsPage(w http.ResponseWriter, status int, meta PageMeta, view CommandsPageView) error {
	body, err := renderCenterFragment("commands-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, "", body)
}

func RenderNodeEnrollPage(w http.ResponseWriter, status int, meta PageMeta, view NodeEnrollView) error {
	header, err := renderCenterFragment("node-enroll-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("node-enroll-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderFingerprintsPage(w http.ResponseWriter, status int, meta PageMeta, view FingerprintsPageView) error {
	header, err := renderCenterFragment("fingerprints-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("fingerprints-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderFingerprintHealthPage(w http.ResponseWriter, status int, meta PageMeta, view FingerprintHealthPageView) error {
	header, err := renderCenterFragment("fp-health-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("fp-health-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderProxiesPage(w http.ResponseWriter, status int, meta PageMeta, view ProxiesPageView) error {
	header, err := renderCenterFragment("proxies-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("proxies-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderTokensPage(w http.ResponseWriter, status int, meta PageMeta, view TokensPageView) error {
	header, err := renderCenterFragment("tokens-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("tokens-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderMCPAuditPage(w http.ResponseWriter, status int, meta PageMeta, view MCPAuditPageView) error {
	header, err := renderCenterFragment("mcp-audit-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("mcp-audit-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderSessionAuditPage(w http.ResponseWriter, status int, meta PageMeta, view SessionAuditPageView) error {
	header, err := renderCenterFragment("session-audit-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("session-audit-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func RenderOAuthAuthorizePage(w http.ResponseWriter, status int, meta PageMeta, view OAuthAuthorizePageView) error {
	body, err := renderCenterFragment("oauth-authorize-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, "", body)
}

func RenderMigrationsPage(w http.ResponseWriter, status int, meta PageMeta, view MigrationsPageView) error {
	body, err := renderCenterFragment("migrations-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, "", body)
}

func RenderCenterSettingsPage(w http.ResponseWriter, status int, meta PageMeta, view CenterSettingsView) error {
	body, err := renderCenterFragment("center-settings-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, "", body)
}

func RenderDirectBrowserControlPage(w http.ResponseWriter, status int, meta PageMeta, view DirectBrowserControlView) error {
	header, err := renderCenterFragment("direct-browser-view-header", view)
	if err != nil {
		return err
	}
	body, err := renderCenterFragment("direct-browser-view-body", view)
	if err != nil {
		return err
	}
	return renderCenterShell(w, status, meta, header, body)
}

func renderCenterShell(w http.ResponseWriter, status int, meta PageMeta, header, body template.HTML) error {
	return uikit.RenderShell(w, status, uikit.Shell{
		AppTitle:     "管理中心",
		RoleTitle:    "多节点管理中心",
		FooterText:   "多节点统一管理与灾备协调中心 (bp-center)",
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
		UserName:     "admin",
		UserRole:     "中心管理员",
		UserInitials: "AD",
		Groups:       CenterNavGroups(meta.ConflictBadge),
		Stats:        meta.Stats,
		HeaderHTML:   header,
		BodyHTML:     body,
	})
}

func renderCenterFragment[T DirectoryView | CenterBrowserDetailView | DirectBrowserControlView | NodesPageView | NodeEnginesPageView | NodeEnrollView | FingerprintsPageView | FingerprintHealthPageView | ProxiesPageView | TokensPageView | MCPAuditPageView | SessionAuditPageView | OAuthAuthorizePageView | MigrationsPageView | CommandsPageView | CenterSettingsView](name string, data T) (template.HTML, error) {
	var buf bytes.Buffer
	if err := centerTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		return "", err
	}
	return template.HTML(buf.String()), nil
}
