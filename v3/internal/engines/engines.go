package engines

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/fptemplates"
)

type ArtifactKey struct {
	Engine  string
	Version string
	GOOS    string
	GOARCH  string
}

type GracefulStopKind string

const (
	GracefulStopX11WMDelete   GracefulStopKind = "x11_wm_delete"
	GracefulStopProcessSignal GracefulStopKind = "process_signal"
)

type LaunchSpec struct {
	ExecutableRel       string
	Args                []string
	Env                 map[string]string
	GracefulStop        GracefulStopKind
	ControlProtocol     string
	ControlEndpointFile string
}

type Plugin interface {
	Name() string
	BuildLaunchSpec(input LaunchInput) (LaunchSpec, error)
}

type LaunchInput struct {
	Seed            uint64
	Persona         fptemplates.Persona
	Region          fptemplates.RegionTemplate
	Display         fptemplates.DisplayTemplate
	OSPersona       string
	TargetOS        string
	ProxyAddr       string
	UserDataDir     string
	FrozenConfig    []byte
	StartURL        string
	CacheLimitMiB   int
	Headless        bool
	ControlProtocol string
}

type ChromixPlugin struct{}

type CamoufoxPlugin struct{}

type camoufoxMaskConfig struct {
	NavigatorUserAgent           string  `json:"navigator.userAgent"`
	NavigatorAppVersion          string  `json:"navigator.appVersion"`
	NavigatorOSCPU               string  `json:"navigator.oscpu"`
	NavigatorLanguage            string  `json:"navigator.language"`
	NavigatorPlatform            string  `json:"navigator.platform"`
	NavigatorHardwareConcurrency uint32  `json:"navigator.hardwareConcurrency"`
	HeaderUserAgent              string  `json:"headers.User-Agent"`
	HeaderAcceptLanguage         string  `json:"headers.Accept-Language"`
	Timezone                     string  `json:"timezone"`
	LocaleLanguage               string  `json:"locale:language"`
	LocaleRegion                 string  `json:"locale:region,omitempty"`
	ScreenWidth                  int     `json:"screen.width,omitempty"`
	ScreenHeight                 int     `json:"screen.height,omitempty"`
	ScreenAvailWidth             int     `json:"screen.availWidth,omitempty"`
	ScreenAvailHeight            int     `json:"screen.availHeight,omitempty"`
	WindowOuterWidth             int     `json:"window.outerWidth,omitempty"`
	WindowOuterHeight            int     `json:"window.outerHeight,omitempty"`
	WindowInnerWidth             int     `json:"window.innerWidth,omitempty"`
	WindowInnerHeight            int     `json:"window.innerHeight,omitempty"`
	WindowDevicePixelRatio       float64 `json:"window.devicePixelRatio,omitempty"`
}

type camoufoxPrefs struct {
	ProxyType             int    `json:"network.proxy.type"`
	ProxySOCKS            string `json:"network.proxy.socks"`
	ProxySOCKSPort        int    `json:"network.proxy.socks_port"`
	ProxySOCKSVer         int    `json:"network.proxy.socks_version"`
	ProxyRemoteDNS        bool   `json:"network.proxy.socks_remote_dns"`
	TRRMode               int    `json:"network.trr.mode"`
	LocaleRequested       string `json:"intl.locale.requested"`
	UseOSLocales          bool   `json:"intl.regional_prefs.use_os_locales"`
	SystemDarkTheme       int    `json:"ui.systemUsesDarkTheme"`
	DiskCacheCapacity     int    `json:"browser.cache.disk.capacity,omitempty"`
	RemoteActiveProtocols int    `json:"remote.active-protocols,omitempty"`
}

type camoufoxFrozenOverrides struct {
	NavigatorLanguage string `json:"navigator.language"`
	Timezone          string `json:"timezone"`
}

func (ChromixPlugin) Name() string { return "chromix" }

func (ChromixPlugin) BuildLaunchSpec(input LaunchInput) (LaunchSpec, error) {
	targetOS := input.TargetOS
	if targetOS == "" {
		targetOS = "linux"
	}
	if targetOS != "linux" && targetOS != "darwin" && targetOS != "windows" {
		return LaunchSpec{}, fmt.Errorf("unsupported target OS %q", targetOS)
	}
	if input.ControlProtocol != "" && input.ControlProtocol != "cdp" {
		return LaunchSpec{}, fmt.Errorf("unsupported control protocol %q", input.ControlProtocol)
	}
	if input.Seed == 0 || input.UserDataDir == "" {
		return LaunchSpec{}, errors.New("chromix requires a seed and user data directory")
	}
	if err := validateRegion(input.Region); err != nil {
		return LaunchSpec{}, err
	}
	if err := validateDisplay(input.Display); err != nil {
		return LaunchSpec{}, err
	}
	proxyHost, proxyPort, err := net.SplitHostPort(input.ProxyAddr)
	if err != nil || proxyHost == "" {
		return LaunchSpec{}, errors.New("invalid SOCKS5 proxy address")
	}
	port, err := strconv.Atoi(proxyPort)
	if err != nil || port < 1 || port > 65535 {
		return LaunchSpec{}, errors.New("invalid SOCKS5 proxy port")
	}
	persona := input.Persona
	if persona.CanvasSeed == 0 {
		persona.CanvasSeed = seedFrom(input.Seed, "canvas")
	}
	if persona.AudioSeed == 0 {
		persona.AudioSeed = seedFrom(input.Seed, "audio")
	}
	if persona.HWConcurrency == 0 {
		hardware := fptemplates.DeriveChromixHardware(input.Seed)
		persona.HWConcurrency, persona.DeviceMemory, persona.StorageQuotaMB = hardware.HWConcurrency, hardware.DeviceMemory, hardware.StorageQuotaMB
	}
	if persona.DeviceMemory == 0 || persona.StorageQuotaMB == 0 {
		return LaunchSpec{}, errors.New("chromix hardware persona is incomplete")
	}
	platform := input.OSPersona
	if platform == "" {
		platform = "linux"
	}
	args := make([]string, 0, 40)
	if targetOS == "linux" {
		args = append(args, "--ozone-platform=x11", "--no-sandbox", "--disable-setuid-sandbox")
	}
	args = append(args,
		"--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-component-update", "--disable-sync", "--disable-breakpad",
		"--password-store=basic", "--use-mock-keychain",
		"--proxy-server=socks5://"+input.ProxyAddr, "--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE "+proxyHost,
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		fmt.Sprintf("--fingerprint=%d", input.Seed),
		fmt.Sprintf("--fingerprint-audio-seed=%d", persona.AudioSeed),
		"--fingerprint-gpu-backend=native",
		"--fingerprint-pixel-noise=seeded",
		"--fingerprint-color-scheme=light",
		fmt.Sprintf("--fingerprint-hardware-concurrency=%d", persona.HWConcurrency),
		fmt.Sprintf("--fingerprint-device-memory=%d", persona.DeviceMemory),
		fmt.Sprintf("--fingerprint-storage-quota=%d", persona.StorageQuotaMB),
		"--fingerprint-platform="+platform,
		"--fingerprint-locale="+input.Region.Languages[0],
		"--fingerprint-timezone="+input.Region.Timezone,
		fmt.Sprintf("--fingerprint-screen-width=%d", input.Display.Width),
		fmt.Sprintf("--fingerprint-screen-height=%d", input.Display.Height),
		"--lang="+input.Region.Languages[0],
		"--accept-lang="+strings.Join(input.Region.Languages, ","),
		"--uxr-languages="+strings.Join(input.Region.Languages, ","),
		"--deny-permission-prompts",
	)
	gracefulStop := GracefulStopProcessSignal
	if targetOS == "linux" {
		gracefulStop = GracefulStopX11WMDelete
	}
	if input.Headless && targetOS == "linux" {
		args = append([]string{"--headless=new", "--disable-gpu"}, args[1:]...)
		gracefulStop = GracefulStopProcessSignal
	}
	if input.Headless && targetOS != "linux" {
		args = append([]string{"--headless=new", "--disable-gpu"}, args...)
	}
	controlEndpointFile := ""
	if input.ControlProtocol == "cdp" {
		args = append(args, "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1")
		controlEndpointFile = "DevToolsActivePort"
	}
	if input.CacheLimitMiB > 0 {
		cacheBytes := int64(input.CacheLimitMiB) * 1024 * 1024
		args = append(args, "--disk-cache-size="+strconv.FormatInt(cacheBytes, 10), "--media-cache-size="+strconv.FormatInt(cacheBytes, 10))
	}
	if input.Display.Mode == "fixed" {
		args = append(args, "--force-device-scale-factor="+strings.TrimPrefix(input.Display.DPR, "fixed-"))
	}
	args = append(args,
		fmt.Sprintf("--window-size=%d,%d", input.Display.Width, input.Display.Height),
		"--user-data-dir="+input.UserDataDir,
	)
	if input.StartURL != "" {
		if !validStartURL(input.StartURL) {
			return LaunchSpec{}, errors.New("invalid start URL")
		}
		args = append(args, input.StartURL)
	}
	return LaunchSpec{ExecutableRel: "chromix/" + EntryBinaryRelForOS("chromix", targetOS), Args: args, Env: map[string]string{"TZ": input.Region.Timezone}, GracefulStop: gracefulStop,
		ControlProtocol: input.ControlProtocol, ControlEndpointFile: controlEndpointFile}, nil
}

func (CamoufoxPlugin) Name() string { return "camoufox" }

func (CamoufoxPlugin) BuildLaunchSpec(input LaunchInput) (LaunchSpec, error) {
	targetOS := input.TargetOS
	if targetOS == "" {
		targetOS = "linux"
	}
	if targetOS != "linux" && targetOS != "darwin" && targetOS != "windows" {
		return LaunchSpec{}, fmt.Errorf("unsupported target OS %q", targetOS)
	}
	if input.ControlProtocol != "" && input.ControlProtocol != "bidi" {
		return LaunchSpec{}, fmt.Errorf("unsupported control protocol %q", input.ControlProtocol)
	}
	if input.UserDataDir == "" {
		return LaunchSpec{}, errors.New("camoufox requires a user data directory")
	}
	if err := validateRegion(input.Region); err != nil {
		return LaunchSpec{}, err
	}
	if err := validateDisplay(input.Display); err != nil {
		return LaunchSpec{}, err
	}
	proxyHost, proxyPort, err := net.SplitHostPort(input.ProxyAddr)
	if err != nil || proxyHost == "" {
		return LaunchSpec{}, errors.New("invalid SOCKS5 proxy address")
	}
	port, err := strconv.Atoi(proxyPort)
	if err != nil || port < 1 || port > 65535 {
		return LaunchSpec{}, errors.New("invalid SOCKS5 proxy port")
	}
	if len(input.FrozenConfig) > 0 {
		var overrides camoufoxFrozenOverrides
		if err := json.Unmarshal(input.FrozenConfig, &overrides); err != nil {
			return LaunchSpec{}, errors.New("invalid frozen Camoufox config")
		}
		if overrides.NavigatorLanguage != "" && overrides.NavigatorLanguage != input.Region.Languages[0] || overrides.Timezone != "" && overrides.Timezone != input.Region.Timezone {
			return LaunchSpec{}, errors.New("frozen Camoufox config does not match region")
		}
	}
	effectiveSeed := input.Seed
	if effectiveSeed == 0 {
		effectiveSeed = 1
	}
	hardwareConcurrency := input.Persona.HWConcurrency
	if hardwareConcurrency == 0 {
		hardwareConcurrency = fptemplates.DeriveChromixHardware(effectiveSeed).HWConcurrency
	}
	language, localeRegion, _ := strings.Cut(input.Region.Languages[0], "-")
	var config camoufoxMaskConfig
	config.NavigatorLanguage = input.Region.Languages[0]
	config.NavigatorHardwareConcurrency = uint32(hardwareConcurrency)
	config.HeaderAcceptLanguage = acceptLanguage(input.Region.Languages)
	config.Timezone = input.Region.Timezone
	config.LocaleLanguage = language
	config.LocaleRegion = localeRegion
	switch input.OSPersona {
	case "macos":
		config.NavigatorPlatform = "MacIntel"
		config.NavigatorOSCPU = "Intel Mac OS X 10.15"
		config.NavigatorUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0"
		config.NavigatorAppVersion = "5.0 (Macintosh)"
	case "windows":
		config.NavigatorPlatform = "Win32"
		config.NavigatorOSCPU = "Windows NT 10.0; Win64; x64"
		config.NavigatorUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
		config.NavigatorAppVersion = "5.0 (Windows)"
	default:
		config.NavigatorPlatform = "Linux x86_64"
		config.NavigatorOSCPU = "Linux x86_64"
		config.NavigatorUserAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0"
		config.NavigatorAppVersion = "5.0 (X11)"
	}
	config.HeaderUserAgent = config.NavigatorUserAgent
	if input.Display.Mode == "fixed" {
		config.ScreenWidth = input.Display.Width
		config.ScreenHeight = input.Display.Height
		config.ScreenAvailWidth = input.Display.Width
		config.ScreenAvailHeight = input.Display.Height
		config.WindowOuterWidth = input.Display.Width
		config.WindowOuterHeight = input.Display.Height
		config.WindowInnerWidth = input.Display.Width
		config.WindowInnerHeight = input.Display.Height
		config.WindowDevicePixelRatio = 1
		if input.Display.DPR == "fixed-2" {
			config.WindowDevicePixelRatio = 2
		}
		if input.Display.DPR == "fixed-3" {
			config.WindowDevicePixelRatio = 3
		}
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		return LaunchSpec{}, err
	}
	prefs := camoufoxPrefs{
		ProxyType: 1, ProxySOCKS: proxyHost, ProxySOCKSPort: port, ProxySOCKSVer: 5,
		ProxyRemoteDNS: true, TRRMode: 5, LocaleRequested: input.Region.Languages[0], UseOSLocales: true,
		SystemDarkTheme: 0,
	}
	if input.CacheLimitMiB > 0 {
		prefs.DiskCacheCapacity = input.CacheLimitMiB * 1024
	}
	if input.ControlProtocol == "bidi" {
		prefs.RemoteActiveProtocols = 1
	}
	prefsJSON, err := json.Marshal(prefs)
	if err != nil {
		return LaunchSpec{}, err
	}
	env := map[string]string{"TZ": input.Region.Timezone}
	if targetOS == "linux" {
		env["GTK_THEME"] = "Adwaita"
	}
	setChunkedEnv(env, "CAMOU_CONFIG", configJSON)
	setChunkedEnv(env, "CAMOU_PREFS", prefsJSON)
	args := []string{"--no-remote", "--profile", input.UserDataDir}
	if input.Headless {
		args = append([]string{"--headless"}, args...)
	}
	controlEndpointFile := ""
	if input.ControlProtocol == "bidi" {
		args = append(args, "--remote-debugging-port=0")
		controlEndpointFile = "WebDriverBiDiServer.json"
	}
	if input.StartURL != "" {
		if !validStartURL(input.StartURL) {
			return LaunchSpec{}, errors.New("invalid start URL")
		}
		args = append(args, input.StartURL)
	}
	return LaunchSpec{
		ExecutableRel:       "camoufox/" + EntryBinaryRelForOS("camoufox", targetOS),
		Args:                args,
		Env:                 env,
		GracefulStop:        GracefulStopProcessSignal,
		ControlProtocol:     input.ControlProtocol,
		ControlEndpointFile: controlEndpointFile,
	}, nil
}

func validStartURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil
}

func setChunkedEnv(env map[string]string, prefix string, value []byte) {
	for offset, index := 0, 1; offset < len(value); index++ {
		end := offset + 2047
		if end > len(value) {
			end = len(value)
		}
		env[prefix+"_"+strconv.Itoa(index)] = string(value[offset:end])
		offset = end
	}
}

func validateRegion(region fptemplates.RegionTemplate) error {
	if region.ID == "" || region.Timezone == "" || len(region.Languages) == 0 {
		return errors.New("invalid fingerprint region")
	}
	if _, err := time.LoadLocation(region.Timezone); err != nil {
		return errors.New("invalid fingerprint timezone")
	}
	for _, language := range region.Languages {
		if language == "" {
			return errors.New("invalid fingerprint language")
		}
	}
	return nil
}

func validateDisplay(display fptemplates.DisplayTemplate) error {
	if display.ID == "" || display.Width < 1 || display.Height < 1 || display.DPR == "" {
		return errors.New("invalid display configuration")
	}
	if display.Mode != "auto" && display.Mode != "fixed" {
		return errors.New("invalid display mode")
	}
	if display.Mode == "auto" && display.DPR != "system" || display.Mode == "fixed" &&
		display.DPR != "fixed-1" && display.DPR != "fixed-2" && display.DPR != "fixed-3" {
		return errors.New("display mode and DPR do not match")
	}
	return nil
}

func seedFrom(seed uint64, label string) uint64 {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], seed)
	sum := sha256.Sum256(append(append([]byte("chromix-seed:"+label+":"), raw[:]...), 0))
	return binary.BigEndian.Uint64(sum[:8])
}

func acceptLanguage(languages []string) string {
	parts := make([]string, len(languages))
	for i, language := range languages {
		parts[i] = language
		if i > 0 {
			parts[i] += ";q=0." + strconv.Itoa(10-i)
		}
	}
	return strings.Join(parts, ",")
}
