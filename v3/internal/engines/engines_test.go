package engines

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"browser-platform/v3/internal/fptemplates"
)

func TestChromixLaunchSpec(t *testing.T) {
	region := fptemplates.BuiltinRegions()[0]
	display := fptemplates.BuiltinDisplays()[1]
	persona := fptemplates.DeriveRoundPersona("browser-1", "chromix", "round-1", "")
	spec, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{
		Seed: persona.FingerprintSeed, Persona: persona, Region: region, Display: display,
		ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile",
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.ExecutableRel != "chromix/chrome" {
		t.Fatalf("Chromix executable = %q", spec.ExecutableRel)
	}
	if spec.Env["TZ"] != region.Timezone {
		t.Fatalf("Chromix TZ = %q, want %q", spec.Env["TZ"], region.Timezone)
	}
	wantArgs := []string{
		"--ozone-platform=x11", "--no-sandbox", "--disable-setuid-sandbox",
		"--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-component-update", "--disable-sync", "--disable-breakpad",
		"--password-store=basic", "--use-mock-keychain",
		"--proxy-server=socks5://127.0.0.1:1080", "--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--fingerprint=" + strconv.FormatUint(persona.FingerprintSeed, 10),
		"--fingerprint-audio-seed=" + strconv.FormatUint(persona.AudioSeed, 10),
		"--fingerprint-gpu-backend=native", "--fingerprint-pixel-noise=seeded",
		"--fingerprint-color-scheme=light",
		"--fingerprint-hardware-concurrency=" + strconv.Itoa(persona.HWConcurrency),
		"--fingerprint-device-memory=" + strconv.Itoa(persona.DeviceMemory),
		"--fingerprint-storage-quota=" + strconv.Itoa(persona.StorageQuotaMB),
		"--fingerprint-platform=linux", "--fingerprint-locale=en-US",
		"--fingerprint-timezone=America/New_York", "--fingerprint-screen-width=1920",
		"--fingerprint-screen-height=1080", "--lang=en-US", "--accept-lang=en-US,en",
		"--uxr-languages=en-US,en", "--deny-permission-prompts",
		"--force-device-scale-factor=1", "--window-size=1920,1080", "--user-data-dir=/tmp/profile",
	}
	for _, arg := range wantArgs {
		if !contains(spec.Args, arg) {
			t.Errorf("missing Chromix argument %q", arg)
		}
	}
	if !reflect.DeepEqual(spec.Args, wantArgs) || spec.ControlProtocol != "" || spec.ControlEndpointFile != "" {
		t.Fatalf("default Chromix launch changed: args=%v control=%q endpoint=%q", spec.Args, spec.ControlProtocol, spec.ControlEndpointFile)
	}
	if count(spec.Args, "--force-device-scale-factor=1") != 1 {
		t.Fatalf("scale-factor flag count = %d", count(spec.Args, "--force-device-scale-factor=1"))
	}
	for _, arg := range spec.Args {
		if strings.HasPrefix(arg, "--uxr-fingerprint-seed=") || strings.HasPrefix(arg, "--uxr-canvas-seed=") || strings.HasPrefix(arg, "--uxr-audio-seed=") {
			t.Errorf("deprecated Chromix argument %q", arg)
		}
	}
	if spec.GracefulStop != GracefulStopX11WMDelete {
		t.Fatalf("Chromix graceful stop = %q", spec.GracefulStop)
	}
	headlessSpec, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{
		Seed: persona.FingerprintSeed, Persona: persona, Region: region, Display: display,
		ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile", Headless: true, ControlProtocol: "cdp",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(headlessSpec.Args, "--headless=new") || !contains(headlessSpec.Args, "--disable-gpu") ||
		contains(headlessSpec.Args, "--ozone-platform=x11") ||
		!contains(headlessSpec.Args, "--remote-debugging-port=0") ||
		!contains(headlessSpec.Args, "--remote-debugging-address=127.0.0.1") ||
		headlessSpec.GracefulStop != GracefulStopProcessSignal || headlessSpec.ControlProtocol != "cdp" ||
		headlessSpec.ControlEndpointFile != "DevToolsActivePort" {
		t.Fatalf("headless CDP launch spec = %+v", headlessSpec)
	}
	if _, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{
		Seed: 1, Region: region, Display: display, ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile", ControlProtocol: "webdriver",
	}); err == nil {
		t.Fatal("unsupported control protocol was accepted")
	}
	if _, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{Region: region, Display: display, ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile"}); err == nil {
		t.Fatal("zero Chromix seed was accepted")
	}
	autoSpec, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{
		Seed: 1, Region: region, Display: fptemplates.BuiltinDisplays()[0],
		ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile",
	})
	if err != nil {
		t.Fatal(err)
	}
	if count(autoSpec.Args, "--force-device-scale-factor=1") != 0 {
		t.Fatal("automatic DPR received a forced scale factor")
	}
	invalidRegion := region
	invalidRegion.Timezone = "Mars/Phobos"
	if _, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{Seed: 1, Region: invalidRegion, Display: display, ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile"}); err == nil {
		t.Fatal("invalid region was accepted")
	}
}

func TestChromixTargetOSLaunchSpecs(t *testing.T) {
	region := fptemplates.BuiltinRegions()[0]
	display := fptemplates.BuiltinDisplays()[1]
	persona := fptemplates.DeriveRoundPersona("browser-1", "chromix", "round-1", "")
	for _, test := range []struct {
		goos  string
		entry string
	}{
		{goos: "darwin", entry: "chromix/Chromium.app/Contents/MacOS/Chromium"},
		{goos: "windows", entry: "chromix/chrome.exe"},
	} {
		spec, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{
			Seed: persona.FingerprintSeed, Persona: persona, Region: region, Display: display,
			ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile", TargetOS: test.goos,
		})
		if err != nil {
			t.Fatal(err)
		}
		if spec.ExecutableRel != test.entry || spec.GracefulStop != GracefulStopProcessSignal {
			t.Fatalf("Chromix %s launch = %+v", test.goos, spec)
		}
		for _, unsupported := range []string{"--ozone-platform=x11", "--no-sandbox", "--disable-setuid-sandbox"} {
			if contains(spec.Args, unsupported) {
				t.Errorf("Chromix %s launch includes %q", test.goos, unsupported)
			}
		}
	}
	if _, err := (ChromixPlugin{}).BuildLaunchSpec(LaunchInput{TargetOS: "freebsd"}); err == nil || !strings.Contains(err.Error(), "unsupported target OS") {
		t.Fatalf("invalid target OS error = %v", err)
	}
}

func TestCamoufoxLaunchSpec(t *testing.T) {
	region := fptemplates.BuiltinRegions()[0]
	display := fptemplates.BuiltinDisplays()[1]
	frozenConfig, err := json.Marshal(struct {
		Seed      uint64                      `json:"seed"`
		Persona   fptemplates.Persona         `json:"persona"`
		Region    fptemplates.RegionTemplate  `json:"region"`
		Display   fptemplates.DisplayTemplate `json:"display"`
		OSPersona string                      `json:"os_persona"`
	}{Seed: 1, Region: region, Display: display, OSPersona: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := (CamoufoxPlugin{}).BuildLaunchSpec(LaunchInput{
		Seed: 1, Persona: fptemplates.Persona{HWConcurrency: 8}, Region: region, Display: display,
		OSPersona: "windows", ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile",
		FrozenConfig: frozenConfig,
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.ExecutableRel != "camoufox/camoufox" || spec.GracefulStop != GracefulStopProcessSignal || !contains(spec.Args, "--no-remote") {
		t.Fatalf("incomplete Camoufox launch spec: %+v", spec)
	}
	if _, ok := spec.Env["CAMOU_CONFIG_1"]; !ok {
		t.Fatalf("CAMOU_CONFIG chunk is missing: %+v", spec.Env)
	}
	if _, ok := spec.Env["CAMOU_PREFS_1"]; !ok {
		t.Fatalf("CAMOU_PREFS chunk is missing: %+v", spec.Env)
	}
	if spec.Env["GTK_THEME"] != "Adwaita" || spec.Env["TZ"] != region.Timezone || len(spec.Env) != 4 {
		t.Fatalf("unexpected Camoufox environment: %+v", spec.Env)
	}
	var config camoufoxMaskConfig
	if err := json.Unmarshal([]byte(spec.Env["CAMOU_CONFIG_1"]), &config); err != nil {
		t.Fatal(err)
	}
	if config.NavigatorUserAgent != "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0" || config.NavigatorAppVersion != "5.0 (Windows)" || config.NavigatorOSCPU != "Windows NT 10.0; Win64; x64" || config.NavigatorPlatform != "Win32" {
		t.Fatalf("Windows navigator properties = %+v", config)
	}
	if config.NavigatorLanguage != "en-US" || config.NavigatorHardwareConcurrency != 8 || config.HeaderUserAgent != config.NavigatorUserAgent || config.HeaderAcceptLanguage != "en-US,en;q=0.9" || config.Timezone != region.Timezone || config.LocaleLanguage != "en" || config.LocaleRegion != "US" {
		t.Fatalf("Camoufox mask properties = %+v", config)
	}
	if config.ScreenWidth != display.Width || config.ScreenHeight != display.Height || config.ScreenAvailWidth != display.Width || config.ScreenAvailHeight != display.Height || config.WindowOuterWidth != display.Width || config.WindowOuterHeight != display.Height || config.WindowInnerWidth != display.Width || config.WindowInnerHeight != display.Height || config.WindowDevicePixelRatio != 1 {
		t.Fatalf("Camoufox display properties = %+v", config)
	}
	var prefs camoufoxPrefs
	if err := json.Unmarshal([]byte(spec.Env["CAMOU_PREFS_1"]), &prefs); err != nil {
		t.Fatal(err)
	}
	if prefs.ProxyType != 1 || prefs.ProxySOCKS != "127.0.0.1" || prefs.ProxySOCKSPort != 1080 || prefs.ProxySOCKSVer != 5 || !prefs.ProxyRemoteDNS || prefs.TRRMode != 5 || prefs.LocaleRequested != "en-US" || !prefs.UseOSLocales || prefs.SystemDarkTheme != 0 {
		t.Fatalf("Camoufox preferences = %+v", prefs)
	}
	for _, removed := range []string{"canvas:seed", "audio:seed", "fonts:spacing_seed", "navigator.languages", "CAMOUFOX_CONFIG_JSON"} {
		if strings.Contains(spec.Env["CAMOU_CONFIG_1"], removed) || strings.Contains(spec.Env["CAMOU_PREFS_1"], removed) {
			t.Errorf("removed Camoufox key %q was emitted", removed)
		}
	}
	for _, frozen := range []string{`{"navigator.language":"fr-FR"}`, `{"timezone":"Europe/Paris"}`} {
		if _, err := (CamoufoxPlugin{}).BuildLaunchSpec(LaunchInput{
			Seed: 1, Region: region, Display: fptemplates.BuiltinDisplays()[0], ProxyAddr: "127.0.0.1:1080",
			UserDataDir: "/tmp/profile", FrozenConfig: []byte(frozen),
		}); err == nil {
			t.Errorf("region-inconsistent Camoufox config %s was accepted", frozen)
		}
	}
	fallbackSpec, err := (CamoufoxPlugin{}).BuildLaunchSpec(LaunchInput{
		Region: region, Display: fptemplates.BuiltinDisplays()[0], ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile",
	})
	if err != nil {
		t.Fatal(err)
	}
	var fallbackConfig camoufoxMaskConfig
	if err := json.Unmarshal([]byte(fallbackSpec.Env["CAMOU_CONFIG_1"]), &fallbackConfig); err != nil {
		t.Fatal(err)
	}
	if fallbackConfig.NavigatorHardwareConcurrency != uint32(fptemplates.DeriveChromixHardware(1).HWConcurrency) || fallbackConfig.NavigatorPlatform != "Linux x86_64" {
		t.Fatalf("default Camoufox hardware or OS = %+v", fallbackConfig)
	}
}

func TestCamoufoxTargetOSLaunchSpecs(t *testing.T) {
	region := fptemplates.BuiltinRegions()[0]
	display := fptemplates.BuiltinDisplays()[1]
	for _, test := range []struct {
		goos  string
		entry string
	}{
		{goos: "darwin", entry: "camoufox/Camoufox.app/Contents/MacOS/camoufox"},
		{goos: "windows", entry: "camoufox/camoufox.exe"},
	} {
		spec, err := (CamoufoxPlugin{}).BuildLaunchSpec(LaunchInput{
			Region: region, Display: display, ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile", TargetOS: test.goos,
		})
		if err != nil {
			t.Fatal(err)
		}
		if spec.ExecutableRel != test.entry {
			t.Fatalf("Camoufox %s executable = %q", test.goos, spec.ExecutableRel)
		}
		if _, found := spec.Env["GTK_THEME"]; found {
			t.Errorf("Camoufox %s environment contains GTK_THEME", test.goos)
		}
	}
	if _, err := (CamoufoxPlugin{}).BuildLaunchSpec(LaunchInput{TargetOS: "freebsd"}); err == nil || !strings.Contains(err.Error(), "unsupported target OS") {
		t.Fatalf("invalid target OS error = %v", err)
	}
}

func TestCamoufoxHeadlessAndBiDiLaunchSpecs(t *testing.T) {
	input := LaunchInput{
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[1],
		ProxyAddr: "127.0.0.1:1080", UserDataDir: "/tmp/profile",
	}
	defaultSpec, err := (CamoufoxPlugin{}).BuildLaunchSpec(input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(defaultSpec.Args, []string{"--no-remote", "--profile", "/tmp/profile"}) {
		t.Fatalf("persistent Camoufox args changed: %v", defaultSpec.Args)
	}
	if defaultSpec.Env["CAMOU_PREFS_1"] != `{"network.proxy.type":1,"network.proxy.socks":"127.0.0.1","network.proxy.socks_port":1080,"network.proxy.socks_version":5,"network.proxy.socks_remote_dns":true,"network.trr.mode":5,"intl.locale.requested":"en-US","intl.regional_prefs.use_os_locales":true,"ui.systemUsesDarkTheme":0}` {
		t.Fatalf("persistent Camoufox preferences changed: %s", defaultSpec.Env["CAMOU_PREFS_1"])
	}
	if defaultSpec.ControlProtocol != "" || defaultSpec.ControlEndpointFile != "" {
		t.Fatalf("persistent Camoufox control endpoint changed: %+v", defaultSpec)
	}

	input.Headless = true
	headlessSpec, err := (CamoufoxPlugin{}).BuildLaunchSpec(input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(headlessSpec.Args, append([]string{"--headless"}, defaultSpec.Args...)) ||
		!reflect.DeepEqual(headlessSpec.Env, defaultSpec.Env) || headlessSpec.GracefulStop != GracefulStopProcessSignal {
		t.Fatalf("headless Camoufox launch changed persistent settings: %+v", headlessSpec)
	}
	input.Headless = false
	input.ControlProtocol = "bidi"
	bidiSpec, err := (CamoufoxPlugin{}).BuildLaunchSpec(input)
	if err != nil {
		t.Fatal(err)
	}
	if bidiSpec.ControlProtocol != "bidi" || bidiSpec.ControlEndpointFile != "WebDriverBiDiServer.json" ||
		!contains(bidiSpec.Args, "--remote-debugging-port=0") ||
		!reflect.DeepEqual(bidiSpec.Args[:3], []string{"--no-remote", "--profile", "/tmp/profile"}) {
		t.Fatalf("BiDi Camoufox launch spec = %+v", bidiSpec)
	}
	var bidiPrefs camoufoxPrefs
	if err := json.Unmarshal([]byte(bidiSpec.Env["CAMOU_PREFS_1"]), &bidiPrefs); err != nil {
		t.Fatal(err)
	}
	if bidiPrefs.RemoteActiveProtocols != 1 {
		t.Fatalf("BiDi remote.active-protocols = %d", bidiPrefs.RemoteActiveProtocols)
	}
	for _, protocol := range []string{"cdp", "unknown"} {
		input.ControlProtocol = protocol
		if _, err := (CamoufoxPlugin{}).BuildLaunchSpec(input); err == nil || !strings.Contains(err.Error(), `unsupported control protocol "`+protocol+`"`) {
			t.Fatalf("Camoufox control protocol %q result = %v", protocol, err)
		}
	}
}

func TestAutomationTargetResolution(t *testing.T) {
	if plugins := DefaultAutomationPlugins(); len(plugins) != 2 || plugins[0].Name() != "chromix" || plugins[1].Name() != "camoufox" {
		t.Fatalf("default automation plugins = %#v", plugins)
	}
	for _, test := range []struct {
		engine   string
		protocol string
		want     string
	}{
		{engine: "", protocol: "", want: "chromix/cdp"},
		{engine: "chromix", protocol: "", want: "chromix/cdp"},
		{engine: "camoufox", protocol: "", want: "camoufox/bidi"},
		{engine: "", protocol: "cdp", want: "chromix/cdp"},
		{engine: "", protocol: "bidi", want: "camoufox/bidi"},
		{engine: "chromix", protocol: "cdp", want: "chromix/cdp"},
		{engine: "camoufox", protocol: "bidi", want: "camoufox/bidi"},
	} {
		engine, protocol, err := ResolveAutomationTarget(test.engine, test.protocol)
		if err != nil || engine+"/"+protocol != test.want {
			t.Errorf("ResolveAutomationTarget(%q, %q) = %q/%q, %v, want %q", test.engine, test.protocol, engine, protocol, err, test.want)
		}
	}
	for _, test := range []struct {
		engine   string
		protocol string
	}{
		{engine: "camoufox", protocol: "cdp"},
		{engine: "chromix", protocol: "bidi"},
		{engine: "unknown"},
		{protocol: "unknown"},
	} {
		if _, _, err := ResolveAutomationTarget(test.engine, test.protocol); err == nil {
			t.Errorf("ResolveAutomationTarget(%q, %q) accepted an invalid target", test.engine, test.protocol)
		}
	}
	for protocol, want := range map[string]bool{"cdp": true, "bidi": true, "": false, "unknown": false} {
		if got := IsSupportedControlProtocol(protocol); got != want {
			t.Errorf("IsSupportedControlProtocol(%q) = %t, want %t", protocol, got, want)
		}
	}
}

func TestCamoufoxConfigChunks(t *testing.T) {
	value := []byte(strings.Repeat("x", 4095))
	env := make(map[string]string)
	setChunkedEnv(env, "CAMOU_CONFIG", value)
	if len(env) != 3 || len(env["CAMOU_CONFIG_1"]) != 2047 || len(env["CAMOU_CONFIG_2"]) != 2047 || len(env["CAMOU_CONFIG_3"]) != 1 {
		t.Fatalf("Camoufox chunks = %+v", env)
	}
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func count(values []string, expected string) int {
	result := 0
	for _, value := range values {
		if value == expected {
			result++
		}
	}
	return result
}
