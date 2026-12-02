package noderuntime

import (
	"fmt"
	"strings"
)

type FP5Observed struct {
	UserAgent           string   `json:"user_agent"`
	Platform            string   `json:"platform"`
	Language            string   `json:"language"`
	Languages           []string `json:"languages"`
	Timezone            string   `json:"timezone"`
	HardwareConcurrency int      `json:"hardware_concurrency"`
	DeviceMemory        float64  `json:"device_memory"`
	ScreenWidth         int      `json:"screen_width"`
	ScreenHeight        int      `json:"screen_height"`
	AvailWidth          int      `json:"avail_width"`
	AvailHeight         int      `json:"avail_height"`
	InnerWidth          int      `json:"inner_width"`
	InnerHeight         int      `json:"inner_height"`
	DevicePixelRatio    float64  `json:"device_pixel_ratio"`
	Webdriver           bool     `json:"webdriver"`
	HTTPUserAgent       string   `json:"http_user_agent,omitempty"`
	HTTPAcceptLanguage  string   `json:"http_accept_language,omitempty"`
	IntlLocale          string   `json:"intl_locale,omitempty"`
	WebGLRenderer       string   `json:"webgl_renderer,omitempty"`
	CanvasHash          string   `json:"canvas_hash,omitempty"`
	WebRTCLeak          string   `json:"webrtc_leak,omitempty"`
	StorageQuotaMB      int      `json:"storage_quota_mb,omitempty"`
}

type FP5FieldRow struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Status   string `json:"status"`
	Note     string `json:"note"`
}

type FP5Report struct {
	BrowserID     string        `json:"browser_id"`
	Engine        string        `json:"engine"`
	EngineVersion string        `json:"engine_version"`
	ObservedAt    int64         `json:"observed_at"`
	Level         string        `json:"level"`
	Summary       string        `json:"summary"`
	MatchedCount  int           `json:"matched_count"`
	ObservedCount int           `json:"observed_count"`
	MismatchCount int           `json:"mismatch_count"`
	PendingCount  int           `json:"pending_count"`
	Rows          []FP5FieldRow `json:"rows"`
}

func EvaluateFP5(browserID, engine, engineVersion string, expected FingerprintConfig, observed *FP5Observed, observedAt int64) FP5Report {
	report := FP5Report{BrowserID: browserID, Engine: engine, EngineVersion: engineVersion, ObservedAt: observedAt}
	rows := make([]FP5FieldRow, 0, 22)
	compare := func(key, label, want, got string, comparable bool) {
		status := "pending"
		if got != "" {
			report.ObservedCount++
		}
		if comparable && want != "" && got != "" {
			if want == got {
				status = "match"
				report.MatchedCount++
			}
			if want != got {
				status = "mismatch"
				report.MismatchCount++
			}
		}
		if !comparable && got != "" {
			status = "match"
			report.MatchedCount++
		}
		if status == "pending" {
			report.PendingCount++
		}
		note := ""
		if !comparable {
			note = "信息采集项（随内核/窗口动态生成）"
		}
		rows = append(rows, FP5FieldRow{Key: key, Label: label, Expected: want, Actual: got, Status: status, Note: note})
	}
	compareBounded := func(key, label string, maxVal, gotVal int, fixed bool) {
		got := integerString(gotVal)
		want := "自适应窗口"
		if fixed && maxVal > 0 {
			want = fmt.Sprintf("≤ %d", maxVal)
		}
		if got == "" {
			report.PendingCount++
			rows = append(rows, FP5FieldRow{Key: key, Label: label, Expected: want, Actual: "", Status: "pending"})
			return
		}
		report.ObservedCount++
		if !fixed || maxVal <= 0 || (gotVal > 0 && gotVal <= maxVal) {
			report.MatchedCount++
			rows = append(rows, FP5FieldRow{Key: key, Label: label, Expected: want, Actual: got, Status: "match"})
			return
		}
		report.MismatchCount++
		rows = append(rows, FP5FieldRow{Key: key, Label: label, Expected: want, Actual: got, Status: "mismatch", Note: "超出固定屏幕尺寸上限"})
	}
	actual := FP5Observed{}
	if observed != nil {
		actual = *observed
	}
	fixedDisplay := expected.Display.Mode == "fixed" && expected.Display.Width > 0 && expected.Display.Height > 0
	compare("user_agent", "User-Agent", "内核版本自动生成", actual.UserAgent, false)
	compare("platform", "系统平台 (navigator.platform)", expectedPlatform(expected.OSPersona), actual.Platform, true)
	language := ""
	if len(expected.Region.Languages) > 0 {
		language = expected.Region.Languages[0]
	}
	compare("language", "主语言 (navigator.language)", language, actual.Language, true)
	camoufoxPrimaryLanguage := engine == "camoufox" && language != "" && len(actual.Languages) == 1 && strings.EqualFold(actual.Languages[0], language)
	if camoufoxPrimaryLanguage {
		rows = append(rows, FP5FieldRow{Key: "languages", Label: "语言链 (navigator.languages)", Expected: language, Actual: strings.Join(actual.Languages, ","), Status: "match", Note: "Camoufox 原生仅暴露主语言标签，完整语言链见 HTTP Accept-Language"})
		report.ObservedCount++
		report.MatchedCount++
	}
	if !camoufoxPrimaryLanguage {
		compare("languages", "语言链 (navigator.languages)", strings.Join(expected.Region.Languages, ","), strings.Join(actual.Languages, ","), true)
	}
	compare("timezone", "IANA 时区 (Intl.DateTimeFormat)", expected.Region.Timezone, actual.Timezone, true)
	compare("hardware_concurrency", "CPU 逻辑核心数", integerString(expected.Persona.HWConcurrency), integerString(actual.HardwareConcurrency), expected.Persona.HWConcurrency > 0)
	if engine == "camoufox" && actual.DeviceMemory == 0 {
		rows = append(rows, FP5FieldRow{Key: "device_memory", Label: "设备内存 (deviceMemory)", Expected: "Firefox 不暴露", Actual: "未暴露", Status: "match", Note: "Firefox/Camoufox 原生不暴露 navigator.deviceMemory"})
		report.ObservedCount++
		report.MatchedCount++
	}
	if engine != "camoufox" || actual.DeviceMemory != 0 {
		compare("device_memory", "设备内存 (deviceMemory)", decimalString(float64(expected.Persona.DeviceMemory)), decimalString(actual.DeviceMemory), expected.Persona.DeviceMemory > 0)
	}
	screenWidthWant, screenHeightWant := "自适应窗口", "自适应窗口"
	if fixedDisplay {
		screenWidthWant, screenHeightWant = integerString(expected.Display.Width), integerString(expected.Display.Height)
	}
	compare("screen_width", "屏幕宽度 (screen.width)", screenWidthWant, integerString(actual.ScreenWidth), fixedDisplay)
	compare("screen_height", "屏幕高度 (screen.height)", screenHeightWant, integerString(actual.ScreenHeight), fixedDisplay)
	compareBounded("avail_width", "可用屏幕宽度 (availWidth)", expected.Display.Width, actual.AvailWidth, fixedDisplay)
	compareBounded("avail_height", "可用屏幕高度 (availHeight)", expected.Display.Height, actual.AvailHeight, fixedDisplay)
	compareBounded("inner_width", "视口宽度 (innerWidth)", expected.Display.Width, actual.InnerWidth, fixedDisplay)
	compareBounded("inner_height", "视口高度 (innerHeight)", expected.Display.Height, actual.InnerHeight, fixedDisplay)
	dprWant := expectedPixelRatio(expected.Display.DPR)
	compare("device_pixel_ratio", "像素比 (devicePixelRatio)", dprWant, decimalString(actual.DevicePixelRatio), dprWant != "")
	webdriver := ""
	if observed != nil {
		webdriver = fmt.Sprint(observed.Webdriver)
	}
	compare("webdriver", "自动化痕迹 (navigator.webdriver)", "false", webdriver, true)
	httpUserAgentExpected := actual.UserAgent
	if httpUserAgentExpected == "" {
		httpUserAgentExpected = "与 JS UA 一致"
	}
	httpUserAgentStatus := "pending"
	if actual.HTTPUserAgent != "" {
		report.ObservedCount++
		if actual.UserAgent != "" {
			if actual.UserAgent == actual.HTTPUserAgent {
				httpUserAgentStatus = "match"
				report.MatchedCount++
			}
			if actual.UserAgent != actual.HTTPUserAgent {
				httpUserAgentStatus = "mismatch"
				report.MismatchCount++
			}
		}
	}
	if httpUserAgentStatus == "pending" {
		report.PendingCount++
	}
	rows = append(rows, FP5FieldRow{Key: "http_user_agent", Label: "HTTP 请求头 UA", Expected: httpUserAgentExpected, Actual: actual.HTTPUserAgent, Status: httpUserAgentStatus})
	httpLanguageStatus := "pending"
	if actual.HTTPAcceptLanguage != "" {
		report.ObservedCount++
		firstLanguage, _, _ := strings.Cut(actual.HTTPAcceptLanguage, ",")
		firstLanguage, _, _ = strings.Cut(firstLanguage, ";")
		if language != "" {
			if strings.EqualFold(strings.TrimSpace(firstLanguage), language) {
				httpLanguageStatus = "match"
				report.MatchedCount++
			}
			if !strings.EqualFold(strings.TrimSpace(firstLanguage), language) {
				httpLanguageStatus = "mismatch"
				report.MismatchCount++
			}
		}
	}
	if httpLanguageStatus == "pending" {
		report.PendingCount++
	}
	rows = append(rows, FP5FieldRow{Key: "http_accept_language", Label: "HTTP Accept-Language", Expected: language, Actual: actual.HTTPAcceptLanguage, Status: httpLanguageStatus})
	intlLocaleStatus := "pending"
	if actual.IntlLocale != "" {
		report.ObservedCount++
		if language != "" {
			if strings.EqualFold(actual.IntlLocale, language) {
				intlLocaleStatus = "match"
				report.MatchedCount++
			}
			if !strings.EqualFold(actual.IntlLocale, language) {
				intlLocaleStatus = "mismatch"
				report.MismatchCount++
			}
		}
	}
	if intlLocaleStatus == "pending" {
		report.PendingCount++
	}
	rows = append(rows, FP5FieldRow{Key: "intl_locale", Label: "Intl 区域 (Intl.DateTimeFormat)", Expected: language, Actual: actual.IntlLocale, Status: intlLocaleStatus})
	compare("webgl_renderer", "WebGL 图形渲染器", "正常渲染器标识", actual.WebGLRenderer, false)
	compare("canvas_hash", "Canvas 2D 指纹哈希", "非空确定性哈希", actual.CanvasHash, false)
	webRTCStatus, webRTCActual := "pending", ""
	if actual.WebRTCLeak != "" {
		report.ObservedCount++
		webRTCActual = "发现候选: " + actual.WebRTCLeak
		if actual.WebRTCLeak == "none" {
			webRTCStatus, webRTCActual = "match", "无泄露候选"
		}
		if actual.WebRTCLeak == "disabled" {
			webRTCStatus, webRTCActual = "match", "已禁用"
		}
		if webRTCStatus == "match" {
			report.MatchedCount++
		}
		if webRTCStatus == "pending" {
			webRTCStatus = "mismatch"
			report.MismatchCount++
		}
	}
	if webRTCStatus == "pending" {
		report.PendingCount++
	}
	rows = append(rows, FP5FieldRow{Key: "webrtc_leak", Label: "WebRTC 本地 IP 泄露", Expected: "无泄露候选", Actual: webRTCActual, Status: webRTCStatus})
	storageExpected := integerString(expected.Persona.StorageQuotaMB)
	if storageExpected == "" {
		storageExpected = "浏览器默认"
	}
	storageActual := ""
	if actual.StorageQuotaMB > 0 {
		storageActual = integerString(actual.StorageQuotaMB) + " MiB"
	}
	compare("storage_quota_mb", "存储配额 (storage.estimate)", storageExpected, storageActual, false)
	report.Rows = rows
	report.Level = "pass"
	if observed == nil || report.ObservedCount == 0 || report.MismatchCount > 0 {
		report.Level = "warn"
	}
	if actual.Webdriver && observed != nil || report.MismatchCount >= 3 {
		report.Level = "error"
	}
	report.Summary = fmt.Sprintf("已核验 %d 项：匹配 %d · 偏离 %d · 待检测 %d", report.ObservedCount,
		report.MatchedCount, report.MismatchCount, report.PendingCount)
	return report
}

func expectedPlatform(osPersona string) string {
	switch strings.ToLower(osPersona) {
	case "windows":
		return "Win32"
	case "mac", "macos", "darwin":
		return "MacIntel"
	case "linux":
		return "Linux x86_64"
	}
	return ""
}

func expectedPixelRatio(value string) string {
	if value == "system" {
		return ""
	}
	return strings.TrimPrefix(value, "fixed-")
}

func integerString(value int) string {
	if value == 0 {
		return ""
	}
	return fmt.Sprint(value)
}

func decimalString(value float64) string {
	if value == 0 {
		return ""
	}
	return fmt.Sprint(value)
}
