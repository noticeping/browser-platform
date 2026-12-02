package noderuntime

import (
	"testing"

	"browser-platform/v3/internal/fptemplates"
)

func TestEvaluateFP5MatchesFrozenSignalsAndMarksUnknownUserAgentPending(t *testing.T) {
	expected := FingerprintConfig{OSPersona: "linux", Persona: fptemplates.Persona{HWConcurrency: 8, DeviceMemory: 8, StorageQuotaMB: 512},
		Region:  fptemplates.RegionTemplate{Languages: []string{"en-US", "en"}, Timezone: "America/New_York"},
		Display: fptemplates.DisplayTemplate{Mode: "fixed", DPR: "fixed-1", Width: 1280, Height: 720}}
	observed := &FP5Observed{UserAgent: "Mozilla/5.0", HTTPUserAgent: "Mozilla/5.0", HTTPAcceptLanguage: "en-US,en;q=0.9",
		IntlLocale: "en-US", WebGLRenderer: "Test Vendor / Test Renderer", CanvasHash: "1234abcd", WebRTCLeak: "none", StorageQuotaMB: 512,
		Platform: "Linux x86_64", Language: "en-US", Languages: []string{"en-US", "en"},
		Timezone: "America/New_York", HardwareConcurrency: 8, DeviceMemory: 8, ScreenWidth: 1280, ScreenHeight: 720,
		AvailWidth: 1280, AvailHeight: 720, InnerWidth: 1280, InnerHeight: 640, DevicePixelRatio: 1}
	report := EvaluateFP5("browser-a", "chromix", "157.0", expected, observed, 1234)
	if report.BrowserID != "browser-a" || report.Level != "pass" || report.ObservedAt != 1234 || len(report.Rows) != 22 {
		t.Fatalf("report = %#v", report)
	}
	if report.MatchedCount != 22 || report.PendingCount != 0 || report.MismatchCount != 0 || report.ObservedCount != 22 {
		t.Fatalf("signal counts = %#v", report)
	}
	if report.Rows[0].Key != "user_agent" || report.Rows[0].Status != "match" {
		t.Fatalf("user agent row = %#v", report.Rows[0])
	}
}

func TestEvaluateFP5CamoufoxPrimaryLanguage(t *testing.T) {
	expected := FingerprintConfig{OSPersona: "linux", Persona: fptemplates.Persona{HWConcurrency: 8, DeviceMemory: 8, StorageQuotaMB: 512},
		Region:  fptemplates.RegionTemplate{Languages: []string{"en-US", "en"}, Timezone: "America/New_York"},
		Display: fptemplates.DisplayTemplate{Mode: "fixed", DPR: "fixed-1", Width: 1280, Height: 720}}
	observed := &FP5Observed{UserAgent: "Mozilla/5.0", HTTPUserAgent: "Mozilla/5.0", HTTPAcceptLanguage: "en-US,en;q=0.9",
		IntlLocale: "en-US", WebGLRenderer: "Test Vendor / Test Renderer", CanvasHash: "1234abcd", WebRTCLeak: "none", StorageQuotaMB: 512,
		Platform: "Linux x86_64", Language: "en-US", Languages: []string{"en-US"},
		Timezone: "America/New_York", HardwareConcurrency: 8, DeviceMemory: 8, ScreenWidth: 1280, ScreenHeight: 720,
		AvailWidth: 1280, AvailHeight: 720, InnerWidth: 1280, InnerHeight: 640, DevicePixelRatio: 1}

	report := EvaluateFP5("browser-a", "camoufox", "159.0", expected, observed, 1234)
	languagesRow := report.Rows[3]
	if report.Level != "pass" || report.MismatchCount != 0 || languagesRow.Status != "match" || languagesRow.Expected != "en-US" || languagesRow.Actual != "en-US" {
		t.Fatalf("Camoufox primary language report = %#v", report)
	}
	if report.ObservedCount != 22 || report.MatchedCount != 22 {
		t.Fatalf("Camoufox primary language counts = %#v", report)
	}

	observed.Languages = []string{"fr-FR"}
	report = EvaluateFP5("browser-a", "camoufox", "159.0", expected, observed, 1235)
	if report.Rows[3].Status != "mismatch" || report.MismatchCount != 1 {
		t.Fatalf("Camoufox wrong language report = %#v", report)
	}

	observed.Languages = []string{"en-US"}
	report = EvaluateFP5("browser-a", "chromix", "157.0", expected, observed, 1236)
	if report.Rows[3].Status != "mismatch" || report.MismatchCount != 1 {
		t.Fatalf("Chromix single language report = %#v", report)
	}
}

func TestEvaluateFP5FlagsWebRTCLeak(t *testing.T) {
	expected := FingerprintConfig{Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0]}
	observed := &FP5Observed{WebRTCLeak: "192.168.1.20,2001:db8::1"}
	report := EvaluateFP5("browser-c", "chromix", "157.0", expected, observed, 1234)
	row := report.Rows[20]
	if row.Key != "webrtc_leak" || row.Expected != "无泄露候选" || row.Actual != "发现候选: 192.168.1.20,2001:db8::1" || row.Status != "mismatch" || report.MismatchCount != 1 {
		t.Fatalf("WebRTC leak row/report = %#v / %#v", row, report)
	}
	observed.WebRTCLeak = "disabled"
	report = EvaluateFP5("browser-c", "chromix", "157.0", expected, observed, 1235)
	if report.Rows[20].Actual != "已禁用" || report.Rows[20].Status != "match" {
		t.Fatalf("disabled WebRTC row = %#v", report.Rows[20])
	}
}

func TestEvaluateFP5FlagsWebdriverAndMissingObservation(t *testing.T) {
	expected := FingerprintConfig{OSPersona: "windows", Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0]}
	observed := &FP5Observed{Platform: "Win32", Language: "en-US", Languages: []string{"en-US", "en"},
		Timezone: "America/New_York", ScreenWidth: 1280, ScreenHeight: 720, AvailWidth: 1280, AvailHeight: 720,
		InnerWidth: 1280, InnerHeight: 640, DevicePixelRatio: 1, Webdriver: true}
	report := EvaluateFP5("browser-b", "camoufox", "159.0", expected, observed, 5678)
	if report.Level != "error" || report.MismatchCount != 1 {
		t.Fatalf("webdriver report = %#v", report)
	}
	pending := EvaluateFP5("browser-b", "camoufox", "159.0", expected, nil, 5679)
	if pending.ObservedCount != 1 || pending.Level != "warn" {
		t.Fatalf("missing observation report = %#v", pending)
	}
}
