package center

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDesktopDirectCollabViewOSPersonaWarningsAndEnrollWizard(t *testing.T) {
	test := newCenterTest(t)
	macEnroll := test.enroll(t, "mac-studio", "")
	winEnroll := test.enroll(t, "win-workstation", "")

	macCaps := `{"backend":"native","deploy_mode":"native","goos":"darwin","goarch":"arm64","display_drivers":["direct"],"installed_engines":[{"engine":"chromix","version":"157.0.8103.78"},{"engine":"camoufox","version":"159.0-beta.43"}]}`
	winCaps := `{"backend":"native","deploy_mode":"native","goos":"windows","goarch":"amd64","display_drivers":["direct"],"installed_engines":[{"engine":"chromix","version":"157.0.8103.78"}]}`
	if err := test.server.store.RecordNodeHeartbeat(macEnroll.NodeID, time.Now().Unix(), macCaps); err != nil {
		t.Fatal(err)
	}
	if err := test.server.store.RecordNodeHeartbeat(winEnroll.NodeID, time.Now().Unix(), winCaps); err != nil {
		t.Fatal(err)
	}

	options, unsupported, known := buildDisplayDriverOptions(macCaps, "direct")
	if !known || unsupported || len(options) != 3 {
		t.Fatalf("buildDisplayDriverOptions(mac) = %#v unsupported=%v known=%v", options, unsupported, known)
	}
	directSupported := false
	for _, opt := range options {
		if opt.Value == "direct" && opt.Supported && opt.Selected {
			directSupported = true
		}
	}
	if !directSupported {
		t.Fatalf("expected direct driver option selected and supported: %#v", options)
	}

	aligned, err := test.server.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID:   "br-mac-native",
		OwnerNodeID: macEnroll.NodeID,
		Name:        "Mac Native Shop",
		RegionID:    "region-us",
		DisplayID:   "auto",
		PolicyJSON:  `{"session_mode":"account_round"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	var alignedSnap browserSnapshot
	_ = json.Unmarshal([]byte(aligned.SnapshotJSON), &alignedSnap)
	if alignedSnap.DisplayDriver != "direct" || alignedSnap.OSPersona != "macos" {
		t.Fatalf("auto-defaulted mac browser = driver:%q persona:%q", alignedSnap.DisplayDriver, alignedSnap.OSPersona)
	}

	if _, err := test.server.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID:     "br-mac-winpersona",
		OwnerNodeID:   macEnroll.NodeID,
		Name:          "Mac Running Win Persona",
		Engine:        "chromix",
		OSPersona:     "windows",
		DisplayDriver: "direct",
		RegionID:      "region-us",
		DisplayID:     "auto",
	}); err != nil {
		t.Fatal(err)
	}
	recMismatch, err := test.server.store.GetBrowser("br-mac-winpersona")
	if err != nil {
		t.Fatal(err)
	}
	var mismatchSnap browserSnapshot
	_ = json.Unmarshal([]byte(recMismatch.SnapshotJSON), &mismatchSnap)
	mismatchSnap.RunState = "running"
	encodedRunning, _ := json.Marshal(mismatchSnap)
	if err := test.server.store.SyncCenterBrowserState(recMismatch.ID, recMismatch.LeasePolicy, recMismatch.ConfigRev, time.Now().Add(time.Hour).Unix(), 1, string(encodedRunning)); err != nil {
		t.Fatal(err)
	}

	health, err := test.server.BuildFingerprintHealth()
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]FingerprintHealthRow, len(health.Rows))
	for _, row := range health.Rows {
		byID[row.BrowserID] = row
	}
	if byID["br-mac-native"].OSPersonaNotice != "" {
		t.Fatalf("aligned macos persona should have empty OSPersonaNotice: %q", byID["br-mac-native"].OSPersonaNotice)
	}
	if !strings.Contains(byID["br-mac-winpersona"].OSPersonaNotice, "macOS") || !strings.Contains(byID["br-mac-winpersona"].OSPersonaNotice, "Windows") {
		t.Fatalf("expected cross-OS persona notice, got %#v", byID["br-mac-winpersona"])
	}
	if byID["br-mac-winpersona"].OverallLevel == "risk" {
		t.Fatalf("advisory OSPersonaNotice must not force red risk level without FP5/GeoIP error: %#v", byID["br-mac-winpersona"])
	}

	adminClient, csrf := test.login(t)
	getBody := func(path string, wantStatus int) string {
		t.Helper()
		resp, err := adminClient.Get(test.http.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("GET %s = %d (want %d): %s", path, resp.StatusCode, wantStatus, body)
		}
		return string(body)
	}

	dirHTML := getBody("/", http.StatusOK)
	for _, token := range []string{"桌面运行中", "协同控制", "桌面打开", "Direct", "跨平台人格提示", "data-direct-pure-wrap", `name="disable_control_port"`} {
		if !strings.Contains(dirHTML, token) {
			t.Fatalf("directory HTML missing %q", token)
		}
	}

	nodesHTML := getBody("/nodes", http.StatusOK)
	for _, token := range []string{"macOS 原生桌面", "Windows 原生桌面", "darwin/arm64", "windows/amd64"} {
		if !strings.Contains(nodesHTML, token) {
			t.Fatalf("nodes HTML missing %q", token)
		}
	}

	detailHTML := getBody("/browsers/br-mac-winpersona", http.StatusOK)
	for _, token := range []string{"跨平台人格提示", "本机桌面弹窗 (Direct)", `data-browser-os-persona="windows"`, `&#34;goos&#34;:&#34;windows&#34;`, `name="has_direct_policy"`, "原生桌面纯净人工模式"} {
		if !strings.Contains(detailHTML, token) {
			t.Fatalf("browser detail HTML missing %q", token)
		}
	}

	openForm := url.Values{"csrf": {csrf}}
	openResp, err := adminClient.PostForm(test.http.URL+"/browsers/br-mac-winpersona/open", openForm)
	if err != nil {
		t.Fatal(err)
	}
	openHTMLBytes, _ := io.ReadAll(openResp.Body)
	openResp.Body.Close()
	openHTML := string(openHTMLBytes)
	if openResp.StatusCode != http.StatusOK || !strings.Contains(openHTML, "进入本机协同控制") || !strings.Contains(openHTML, "本机桌面弹窗 (Direct)") {
		t.Fatalf("direct open handoff unexpected = %d %s", openResp.StatusCode, openHTML)
	}

	directControlHTML := getBody("/view/br-mac-winpersona/", http.StatusOK)
	for _, token := range []string{"本机桌面运行状态", "人机协同实时切换", "前往已登录账号", "跨平台人格提示"} {
		if !strings.Contains(directControlHTML, token) {
			t.Fatalf("direct /view/ HTML missing %q", token)
		}
	}
	roundControlHTML := getBody("/view/br-mac-native/", http.StatusOK)
	if !strings.Contains(roundControlHTML, "多账号轮转实时控制 (account_round)") {
		t.Fatalf("account_round direct /view/ HTML missing round controls")
	}
	_ = getBody("/view/br-mac-winpersona/nonexistent-vnc.js", http.StatusNotFound)

	enrollHTML := getBody("/nodes/enroll", http.StatusOK)
	for _, token := range []string{`value="macos"`, `value="windows"`, "macOS 原生桌面", "Windows 原生桌面", "data-wiz-sizes=", "data-wiz-size-bar", "bp-node-linux-amd64.tar.gz", "bp-node-aio:selkies"} {
		if !strings.Contains(enrollHTML, token) {
			t.Fatalf("enroll wizard HTML missing %q", token)
		}
	}

	jsBody := getBody("/assets/uikit.js", http.StatusOK)
	for _, token := range []string{"io.bp.node.plist", "LimitLoadToSessionType", "install-bp-node-task.ps1", "LogonType Interactive", "--detach", "renderPackageSizes", "wizSizes", "data-direct-pure-wrap"} {
		if !strings.Contains(jsBody, token) {
			t.Fatalf("uikit.js missing %q", token)
		}
	}
}
