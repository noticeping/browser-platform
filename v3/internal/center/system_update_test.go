package center

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/selfupdate"
)

func TestCenterSystemUpdateHTTPAndNodeTunnel(t *testing.T) {
	test := newCenterTest(t)
	archive := centerUpdateArchive(t)
	archiveHash := sha256.Sum256(archive)
	nodeArchive := centerUpdateArchive(t, "bp-node")
	nodeArchiveHash := sha256.Sum256(nodeArchive)
	archiveServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archive)
	}))
	t.Cleanup(archiveServer.Close)
	nodeArchiveServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(nodeArchive)
	}))
	t.Cleanup(nodeArchiveServer.Close)
	executable := filepath.Join(t.TempDir(), "bp-center")
	if err := os.WriteFile(executable, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	writable := false
	test.server.updater = selfupdate.NewUpdater(selfupdate.UpdaterConfig{
		Component: "center", Executable: executable, Containerized: &writable, RestartDelay: 5 * time.Millisecond,
	})

	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, `{"tag_name":"v3.2.0","assets":[{"name":"bp-center-linux-amd64.tar.gz","browser_download_url":%q,"digest":"sha256:%s"},{"name":"bp-node-linux-amd64.tar.gz","browser_download_url":%q,"digest":"sha256:%s"}]}`,
			archiveServer.URL, hex.EncodeToString(archiveHash[:]), nodeArchiveServer.URL, hex.EncodeToString(nodeArchiveHash[:]))
	}))
	t.Cleanup(github.Close)
	test.server.releaseChecker = selfupdate.NewChecker("owner/repo", github.URL, time.Hour)
	client, csrf := test.login(t)
	offlineEnrollment := test.enroll(t, "node-system-offline", "")
	offlineResponse, err := client.Get(test.http.URL + "/nodes/" + offlineEnrollment.NodeID + "/upgrade/status")
	if err != nil {
		t.Fatal(err)
	}
	var offlineStatus struct {
		Capabilities selfupdate.Capabilities  `json:"capabilities"`
		Status       selfupdate.UpgradeStatus `json:"status"`
		Online       bool                     `json:"online"`
	}
	decodeErr := json.NewDecoder(offlineResponse.Body).Decode(&offlineStatus)
	offlineResponse.Body.Close()
	if offlineResponse.StatusCode != http.StatusOK || decodeErr != nil || offlineStatus.Online || offlineStatus.Status.Stage != "idle" {
		t.Fatalf("offline node upgrade status = %d %#v, %v", offlineResponse.StatusCode, offlineStatus, decodeErr)
	}
	checkResponse := systemPost(t, client, test.http.URL, test.server.cfg.PanelOrigin, csrf, "/settings/system/check", url.Values{})
	var release selfupdate.ReleaseInfo
	if checkResponse.StatusCode != http.StatusOK || json.NewDecoder(checkResponse.Body).Decode(&release) != nil || release.Tag != "v3.2.0" {
		body, _ := io.ReadAll(checkResponse.Body)
		t.Fatalf("release check = %d %s, %#v", checkResponse.StatusCode, body, release)
	}
	checkResponse.Body.Close()

	statusResponse, err := client.Get(test.http.URL + "/settings/system/status")
	if err != nil {
		t.Fatal(err)
	}
	var systemStatus struct {
		Capabilities selfupdate.Capabilities  `json:"capabilities"`
		Status       selfupdate.UpgradeStatus `json:"status"`
		Release      selfupdate.ReleaseInfo   `json:"release"`
		Outdated     bool                     `json:"outdated"`
	}
	decodeErr = json.NewDecoder(statusResponse.Body).Decode(&systemStatus)
	statusResponse.Body.Close()
	if statusResponse.StatusCode != http.StatusOK || decodeErr != nil || systemStatus.Release.Tag != release.Tag || !systemStatus.Outdated {
		t.Fatalf("system status = %d %#v, %v", statusResponse.StatusCode, systemStatus, decodeErr)
	}

	requestValues := url.Values{"custom_url": {archiveServer.URL}, "sha256": {hex.EncodeToString(archiveHash[:])}}
	upgradeResponse := systemPost(t, client, test.http.URL, test.server.cfg.PanelOrigin, csrf, "/settings/system/upgrade", requestValues)
	var started systemUpdateActionResponse
	decodeErr = json.NewDecoder(upgradeResponse.Body).Decode(&started)
	upgradeResponse.Body.Close()
	if upgradeResponse.StatusCode != http.StatusAccepted || decodeErr != nil || !started.Status.Active {
		t.Fatalf("center upgrade = %d %#v, %v", upgradeResponse.StatusCode, started, decodeErr)
	}
	waitCenterUpgrade(t, test.server.updater)
	if installed, err := os.ReadFile(executable); err != nil || !bytes.Equal(installed, []byte{0x7f, 'E', 'L', 'F', 'n', 'e', 'w'}) {
		t.Fatalf("center binary after update = %q, %v", installed, err)
	}

	readonlyExecutable := "/proc/bp-center"
	test.server.updater = selfupdate.NewUpdater(selfupdate.UpdaterConfig{Component: "center", Executable: readonlyExecutable})
	upgradeResponse = systemPost(t, client, test.http.URL, test.server.cfg.PanelOrigin, csrf, "/settings/system/upgrade", requestValues)
	var rejected systemUpdateErrorResponse
	decodeErr = json.NewDecoder(upgradeResponse.Body).Decode(&rejected)
	upgradeResponse.Body.Close()
	if upgradeResponse.StatusCode != http.StatusBadRequest || decodeErr != nil || !strings.Contains(rejected.Error, "二进制目录不可写") {
		t.Fatalf("read-only upgrade = %d %#v, %v", upgradeResponse.StatusCode, rejected, decodeErr)
	}

	missingOrigin, err := http.NewRequest(http.MethodPost, test.http.URL+"/settings/system/check", strings.NewReader("csrf="+url.QueryEscape(csrf)))
	if err != nil {
		t.Fatal(err)
	}
	missingOrigin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	originResponse, err := client.Do(missingOrigin)
	if err != nil {
		t.Fatal(err)
	}
	originResponse.Body.Close()
	if originResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("system action without Origin = %d", originResponse.StatusCode)
	}

	containerized := false
	nodeExecutable := filepath.Join(t.TempDir(), "bp-node")
	if err := os.WriteFile(nodeExecutable, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	enrollment := test.enroll(t, "node-system-update", "")
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(test.server)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(mtls.Close)
	var pulls int
	pulledImages := []string{"team/relay:latest", "team/browser:latest"}
	_, _, _, _ = startCenterTunnelNode(t, test.http.URL, mtls.URL, enrollment, true, centerTunnelNodeOptions{
		SelfUpdateExecutable:    nodeExecutable,
		SelfUpdateContainerized: &containerized,
		PullImages: func(context.Context) ([]string, error) {
			pulls++
			return pulledImages, nil
		},
	})
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node tunnel did not come online")
	}

	nodeStatusResponse, err := client.Get(test.http.URL + "/nodes/" + enrollment.NodeID + "/upgrade/status")
	if err != nil {
		t.Fatal(err)
	}
	var nodeStatus struct {
		Capabilities selfupdate.Capabilities  `json:"capabilities"`
		Status       selfupdate.UpgradeStatus `json:"status"`
		Online       bool                     `json:"online"`
	}
	decodeErr = json.NewDecoder(nodeStatusResponse.Body).Decode(&nodeStatus)
	nodeStatusResponse.Body.Close()
	if nodeStatusResponse.StatusCode != http.StatusOK || decodeErr != nil || !nodeStatus.Online || !nodeStatus.Capabilities.Supported {
		t.Fatalf("node upgrade status = %d %#v, %v", nodeStatusResponse.StatusCode, nodeStatus, decodeErr)
	}

	nodeUpgrade := systemPost(t, client, test.http.URL, test.server.cfg.PanelOrigin, csrf,
		"/nodes/"+enrollment.NodeID+"/upgrade", url.Values{})
	var nodeStarted systemUpdateActionResponse
	decodeErr = json.NewDecoder(nodeUpgrade.Body).Decode(&nodeStarted)
	nodeUpgrade.Body.Close()
	if nodeUpgrade.StatusCode != http.StatusAccepted || decodeErr != nil || nodeStarted.Status == nil || !nodeStarted.Status.Active {
		t.Fatalf("node upgrade = %d %#v, %v", nodeUpgrade.StatusCode, nodeStarted, decodeErr)
	}
	waitNodeUpgrade(t, test.server, enrollment.NodeID)
	if installed, err := os.ReadFile(nodeExecutable); err != nil || !bytes.Equal(installed, []byte{0x7f, 'E', 'L', 'F', 'n', 'e', 'w'}) {
		t.Fatalf("node binary after update = %q, %v", installed, err)
	}

	pullResponse := systemPost(t, client, test.http.URL, test.server.cfg.PanelOrigin, csrf,
		"/nodes/"+enrollment.NodeID+"/docker/pull-images", url.Values{})
	var pullResult struct {
		Pulled []string `json:"pulled"`
	}
	decodeErr = json.NewDecoder(pullResponse.Body).Decode(&pullResult)
	pullResponse.Body.Close()
	if pullResponse.StatusCode != http.StatusOK || decodeErr != nil || !reflect.DeepEqual(pullResult.Pulled, pulledImages) || pulls != 1 {
		t.Fatalf("node image pull = %d %#v, calls %d, %v", pullResponse.StatusCode, pullResult, pulls, decodeErr)
	}
}

func TestNodesPageShowsDockerBaseImagesAndOutdatedBadge(t *testing.T) {
	test := newCenterTest(t)
	dood := test.enroll(t, "dood-host", "")
	outdatedCaps := `{"backend":"docker","deploy_mode":"docker","goos":"linux","goarch":"amd64","node_version":"v3.1.3","node_commit":"2d6ce10c","docker_images":[{"role":"relay","image":"ghcr.io/noticeping/bp-relay:v3","present":true,"version":"v3.1.2","revision":"cf114515"},{"role":"worker-xvnc","image":"ghcr.io/noticeping/bp-worker:v3-xvnc","present":true,"version":"v3.1.3","revision":"2d6ce10c"}]}`
	if err := test.server.store.RecordNodeHeartbeat(dood.NodeID, test.now.Unix(), outdatedCaps); err != nil {
		t.Fatal(err)
	}
	client, _ := test.login(t)
	resp, err := client.Get(test.http.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	html := string(body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(html, "底座待同步") ||
		!strings.Contains(html, "v3.1.2 (cf114515)") || !strings.Contains(html, "v3.1.3 (2d6ce10c)") {
		t.Fatalf("/nodes missing outdated DooD base image indicators: status=%d", resp.StatusCode)
	}

	syncingCaps := `{"backend":"docker","deploy_mode":"docker","goos":"linux","goarch":"amd64","node_version":"v3.1.3","node_commit":"2d6ce10c","docker_images":[{"role":"relay","image":"ghcr.io/noticeping/bp-relay:v3","present":true,"version":"v3.1.2","revision":"cf114515","syncing":true},{"role":"worker-xvnc","image":"ghcr.io/noticeping/bp-worker:v3-xvnc","present":true,"version":"v3.1.3","revision":"2d6ce10c"}]}`
	if err := test.server.store.RecordNodeHeartbeat(dood.NodeID, test.now.Unix(), syncingCaps); err != nil {
		t.Fatal(err)
	}
	respSync, err := client.Get(test.http.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	bodySync, _ := io.ReadAll(respSync.Body)
	respSync.Body.Close()
	htmlSync := string(bodySync)
	if respSync.StatusCode != http.StatusOK || !strings.Contains(htmlSync, "底座同步中") ||
		!strings.Contains(htmlSync, "v3.1.2 → 同步中…") || strings.Contains(htmlSync, "底座待同步") {
		t.Fatalf("/nodes missing syncing DooD base image indicators: status=%d", respSync.StatusCode)
	}

	failedCaps := `{"backend":"docker","deploy_mode":"docker","goos":"linux","goarch":"amd64","node_version":"v3.1.3","node_commit":"2d6ce10c","docker_images":[{"role":"relay","image":"ghcr.io/noticeping/bp-relay:v3","present":true,"version":"v3.1.2","revision":"cf114515","sync_error":"manifest unknown"}]}`
	if err := test.server.store.RecordNodeHeartbeat(dood.NodeID, test.now.Unix(), failedCaps); err != nil {
		t.Fatal(err)
	}
	respFail, err := client.Get(test.http.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	bodyFail, _ := io.ReadAll(respFail.Body)
	respFail.Body.Close()
	htmlFail := string(bodyFail)
	if respFail.StatusCode != http.StatusOK || !strings.Contains(htmlFail, "底座同步失败") ||
		!strings.Contains(htmlFail, "manifest unknown") || strings.Contains(htmlFail, "底座同步中") {
		t.Fatalf("/nodes missing failed DooD base image indicators: status=%d", respFail.StatusCode)
	}

	alignedCaps := `{"backend":"docker","deploy_mode":"docker","goos":"linux","goarch":"amd64","node_version":"v3.1.3","node_commit":"2d6ce10c","docker_images":[{"role":"relay","image":"ghcr.io/noticeping/bp-relay:v3","present":true,"version":"v3.1.3","revision":"2d6ce10c"},{"role":"worker-xvnc","image":"ghcr.io/noticeping/bp-worker:v3-xvnc","present":true,"version":"v3.1.3","revision":"2d6ce10c"}]}`
	if err := test.server.store.RecordNodeHeartbeat(dood.NodeID, test.now.Unix(), alignedCaps); err != nil {
		t.Fatal(err)
	}
	resp2, err := client.Get(test.http.URL + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	html2 := string(body2)
	if resp2.StatusCode != http.StatusOK || strings.Contains(html2, "底座待同步") ||
		strings.Contains(html2, "底座同步中") || strings.Contains(html2, "底座同步失败") || !strings.Contains(html2, "bp-relay") {
		t.Fatalf("/nodes should clear base image alerts once aligned: status=%d", resp2.StatusCode)
	}
}

func TestBuildManualUpgradeCommand(t *testing.T) {
	tests := []struct {
		component string
		mode      string
		want      string
	}{
		{"center", "docker", "docker compose -f compose.center.yaml pull && docker compose -f compose.center.yaml up -d"},
		{"node", "docker", "docker compose -f compose.node-dood.yaml pull && docker compose -f compose.node-dood.yaml up -d"},
		{"node", "aio", "docker compose -f compose.node-aio.yaml pull && docker compose -f compose.node-aio.yaml up -d"},
	}
	for _, test := range tests {
		if got := buildManualUpgradeCommand(test.component, test.mode, "", "", "", ""); got != test.want {
			t.Errorf("buildManualUpgradeCommand(%q, %q) = %q", test.component, test.mode, got)
		}
	}
	command := buildManualUpgradeCommand("node", "native", "/opt/custom bin", "linux", "arm64", "v3.2.0")
	for _, part := range []string{"bp-node-linux-arm64.tar.gz", `sudo tar -xz --no-same-owner -C "/opt/custom bin"`, "sudo systemctl restart bp-node"} {
		if !strings.Contains(command, part) {
			t.Errorf("native upgrade command %q is missing %q", command, part)
		}
	}
	darwin := buildManualUpgradeCommand("center", "native", "", "darwin", "arm64", "v3.2.0")
	if want := `curl -fsSL "https://github.com/noticeping/browser-platform/releases/download/v3.2.0/bp-center-darwin-arm64.tar.gz" | tar -xz -C "/usr/local/bin"`; darwin != want {
		t.Errorf("Darwin upgrade command = %q, want %q", darwin, want)
	}
	windows := buildManualUpgradeCommand("node", "native", "", "windows", "amd64", "v3.2.0")
	if want := `curl.exe -fsSL 'https://github.com/noticeping/browser-platform/releases/download/v3.2.0/bp-node-windows-amd64.tar.gz' -o "$env:TEMP\bp-upgrade.tar.gz"; tar.exe -xzf "$env:TEMP\bp-upgrade.tar.gz" -C 'C:\bp-v3\bin'`; windows != want {
		t.Errorf("Windows upgrade command = %q, want %q", windows, want)
	}
}

func systemPost(t *testing.T, client *http.Client, baseURL, origin, csrf, path string, values url.Values) *http.Response {
	t.Helper()
	values.Set("csrf", csrf)
	request, err := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Origin", origin)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func centerUpdateArchive(t *testing.T, binaryName ...string) []byte {
	t.Helper()
	name := "bp-center"
	if len(binaryName) > 0 {
		name = binaryName[0]
	}
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	writer := tar.NewWriter(compressed)
	contents := []byte{0x7f, 'E', 'L', 'F', 'n', 'e', 'w'}
	if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(contents)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(contents); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func waitCenterUpgrade(t *testing.T, updater *selfupdate.Updater) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status := updater.Status()
		if !status.Active && status.Stage != "" {
			if status.Stage != "restarting" {
				t.Fatalf("center upgrade status = %#v", status)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("center upgrade did not finish")
}

func waitNodeUpgrade(t *testing.T, server *Server, nodeID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := server.GetNodeUpgradeStatus(context.Background(), nodeID)
		if err == nil && !resp.Status.Active && resp.Status.Stage != "" {
			if resp.Status.Stage != "restarting" {
				t.Fatalf("node upgrade status = %#v", resp.Status)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("node upgrade did not finish")
}

func TestCenterShellUsesBuildVersion(t *testing.T) {
	original := buildinfo.Version
	buildinfo.Version = "v3.9.1"
	t.Cleanup(func() { buildinfo.Version = original })

	rec := httptest.NewRecorder()
	if err := renderCenterShell(rec, http.StatusOK, PageMeta{PageTitle: "版本验证"}, "", "<p>ok</p>"); err != nil {
		t.Fatal(err)
	}
	html := rec.Body.String()
	if !strings.Contains(html, `<span class="brand-title">管理中心</span>`) || !strings.Contains(html, `<small class="brand-version">v3.9.1</small>`) || !strings.Contains(html, `<span class="mono">v3.9.1</span>`) || strings.Contains(html, "Browser Platform") {
		t.Fatalf("center shell did not render buildinfo version: %s", html)
	}
	if strings.Contains(html, `v3.0`) {
		t.Fatalf("center shell still contains hardcoded v3.0: %s", html)
	}
}

func TestSystemSettingsRendersTargetReleaseNotesOpenOrCollapsed(t *testing.T) {
	original := buildinfo.Version
	t.Cleanup(func() { buildinfo.Version = original })

	test := newCenterTest(t)
	releaseBody := "> **升级建议**：仅需升级 `bp-center`。\n\n### 新功能\n- feat(proxy): multi-node probe\n\n<details>\n<summary>本版程序包与镜像体积速览（压缩下载）</summary>\n\n| 组件 | amd64 | arm64 |\n| :--- | :---: | :---: |\n| bp-node | `9.3 MiB` | `8.5 MiB` |\n\n</details>"
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(struct {
			TagName string `json:"tag_name"`
			HTMLURL string `json:"html_url"`
			Body    string `json:"body"`
		}{
			TagName: "v3.9.5",
			HTMLURL: "https://github.com/owner/repo/releases/tag/v3.9.5",
			Body:    releaseBody,
		})
	}))
	t.Cleanup(github.Close)

	test.server.releaseChecker = selfupdate.NewChecker("owner/repo", github.URL, time.Hour)
	if info := test.server.CheckPlatformRelease(context.Background(), true); info.Error != "" || info.Tag != "v3.9.5" {
		t.Fatalf("release check = %#v", info)
	}
	client, _ := test.login(t)

	getSettingsHTML := func() string {
		t.Helper()
		resp, err := client.Get(test.http.URL + "/settings?tab=system")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /settings?tab=system status = %d", resp.StatusCode)
		}
		return string(body)
	}

	buildinfo.Version = "v3.1.6"
	outdatedHTML := getSettingsHTML()
	for _, token := range []string{
		`<details class="sys-notes-card" open>`,
		`<details class="sys-notes-sizes">`,
		"本版程序包与镜像体积速览（压缩下载）",
		"目标版本 v3.9.5 更新说明",
		"升级建议：仅需升级 bp-center。",
		"feat(proxy): multi-node probe",
		"9.3 MiB",
		"https://github.com/owner/repo/releases",
		"全部历史版本 ↗",
	} {
		if !strings.Contains(outdatedHTML, token) {
			t.Fatalf("outdated /settings?tab=system missing %q", token)
		}
	}
	if strings.Contains(outdatedHTML, "&lt;details&gt;") || strings.Contains(outdatedHTML, "&lt;summary&gt;") {
		t.Fatalf("raw details/summary HTML leaked into release notes body")
	}

	buildinfo.Version = "v3.9.5"
	currentHTML := getSettingsHTML()
	if !strings.Contains(currentHTML, `<details class="sys-notes-card">`) || !strings.Contains(currentHTML, "查看 v3.9.5 版本更新说明") {
		t.Fatalf("up-to-date /settings?tab=system should collapse release notes card")
	}
}
