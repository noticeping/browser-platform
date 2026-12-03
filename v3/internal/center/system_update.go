package center

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/selfupdate"
)

type NodeUpgradeStatusResponse struct {
	Capabilities selfupdate.Capabilities  `json:"capabilities"`
	Status       selfupdate.UpgradeStatus `json:"status"`
}

type nodeUpdateCapabilities struct {
	GOOS                string `json:"goos"`
	GOARCH              string `json:"goarch"`
	NodeVersion         string `json:"node_version"`
	NodeCommit          string `json:"node_commit"`
	DeployMode          string `json:"deploy_mode"`
	BinDir              string `json:"bin_dir"`
	SelfUpdateSupported bool   `json:"self_update_supported"`
	SelfUpdateReason    string `json:"self_update_reason"`
}

func (s *Server) CenterSelfCapabilities() selfupdate.Capabilities {
	return s.updater.Capabilities()
}

func (s *Server) CenterUpgradeStatus() selfupdate.UpgradeStatus {
	return s.updater.Status()
}

func (s *Server) CheckPlatformRelease(ctx context.Context, force bool) selfupdate.ReleaseInfo {
	return s.releaseChecker.Check(ctx, force)
}

func (s *Server) CachedPlatformRelease() selfupdate.ReleaseInfo {
	return s.releaseChecker.CachedRelease()
}

func (s *Server) releaseUpgradeRequest(ctx context.Context, req selfupdate.UpgradeRequest, component, goos, goarch string) (selfupdate.UpgradeRequest, error) {
	release := s.CheckPlatformRelease(ctx, false)
	if release.Error != "" {
		return req, errors.New(release.Error)
	}
	asset, ok := selfupdate.AssetFor(release, component, goos, goarch)
	if !ok {
		return req, fmt.Errorf("release %s has no %s archive for %s/%s", release.Tag, component, goos, goarch)
	}
	req.URL, req.SHA256, req.Version = asset.URL, asset.SHA256, release.Tag
	return req, nil
}

func (s *Server) StartCenterUpgrade(ctx context.Context, req selfupdate.UpgradeRequest) (selfupdate.UpgradeStatus, error) {
	if strings.TrimSpace(req.URL) == "" {
		caps := s.CenterSelfCapabilities()
		resolved, err := s.releaseUpgradeRequest(ctx, req, "center", caps.GOOS, caps.GOARCH)
		if err != nil {
			return selfupdate.UpgradeStatus{}, err
		}
		req = resolved
	}
	return s.updater.Start(req)
}

func (s *Server) GetNodeUpgradeStatus(ctx context.Context, nodeID string) (NodeUpgradeStatusResponse, error) {
	resp, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodGet, "/_center/upgrade", nil, nil)
	if err != nil {
		return NodeUpgradeStatusResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return NodeUpgradeStatusResponse{}, nodeUpdateResponseError(resp)
	}
	var result NodeUpgradeStatusResponse
	err = json.NewDecoder(resp.Body).Decode(&result)
	return result, err
}

func (s *Server) StartNodeUpgrade(ctx context.Context, nodeID string, req selfupdate.UpgradeRequest) (selfupdate.UpgradeStatus, int, error) {
	if strings.TrimSpace(req.URL) == "" {
		node, err := s.store.GetNode(nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return selfupdate.UpgradeStatus{}, http.StatusNotFound, errors.New("node not found")
		}
		if err != nil {
			return selfupdate.UpgradeStatus{}, http.StatusInternalServerError, err
		}
		var caps nodeUpdateCapabilities
		_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &caps)
		resolved, err := s.releaseUpgradeRequest(ctx, req, "node", cmp.Or(caps.GOOS, "linux"), cmp.Or(caps.GOARCH, "amd64"))
		if err != nil {
			return selfupdate.UpgradeStatus{}, http.StatusBadRequest, err
		}
		req = resolved
	}
	body, err := json.Marshal(req)
	if err != nil {
		return selfupdate.UpgradeStatus{}, 0, err
	}
	resp, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/upgrade", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return selfupdate.UpgradeStatus{}, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return selfupdate.UpgradeStatus{}, resp.StatusCode, nodeUpdateResponseError(resp)
	}
	var status selfupdate.UpgradeStatus
	err = json.NewDecoder(resp.Body).Decode(&status)
	return status, resp.StatusCode, err
}

func (s *Server) PullNodeDockerImages(ctx context.Context, nodeID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	resp, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/docker/pull-images", nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nodeUpdateResponseError(resp)
	}
	var result struct {
		Pulled []string `json:"pulled"`
	}
	err = json.NewDecoder(resp.Body).Decode(&result)
	return result.Pulled, err
}

func nodeUpdateResponseError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return nodeRemoteHTTPError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(body))}
}

func (s *Server) checkPlatformReleaseAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	release := s.CheckPlatformRelease(r.Context(), true)
	if wantsJSONResponse(r) {
		writeJSON(w, http.StatusOK, release)
		return
	}
	returnPath := safeReturnPath(r.FormValue("return"), "/settings?tab=system")
	var engineUpdates clusterEngineUpdateSummary
	var engineCheckErr error
	if returnPath == "/nodes" {
		engineUpdates, engineCheckErr = s.refreshClusterEngineUpdates(r.Context())
	}
	message, tone := "最新版本："+release.Tag, "success"
	if release.Error != "" {
		message, tone = "检查版本失败："+release.Error, "danger"
	}
	if returnPath == "/nodes" && release.Error == "" {
		if engineCheckErr != nil {
			message += "；内核上游检查失败"
			tone = "warning"
		}
		if engineCheckErr == nil && engineUpdates.UpdatedNodeCount > 0 {
			message += fmt.Sprintf("；另有 %d 个节点发现可更新内核（%s）", engineUpdates.UpdatedNodeCount, strings.Join(engineUpdates.Updates, "、"))
		}
		if engineCheckErr == nil && engineUpdates.Failed {
			message += "；内核上游检查失败"
			tone = "warning"
		}
		if engineCheckErr == nil && engineUpdates.CheckedPlatforms && engineUpdates.UpdatedNodeCount == 0 && !engineUpdates.Failed {
			message += "；已核验内核上游，当前均为最新"
		}
	}
	s.setFlash(sessionID, message, tone)
	http.Redirect(w, r, returnPath, http.StatusSeeOther)
}

type clusterEngineUpdateSummary struct {
	UpdatedNodeCount int
	Updates          []string
	CheckedPlatforms bool
	Failed           bool
}

func (s *Server) refreshClusterEngineUpdates(ctx context.Context) (clusterEngineUpdateSummary, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return clusterEngineUpdateSummary{}, err
	}
	type platform struct {
		goos   string
		goarch string
	}
	type installedEngine struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}
	type nodeCapabilities struct {
		GOOS             string            `json:"goos"`
		GOARCH           string            `json:"goarch"`
		InstalledEngines []installedEngine `json:"installed_engines"`
	}
	platforms := make(map[platform]struct{})
	capabilitiesByNode := make(map[string]nodeCapabilities, len(nodes))
	for _, node := range nodes {
		var capabilities nodeCapabilities
		_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities)
		if capabilities.GOOS == "" {
			capabilities.GOOS = "linux"
		}
		if capabilities.GOARCH == "" {
			capabilities.GOARCH = "amd64"
		}
		platforms[platform{goos: capabilities.GOOS, goarch: capabilities.GOARCH}] = struct{}{}
		capabilitiesByNode[node.ID] = capabilities
	}

	result := clusterEngineUpdateSummary{CheckedPlatforms: len(platforms) > 0}
	releasesByPlatform := make(map[platform]map[string]engines.UpstreamRelease, len(platforms))
	for current := range platforms {
		releases := s.upstreamChecker.Check(ctx, current.goos, current.goarch, true)
		for _, release := range releases {
			if release.Error != "" {
				result.Failed = true
			}
		}
		releasesByPlatform[current] = releases
	}

	updates := make(map[string]struct{})
	for _, node := range nodes {
		capabilities := capabilitiesByNode[node.ID]
		platformReleases := releasesByPlatform[platform{goos: capabilities.GOOS, goarch: capabilities.GOARCH}]
		nodeHasUpdate := false
		for _, installed := range capabilities.InstalledEngines {
			release, found := platformReleases[installed.Engine]
			if !found || release.Error != "" || release.Version == "" {
				continue
			}
			if !engines.CompareVersion(installed.Version, release.Version).HasUpdate() {
				continue
			}
			nodeHasUpdate = true
			updates[installed.Engine+" v"+release.Version] = struct{}{}
		}
		if nodeHasUpdate {
			result.UpdatedNodeCount++
		}
	}
	for update := range updates {
		result.Updates = append(result.Updates, update)
	}
	sort.Strings(result.Updates)
	return result, nil
}

func (s *Server) centerSystemStatus(w http.ResponseWriter, _ *http.Request) {
	caps := s.CenterSelfCapabilities()
	release := s.CachedPlatformRelease()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Capabilities selfupdate.Capabilities  `json:"capabilities"`
		Status       selfupdate.UpgradeStatus `json:"status"`
		Release      selfupdate.ReleaseInfo   `json:"release"`
		Outdated     bool                     `json:"outdated"`
	}{caps, s.CenterUpgradeStatus(), release, buildinfo.IsOutdated(caps.Version, release.Tag)})
}

func (s *Server) startCenterUpgradeAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	status, err := s.StartCenterUpgrade(r.Context(), upgradeRequestFromForm(r))
	s.appendCommandLog("center_upgrade", "", "", err)
	code := http.StatusAccepted
	if err != nil {
		code = http.StatusBadRequest
	}
	if errors.Is(err, selfupdate.ErrUpgradeInProgress) {
		code = http.StatusConflict
	}
	s.respondSystemUpdateAction(w, r, sessionID, "/settings?tab=system", "中心升级任务已启动", code, systemUpdateActionResponse{Status: &status}, err)
}

func (s *Server) nodeUpgradeStatus(w http.ResponseWriter, r *http.Request, nodeID string) {
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var stored nodeUpdateCapabilities
	_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &stored)
	result := NodeUpgradeStatusResponse{
		Capabilities: selfupdate.Capabilities{
			Version: stored.NodeVersion, Commit: stored.NodeCommit, GOOS: stored.GOOS, GOARCH: stored.GOARCH,
			DeployMode: stored.DeployMode, BinDir: stored.BinDir, Supported: stored.SelfUpdateSupported, Reason: stored.SelfUpdateReason,
		},
		Status: selfupdate.UpgradeStatus{Stage: "idle"},
	}
	online := s.HasNodeTunnel(nodeID)
	if online {
		result, err = s.GetNodeUpgradeStatus(r.Context(), nodeID)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, systemUpdateErrorResponse{err.Error()})
			return
		}
	}
	release := s.CachedPlatformRelease()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		NodeUpgradeStatusResponse
		Release  selfupdate.ReleaseInfo `json:"release"`
		Outdated bool                   `json:"outdated"`
		Online   bool                   `json:"online"`
	}{result, release, buildinfo.IsOutdated(result.Capabilities.Version, release.Tag), online})
}

func (s *Server) startNodeUpgradeAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	status, code, err := s.StartNodeUpgrade(r.Context(), nodeID, upgradeRequestFromForm(r))
	s.appendCommandLog("node_upgrade", nodeID, "", err)
	if err != nil && code < 400 {
		code = http.StatusBadGateway
	}
	s.respondSystemUpdateAction(w, r, sessionID, "/nodes", "节点升级任务已启动", code, systemUpdateActionResponse{Status: &status}, err)
}

func (s *Server) pullNodeDockerImagesAction(w http.ResponseWriter, r *http.Request, sessionID, nodeID string) {
	pulled, err := s.PullNodeDockerImages(r.Context(), nodeID)
	s.appendCommandLog("node_pull_images", nodeID, "", err)
	code := http.StatusOK
	if err != nil {
		code = http.StatusBadGateway
		var remoteErr nodeRemoteHTTPError
		if errors.As(err, &remoteErr) && remoteErr.StatusCode >= 400 {
			code = remoteErr.StatusCode
		}
	}
	s.respondSystemUpdateAction(w, r, sessionID, "/nodes", "节点基础镜像已刷新", code, systemUpdateActionResponse{Pulled: &pulled}, err)
}

type systemUpdateActionResponse struct {
	Status *selfupdate.UpgradeStatus `json:"status,omitempty"`
	Pulled *[]string                 `json:"pulled,omitempty"`
	Error  string                    `json:"error,omitempty"`
}

type systemUpdateErrorResponse struct {
	Error string `json:"error"`
}

func (s *Server) respondSystemUpdateAction(w http.ResponseWriter, r *http.Request, sessionID, redirect, success string, code int, result systemUpdateActionResponse, err error) {
	if wantsJSONResponse(r) {
		if err != nil {
			result.Error = err.Error()
			if result.Pulled != nil {
				result.Pulled = nil
			}
			writeJSON(w, code, result)
			return
		}
		writeJSON(w, code, result)
		return
	}
	message, tone := success, "success"
	if err != nil {
		message, tone = err.Error(), "danger"
	}
	s.setFlash(sessionID, message, tone)
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func upgradeRequestFromForm(r *http.Request) selfupdate.UpgradeRequest {
	return selfupdate.UpgradeRequest{
		URL: strings.TrimSpace(r.FormValue("custom_url")), SHA256: strings.TrimSpace(r.FormValue("sha256")),
		ProxyURL: strings.TrimSpace(r.FormValue("proxy_url")), Version: strings.TrimSpace(r.FormValue("version")),
	}
}

func (s *Server) allowSystemUpdateOrigin(w http.ResponseWriter, r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 1 && origins[0] == s.cfg.PanelOrigin {
		return true
	}
	http.Error(w, "origin forbidden", http.StatusForbidden)
	return false
}

func buildManualUpgradeCommand(component, deployMode, binDir, goos, goarch, tag string) string {
	switch {
	case deployMode == "docker" && component == "center":
		return "docker compose -f compose.center.yaml pull && docker compose -f compose.center.yaml up -d"
	case deployMode == "docker" && component == "node":
		return "docker compose -f compose.node-dood.yaml pull && docker compose -f compose.node-dood.yaml up -d"
	case deployMode == "aio":
		return "docker compose -f compose.node-aio.yaml pull && docker compose -f compose.node-aio.yaml up -d"
	case component != "center" && component != "node":
		return ""
	}
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	releasePath := "latest/download/"
	if tag != "" {
		releasePath = "download/" + url.PathEscape(tag) + "/"
	}
	asset := "bp-" + component + "-linux-" + goarch + ".tar.gz"
	if goos == "darwin" || goos == "windows" {
		asset = "bp-" + component + "-" + goos + "-" + goarch + ".tar.gz"
	}
	archiveURL := "https://github.com/noticeping/browser-platform/releases/" + releasePath + url.PathEscape(asset)
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`")
	if goos == "darwin" {
		return fmt.Sprintf("curl -fsSL \"%s\" | tar -xz -C \"%s\"",
			escape.Replace(archiveURL), escape.Replace(cmp.Or(binDir, "/usr/local/bin")))
	}
	if goos == "windows" {
		psQuote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }
		return fmt.Sprintf(`curl.exe -fsSL %s -o "$env:TEMP\bp-upgrade.tar.gz"; tar.exe -xzf "$env:TEMP\bp-upgrade.tar.gz" -C %s`,
			psQuote(archiveURL), psQuote(cmp.Or(binDir, `C:\bp-v3\bin`)))
	}
	return fmt.Sprintf("curl -fsSL \"%s\" | sudo tar -xz --no-same-owner -C \"%s\" &&\nsudo systemctl restart bp-%s",
		escape.Replace(archiveURL), escape.Replace(cmp.Or(binDir, "/opt/bp-v3/bin")), component)
}
