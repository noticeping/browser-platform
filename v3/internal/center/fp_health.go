package center

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/noderuntime"
)

type EngineFleetVersion struct {
	Engine  string `json:"engine"`
	Version string `json:"version"`
	Count   int    `json:"count"`
}

type FingerprintHealthSummary struct {
	Total          int                  `json:"total"`
	Healthy        int                  `json:"healthy"`
	Risk           int                  `json:"risk"`
	RegionDrift    int                  `json:"region_drift"`
	Unmeasured     int                  `json:"unmeasured"`
	Running        int                  `json:"running"`
	EngineDrift    bool                 `json:"engine_drift"`
	GeoIPEnabled   bool                 `json:"geoip_enabled"`
	GeoIPSource    string               `json:"geoip_source"`
	EngineVersions []EngineFleetVersion `json:"engine_versions"`
}

type FingerprintHealthRow struct {
	BrowserID            string                 `json:"browser_id"`
	BrowserName          string                 `json:"browser_name"`
	OwnerNodeID          string                 `json:"owner_node_id"`
	OwnerNodeName        string                 `json:"owner_node_name"`
	RunState             string                 `json:"run_state"`
	Engine               string                 `json:"engine"`
	EngineVersion        string                 `json:"engine_version"`
	OS                   string                 `json:"os"`
	Region               string                 `json:"region"`
	Timezone             string                 `json:"timezone"`
	ExpectedCountry      string                 `json:"expected_country"`
	ProxyName            string                 `json:"proxy_name,omitempty"`
	ProxySummary         string                 `json:"proxy_summary,omitempty"`
	ProxyDeclaredCountry string                 `json:"proxy_declared_country"`
	ProxyDetectedCountry string                 `json:"proxy_detected_country"`
	NodeGOOS             string                 `json:"node_goos,omitempty"`
	OSPersonaNotice      string                 `json:"os_persona_notice,omitempty"`
	DriftReasons         []string               `json:"drift_reasons"`
	FP5                  *noderuntime.FP5Report `json:"fp5,omitempty"`
	OverallLevel         string                 `json:"overall_level"`
	CanProbe             bool                   `json:"can_probe"`
}

type FingerprintHealthReport struct {
	Summary FingerprintHealthSummary `json:"summary"`
	Rows    []FingerprintHealthRow   `json:"rows"`
}

func (s *Server) GetCollabState(ctx context.Context, browserID string) (noderuntime.CollabState, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return noderuntime.CollabState{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodGet,
		"/_center/browsers/"+url.PathEscape(browserID)+"/collab", nil, nil)
	if err != nil {
		return noderuntime.CollabState{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return noderuntime.CollabState{}, nodeTunnelHTTPError("node collab state", response)
	}
	var state noderuntime.CollabState
	err = json.NewDecoder(response.Body).Decode(&state)
	return state, err
}

func (s *Server) ApplyCollabAction(ctx context.Context, browserID, action, reason string) (noderuntime.CollabState, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return noderuntime.CollabState{}, err
	}
	body, err := json.Marshal(struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}{Action: action, Reason: reason})
	if err != nil {
		return noderuntime.CollabState{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost,
		"/_center/browsers/"+url.PathEscape(browserID)+"/collab", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return noderuntime.CollabState{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return noderuntime.CollabState{}, nodeTunnelHTTPError("node collab action", response)
	}
	var result struct {
		CollabState noderuntime.CollabState `json:"collab_state"`
		State       ManagedBrowserState     `json:"state"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return noderuntime.CollabState{}, err
	}
	if result.State.BrowserID != "" {
		_ = s.syncManagedBrowser(browserID, result.State, browser.LeasePolicy, browser.LeaseDeadlineUnix)
	}
	return result.CollabState, nil
}

func (s *Server) RunFingerprintCheck(ctx context.Context, browserID string) (noderuntime.FP5Report, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return noderuntime.FP5Report{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost,
		"/_center/browsers/"+url.PathEscape(browserID)+"/fingerprint-check", bytes.NewReader([]byte(`{}`)), jsonHeader())
	if err != nil {
		return noderuntime.FP5Report{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return noderuntime.FP5Report{}, nodeTunnelHTTPError("node fingerprint check", response)
	}
	var report noderuntime.FP5Report
	if err := json.NewDecoder(response.Body).Decode(&report); err != nil {
		return noderuntime.FP5Report{}, err
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return noderuntime.FP5Report{}, err
	}
	if err := s.store.SetSetting("fp5:"+browserID, string(encoded)); err != nil {
		return noderuntime.FP5Report{}, err
	}
	return report, nil
}

func (s *Server) GetBrowserFingerprint(ctx context.Context, browserID string) (*noderuntime.FP5Report, noderuntime.FingerprintConfig, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return nil, noderuntime.FingerprintConfig{}, err
	}
	cached, _ := s.GetCachedFP5Report(browserID)
	var fp noderuntime.FingerprintConfig
	if len(browser.DesiredConfigCipher) != 0 {
		if plain, openErr := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher); openErr == nil {
			var desired centerDispatchedBrowser
			if json.Unmarshal([]byte(plain), &desired) == nil && desired.FingerprintJSON != "" {
				_ = json.Unmarshal([]byte(desired.FingerprintJSON), &fp)
			}
		}
	}
	if !s.HasNodeTunnel(browser.OwnerNodeID) {
		return cached, fp, nil
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodGet,
		"/_center/browsers/"+url.PathEscape(browserID)+"/fingerprint-check", nil, nil)
	if err != nil {
		return cached, fp, nil
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return cached, fp, nil
	}
	var payload struct {
		Report            *noderuntime.FP5Report        `json:"report"`
		FingerprintConfig noderuntime.FingerprintConfig `json:"fingerprint_config"`
	}
	if json.NewDecoder(response.Body).Decode(&payload) != nil {
		return cached, fp, nil
	}
	if payload.FingerprintConfig.Seed != 0 || payload.FingerprintConfig.Region.ID != "" {
		fp = payload.FingerprintConfig
	}
	if payload.Report != nil {
		cached = payload.Report
		if encoded, mErr := json.Marshal(payload.Report); mErr == nil {
			_ = s.store.SetSetting("fp5:"+browserID, string(encoded))
		}
	}
	return cached, fp, nil
}

func (s *Server) GetCachedFP5Report(browserID string) (*noderuntime.FP5Report, error) {
	encoded, err := s.store.GetSetting("fp5:" + browserID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var report noderuntime.FP5Report
	if err := json.Unmarshal([]byte(encoded), &report); err != nil {
		return nil, err
	}
	return &report, nil
}

func (s *Server) BatchRunFingerprintCheck(ctx context.Context, browserIDs []string) ([]noderuntime.FP5Report, error) {
	reports := make([]noderuntime.FP5Report, len(browserIDs))
	results := make([]bool, len(browserIDs))
	errorsByIndex := make([]error, len(browserIDs))
	semaphore := make(chan struct{}, 4)
	var group sync.WaitGroup
	for index, browserID := range browserIDs {
		browser, err := s.store.GetBrowser(browserID)
		if err != nil {
			errorsByIndex[index] = err
			continue
		}
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		if snapshot.RunState != "running" {
			continue
		}
		group.Add(1)
		go func(index int, browserID string) {
			defer group.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				errorsByIndex[index] = ctx.Err()
				return
			}
			defer func() { <-semaphore }()
			report, err := s.RunFingerprintCheck(ctx, browserID)
			if err != nil {
				errorsByIndex[index] = err
				return
			}
			reports[index] = report
			results[index] = true
		}(index, browserID)
	}
	group.Wait()
	ordered := make([]noderuntime.FP5Report, 0, len(browserIDs))
	var failures []error
	for index := range browserIDs {
		if results[index] {
			ordered = append(ordered, reports[index])
		}
		if errorsByIndex[index] != nil {
			failures = append(failures, errorsByIndex[index])
		}
	}
	return ordered, errors.Join(failures...)
}

func (s *Server) BuildFingerprintHealth() (FingerprintHealthReport, error) {
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		return FingerprintHealthReport{}, err
	}
	nodes, _ := s.store.ListNodes()
	nodeNames := make(map[string]string, len(nodes))
	nodeGOOS := make(map[string]string, len(nodes))
	for _, node := range nodes {
		nodeNames[node.ID] = node.Name
		nodeGOOS[node.ID] = parseNodeRuntimeCaps(node.CapabilitiesJSON).GOOS
	}
	geoEnabled, geoSource, _ := s.GeoIPStatus()
	proxies, err := s.ListStructuredProxies()
	if err != nil {
		return FingerprintHealthReport{}, err
	}
	report := FingerprintHealthReport{Rows: make([]FingerprintHealthRow, 0, len(browsers))}
	versionCounts := make(map[string]map[string]int)
	for _, browser := range browsers {
		var snapshot browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
		name := snapshot.Name
		if name == "" {
			name = browser.ID
		}
		nodeName := nodeNames[browser.OwnerNodeID]
		if nodeName == "" {
			nodeName = browser.OwnerNodeID
		}
		row := FingerprintHealthRow{BrowserID: browser.ID, BrowserName: name, OwnerNodeID: browser.OwnerNodeID,
			OwnerNodeName: nodeName, RunState: snapshot.RunState, Engine: snapshot.Engine,
			EngineVersion: snapshot.EngineVersion, OS: snapshot.OSPersona, Region: snapshot.RegionName,
			Timezone: snapshot.Timezone, ExpectedCountry: expectedCountry(snapshot.RegionID, snapshot.Timezone),
			NodeGOOS: nodeGOOS[browser.OwnerNodeID], OSPersonaNotice: osPersonaMismatchWarning(nodeGOOS[browser.OwnerNodeID], snapshot.OSPersona),
			DriftReasons: []string{}}
		if proxySummary := strings.TrimSpace(snapshot.ProxySummary); proxySummary != "" && !strings.EqualFold(proxySummary, "direct") {
			row.ProxySummary = proxySummary
		}
		if row.Engine == "" && len(browser.DesiredConfigCipher) != 0 {
			plain, openErr := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
			if openErr == nil {
				var desired centerDispatchedBrowser
				if json.Unmarshal([]byte(plain), &desired) == nil {
					row.Engine = desired.Engine
				}
			}
		}
		if versionCounts[row.Engine] == nil {
			versionCounts[row.Engine] = make(map[string]int)
		}
		versionCounts[row.Engine][row.EngineVersion]++
		for _, proxy := range proxies {
			if !browserReferencesProxy(s, browser, proxy) {
				continue
			}
			row.ProxyName = proxy.Name
			row.ProxyDeclaredCountry = proxy.ExitCountry
			if proxy.LatestProbe != nil {
				row.ProxyDetectedCountry = proxy.LatestProbe.DetectedCountry
			}
			break
		}
		if row.ExpectedCountry != "" && row.ProxyDetectedCountry != "" && row.ExpectedCountry != row.ProxyDetectedCountry {
			row.DriftReasons = append(row.DriftReasons, "proxy country differs from browser region")
			report.Summary.RegionDrift++
		}
		if row.ProxyDeclaredCountry != "" && row.ProxyDetectedCountry != "" && row.ProxyDeclaredCountry != row.ProxyDetectedCountry {
			row.DriftReasons = append(row.DriftReasons, "proxy country differs from declared country")
		}
		row.FP5, err = s.GetCachedFP5Report(browser.ID)
		if err != nil {
			return FingerprintHealthReport{}, err
		}
		running := snapshot.RunState == "running"
		if running {
			report.Summary.Running++
		}
		row.CanProbe = running && s.HasNodeTunnel(browser.OwnerNodeID)
		row.OverallLevel = "ok"
		if !running {
			row.OverallLevel = "stopped"
		}
		if row.FP5 == nil {
			report.Summary.Unmeasured++
			if running {
				row.OverallLevel = "stale"
			}
		}
		if row.FP5 != nil && time.Since(time.Unix(row.FP5.ObservedAt, 0)) > 24*time.Hour && running {
			row.OverallLevel = "stale"
		}
		if len(row.DriftReasons) > 0 || row.FP5 != nil && row.FP5.Level == "error" {
			row.OverallLevel = "risk"
		}
		if row.FP5 != nil && row.FP5.Level == "warn" && row.OverallLevel == "ok" {
			row.OverallLevel = "risk"
		}
		if row.OverallLevel == "ok" {
			report.Summary.Healthy++
		}
		if row.OverallLevel == "risk" {
			report.Summary.Risk++
		}
		report.Rows = append(report.Rows, row)
	}
	report.Summary.Total = len(report.Rows)
	report.Summary.GeoIPEnabled, report.Summary.GeoIPSource = geoEnabled, geoSource
	for engine, versions := range versionCounts {
		if len(versions) > 1 {
			report.Summary.EngineDrift = true
		}
		for version, count := range versions {
			report.Summary.EngineVersions = append(report.Summary.EngineVersions, EngineFleetVersion{Engine: engine, Version: version, Count: count})
		}
	}
	sort.Slice(report.Summary.EngineVersions, func(i, j int) bool {
		if report.Summary.EngineVersions[i].Engine == report.Summary.EngineVersions[j].Engine {
			return report.Summary.EngineVersions[i].Version < report.Summary.EngineVersions[j].Version
		}
		return report.Summary.EngineVersions[i].Engine < report.Summary.EngineVersions[j].Engine
	})
	return report, nil
}

func expectedCountry(regionID, timezone string) string {
	regions := map[string]string{"region-us": "US", "region-us-west": "US", "region-us-central": "US", "region-tw": "TW",
		"region-jp": "JP", "region-cn": "CN", "region-de": "DE", "region-sg": "SG", "region-gb": "GB",
		"region-hk": "HK", "region-kr": "KR", "region-fr": "FR"}
	if country := regions[regionID]; country != "" {
		return country
	}
	zonePrefixes := map[string]string{"America/": "US", "Asia/Taipei": "TW", "Asia/Tokyo": "JP", "Asia/Shanghai": "CN",
		"Europe/Berlin": "DE", "Asia/Singapore": "SG", "Europe/London": "GB", "Asia/Hong_Kong": "HK",
		"Asia/Seoul": "KR", "Europe/Paris": "FR"}
	for prefix, country := range zonePrefixes {
		if strings.HasPrefix(timezone, prefix) {
			return country
		}
	}
	return ""
}
