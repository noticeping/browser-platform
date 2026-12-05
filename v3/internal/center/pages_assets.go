package center

import (
	"browser-platform/v3/internal/fptemplates"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) renderFingerprints(w http.ResponseWriter, csrf string, flash centerSession) {
	records, err := s.store.ListGlobalTemplates()
	if err != nil {
		http.Error(w, "template list unavailable", http.StatusInternalServerError)
		return
	}
	builtinRegions := fptemplates.BuiltinRegions()
	customRegions := s.CustomRegions()
	allRegions := append(append([]fptemplates.RegionTemplate{}, builtinRegions...), customRegions...)
	builtinDisplays := fptemplates.BuiltinDisplays()
	customDisplays := s.CustomDisplays()
	allDisplays := append(append([]fptemplates.DisplayTemplate{}, builtinDisplays...), customDisplays...)
	regionNames := make(map[string]string, len(allRegions))
	regionRows := make([]RegionRowView, 0, len(allRegions))
	for _, item := range builtinRegions {
		regionNames[item.ID] = item.Name + " (" + item.Timezone + ")"
		regionRows = append(regionRows, RegionRowView{ID: item.ID, Name: item.Name, Timezone: item.Timezone, LanguagesCSV: strings.Join(item.Languages, ", ")})
	}
	for _, item := range customRegions {
		regionNames[item.ID] = item.Name + " (" + item.Timezone + ")"
		regionRows = append(regionRows, RegionRowView{ID: item.ID, Name: item.Name, Timezone: item.Timezone, LanguagesCSV: strings.Join(item.Languages, ", "), IsCustom: true})
	}
	displayNames := make(map[string]string, len(allDisplays))
	displayRows := make([]DisplayRowView, 0, len(allDisplays))
	for _, item := range builtinDisplays {
		displayNames[item.ID] = item.Name
		displayRows = append(displayRows, DisplayRowView{ID: item.ID, Name: item.Name, Mode: item.Mode, Width: item.Width, Height: item.Height, DPR: item.DPR})
	}
	for _, item := range customDisplays {
		displayNames[item.ID] = item.Name
		displayRows = append(displayRows, DisplayRowView{ID: item.ID, Name: item.Name, Mode: item.Mode, Width: item.Width, Height: item.Height, DPR: item.DPR, IsCustom: true})
	}
	view := FingerprintsPageView{CSRF: csrf, RegionRows: regionRows, DisplayRows: displayRows, Regions: allRegions, Displays: allDisplays}
	for _, record := range records {
		var cfg globalTemplateConfig
		_ = json.Unmarshal([]byte(record.ConfigJSON), &cfg)
		osLabel := map[string]string{"windows": "Windows", "macos": "macOS", "linux": "Linux"}[cfg.OSPersona]
		if osLabel == "" {
			osLabel = "Windows"
		}
		regLabel := regionNames[cfg.RegionID]
		if regLabel == "" {
			regLabel = cfg.RegionID
		}
		dispLabel := displayNames[cfg.DisplayID]
		if dispLabel == "" {
			dispLabel = cfg.DisplayID
		}
		view.Templates = append(view.Templates, GlobalTemplateRowView{
			ID: record.ID, Name: record.Name, RegionName: regLabel, DisplayName: dispLabel,
			OSPersona: osLabel, UpdatedText: time.Unix(record.UpdatedAt, 0).UTC().Format("2006-01-02 15:04"),
		})
	}
	meta := s.pageMeta(csrf, "fingerprints", "指纹模板", "管理中心全局自定义指纹模板，并新增或维护自定义地区与屏幕规格预设。", "/fingerprints", flash, nil)
	if err := RenderFingerprintsPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func proxyCountryOptions() []PresetChoice {
	return []PresetChoice{
		{ID: "", Name: "不指定 / 自动检测"},
		{ID: "US", Name: "US · 美国"}, {ID: "GB", Name: "GB · 英国"}, {ID: "DE", Name: "DE · 德国"},
		{ID: "FR", Name: "FR · 法国"}, {ID: "NL", Name: "NL · 荷兰"}, {ID: "CA", Name: "CA · 加拿大"},
		{ID: "AU", Name: "AU · 澳大利亚"}, {ID: "JP", Name: "JP · 日本"}, {ID: "SG", Name: "SG · 新加坡"},
		{ID: "KR", Name: "KR · 韩国"}, {ID: "HK", Name: "HK · 中国香港"}, {ID: "TW", Name: "TW · 中国台湾"},
		{ID: "BR", Name: "BR · 巴西"}, {ID: "IN", Name: "IN · 印度"}, {ID: "IT", Name: "IT · 意大利"},
		{ID: "ES", Name: "ES · 西班牙"}, {ID: "SE", Name: "SE · 瑞典"}, {ID: "CH", Name: "CH · 瑞士"},
	}
}

func (s *Server) renderProxies(w http.ResponseWriter, csrf string, flash centerSession) {
	records, err := s.ListStructuredProxies()
	if err != nil {
		http.Error(w, "proxy list unavailable", http.StatusInternalServerError)
		return
	}
	nodes, _ := s.store.ListNodes()
	nodeRows := make([]NodeSummaryRow, 0, len(nodes))
	onlineNodeRows := make([]NodeSummaryRow, 0, len(nodes))
	jumpNodeRows := make([]NodeSummaryRow, 0, len(nodes))
	nodeNameByID := make(map[string]string, len(nodes))
	nodeJumpEnabledByID := make(map[string]bool, len(nodes))
	nodeJumpReadyByID := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		summary := s.nodeSummary(n, 0)
		nodeRows = append(nodeRows, summary)
		nodeNameByID[n.ID] = summary.Name
		nodeJumpEnabledByID[n.ID] = summary.AllowProxyJump
		nodeJumpReadyByID[n.ID] = summary.ProxyJumpReady
		if summary.TunnelOnline {
			onlineNodeRows = append(onlineNodeRows, summary)
		}
		if summary.AllowProxyJump {
			jumpNodeRows = append(jumpNodeRows, summary)
		}
	}
	geoEnabled, geoSource, geoDefault := s.GeoIPStatus()
	view := ProxiesPageView{
		CSRF: csrf, Nodes: nodeRows, OnlineNodes: onlineNodeRows, JumpNodes: jumpNodeRows, AllOnlineNodesID: AllOnlineNodesID,
		GeoIPEnabled: geoEnabled, GeoIPSource: geoSource,
		GeoIPDefault: geoDefault, CountryOptions: proxyCountryOptions(),
	}
	for _, rec := range records {
		protoLabel := strings.ToUpper(rec.Protocol)
		authLabel := "无认证"
		if rec.Auth == "username_password" {
			authLabel = "用户名/密码"
		}
		if rec.Auth == "basic" {
			authLabel = "Basic 认证"
		}
		exitLabel := "动态 IP"
		if rec.ExitIPMode == "fixed" {
			exitLabel = "固定 IP"
		}
		routeMode := normalizeProxyRouteMode(rec.RouteMode)
		routeModeLabel := "自动择优"
		if routeMode == ProxyRouteDirectOnly {
			routeModeLabel = "仅默认入口"
		}
		jumpOverrides := make([]ProxyJumpOverrideView, 0, len(rec.NodeJumpOverrides))
		for fromID, jumpID := range rec.NodeJumpOverrides {
			fromName, fromExists := nodeNameByID[fromID]
			jumpName, jumpExists := nodeNameByID[jumpID]
			if !fromExists || !jumpExists {
				continue
			}
			jumpOverrides = append(jumpOverrides, ProxyJumpOverrideView{
				FromNodeID: fromID, FromNodeName: fromName,
				JumpNodeID: jumpID, JumpNodeName: jumpName,
				JumpEnabled: nodeJumpEnabledByID[jumpID],
				JumpReady:   nodeJumpReadyByID[jumpID],
			})
		}
		sort.Slice(jumpOverrides, func(i, j int) bool {
			if jumpOverrides[i].FromNodeName != jumpOverrides[j].FromNodeName {
				return jumpOverrides[i].FromNodeName < jumpOverrides[j].FromNodeName
			}
			return jumpOverrides[i].FromNodeID < jumpOverrides[j].FromNodeID
		})
		row := GlobalProxyRowView{
			ID: rec.ID, Name: rec.Name, Protocol: rec.Protocol, ProtocolLabel: protoLabel,
			Auth: rec.Auth, AuthLabel: authLabel, Host: rec.Host, Port: rec.Port, Server: rec.Server,
			Username: rec.Username, HasPassword: rec.HasPassword, ExitIPMode: rec.ExitIPMode,
			ExitIPModeLabel: exitLabel, ExitCountry: rec.ExitCountry,
			UsernameSuffixMode: rec.UsernameSuffixMode, IsStickyResin: rec.UsernameSuffixMode == "dot",
			CAPEM: rec.CAPEM, State: rec.State, IsActive: rec.State != "disabled",
			RouteMode: routeMode, RouteModeLabel: routeModeLabel, AlternateEndpoints: rec.AlternateEndpoints,
			JumpOverrides:       jumpOverrides,
			UpdatedText:         time.Unix(rec.UpdatedAt, 0).UTC().Format("2006-01-02 15:04"),
			ReferencingBrowsers: rec.ReferencingBrowsers,
		}
		probedNodeIDs := make(map[string]struct{}, len(rec.NodeProbes)+len(rec.EndpointProbes)+len(rec.NodeJumpOverrides))
		for nodeID := range rec.NodeProbes {
			probedNodeIDs[nodeID] = struct{}{}
		}
		for nodeID := range rec.EndpointProbes {
			probedNodeIDs[nodeID] = struct{}{}
		}
		for nodeID := range rec.NodeJumpOverrides {
			probedNodeIDs[nodeID] = struct{}{}
		}
		nodeProbes := make([]ProxyNodeProbeView, 0, len(probedNodeIDs))
		var latestSummary *ProxyProbeResult
		for nodeID := range probedNodeIDs {
			nodeName, exists := nodeNameByID[nodeID]
			if !exists {
				continue
			}
			decision := s.resolveProxyRouteForNode(rec, nodeID)
			byEndpoint := nodeEndpointProbeMap(rec, nodeID)
			probe, hasSelected := byEndpoint[decision.SelectedEndpointID]
			if !hasSelected {
				probe, hasSelected = byEndpoint[DefaultProxyEndpointID]
			}
			if !hasSelected && decision.Reason != "pinned_jump" {
				continue
			}
			displayOK := probe.OK
			displayDial := probe.DialMs
			displayLatency := probe.LatencyMs
			if decision.JumpNodeID != "" {
				displayOK = decision.SelectedOK
				displayDial = 0
				displayLatency = 0
				if decision.HasMetrics {
					displayDial = decision.SelectedMs
					displayLatency = decision.SelectedMs
				}
			}
			tone := ""
			if !displayOK {
				tone = "danger"
			}
			if displayOK && displayLatency > 0 && displayLatency < 120 {
				tone = "success"
			}
			if displayOK && displayLatency >= 250 {
				tone = "warning"
			}
			if displayOK && decision.Reason == "pinned_jump" && displayLatency == 0 {
				tone = "info"
			}
			timeText := ""
			if probe.ObservedAt > 0 {
				timeText = time.Unix(probe.ObservedAt, 0).UTC().Format("01-02 15:04")
			}
			selectedName := ""
			if decision.SelectedEndpointID != DefaultProxyEndpointID && !strings.HasPrefix(decision.SelectedEndpointID, "jump:") {
				selectedName = decision.SelectedName
			}
			if decision.JumpNodeID != "" {
				jumpName := nodeNameByID[decision.JumpNodeID]
				if jumpName == "" {
					jumpName = decision.JumpNodeID
				}
				selectedName = "跳板 " + jumpName
				if decision.Reason == "pinned_jump" {
					selectedName = "指定跳板 " + jumpName
				}
			}
			detailTitle := buildProxyNodeDetailTitle(nodeName, decision, probe, rec, byEndpoint, timeText)
			nodeProbes = append(nodeProbes, ProxyNodeProbeView{
				NodeID: nodeID, NodeName: nodeName, OK: displayOK, DialMs: displayDial,
				LatencyMs: displayLatency, Tone: tone, SelectedName: selectedName,
				RouteReason: decision.Reason, RouteSummary: decision.Summary, DetailTitle: detailTitle,
				ExitIP: probe.ExitIP, DetectedCountry: probe.DetectedCountry,
				CountryMismatch: probe.CountryMismatch, TimeText: timeText, Error: probe.Error,
			})
			if hasSelected && (latestSummary == nil || (probe.OK && !latestSummary.OK) || (probe.OK == latestSummary.OK && probe.ObservedAt >= latestSummary.ObservedAt)) {
				copied := probe
				copied.NodeName = nodeName
				latestSummary = &copied
			}
		}
		sort.Slice(nodeProbes, func(i, j int) bool {
			if nodeProbes[i].OK != nodeProbes[j].OK {
				return nodeProbes[i].OK
			}
			if nodeProbes[i].OK && nodeProbes[i].LatencyMs != nodeProbes[j].LatencyMs {
				return nodeProbes[i].LatencyMs < nodeProbes[j].LatencyMs
			}
			if nodeProbes[i].NodeName != nodeProbes[j].NodeName {
				return nodeProbes[i].NodeName < nodeProbes[j].NodeName
			}
			return nodeProbes[i].NodeID < nodeProbes[j].NodeID
		})
		row.NodeProbes = nodeProbes
		if latestSummary != nil {
			row.HasProbe = true
			row.ProbeOK = latestSummary.OK
			row.ProbeDialMs = latestSummary.DialMs
			row.ProbeLatencyMs = latestSummary.LatencyMs
			row.ProbeExitIP = latestSummary.ExitIP
			row.ProbeCountry = latestSummary.DetectedCountry
			row.ProbeMismatch = latestSummary.CountryMismatch
			row.ProbeNodeName = latestSummary.NodeName
			if latestSummary.ObservedAt > 0 {
				row.ProbeTimeText = time.Unix(latestSummary.ObservedAt, 0).UTC().Format("01-02 15:04")
			}
			row.ProbeError = latestSummary.Error
		}
		view.Proxies = append(view.Proxies, row)
	}
	meta := s.pageMeta(csrf, "proxies", "网络代理", "集中管理加密存储的结构化代理池（支持 SOCKS5/HTTP/HTTPS、Resin 粘性账号及多节点实测巡检与 GeoIP 核验）。", "/proxies", flash, nil)
	if err := RenderProxiesPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) saveGlobalTemplate(w http.ResponseWriter, r *http.Request, sessionID string) {
	region, regionOK := s.FindRegion(r.FormValue("region_id"))
	display, displayOK := s.FindDisplay(r.FormValue("display_id"))
	if strings.TrimSpace(r.FormValue("name")) == "" || !regionOK || !displayOK {
		s.setFlash(sessionID, "模板名称或预设无效", "danger")
		http.Redirect(w, r, "/fingerprints", http.StatusSeeOther)
		return
	}
	osPersona := r.FormValue("os_persona")
	if osPersona != "macos" && osPersona != "linux" {
		osPersona = "windows"
	}
	configJSON, _ := json.Marshal(globalTemplateConfig{RegionID: region.ID, DisplayID: display.ID, OSPersona: osPersona})
	id, err := randomToken(12)
	if err != nil {
		http.Error(w, "template ID generation failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.SaveGlobalTemplate(id, strings.TrimSpace(r.FormValue("name")), string(configJSON)); err != nil {
		http.Error(w, "template save failed", http.StatusInternalServerError)
		return
	}
	s.setFlash(sessionID, "全局指纹模板已保存", "success")
	http.Redirect(w, r, "/fingerprints", http.StatusSeeOther)
}

func (s *Server) saveCustomRegionAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	region := fptemplates.RegionTemplate{
		ID:        strings.TrimSpace(r.FormValue("id")),
		Name:      strings.TrimSpace(r.FormValue("name")),
		Timezone:  strings.TrimSpace(r.FormValue("timezone")),
		Languages: splitTags(r.FormValue("languages")),
	}
	if err := s.SaveCustomRegion(region); err != nil {
		s.setFlash(sessionID, "保存自定义地区失败（ID 须为小写字母开头的 2-64 位字母数字横杠，且不能与内置 ID 冲突）："+err.Error(), "danger")
		http.Redirect(w, r, "/fingerprints?tab=regions", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("自定义地区「%s」已保存，新建或编辑浏览器时可立即选用", region.Name), "success")
	http.Redirect(w, r, "/fingerprints?tab=regions", http.StatusSeeOther)
}

func (s *Server) saveCustomDisplayAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	width, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("width")))
	height, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("height")))
	mode := strings.TrimSpace(r.FormValue("mode"))
	dpr := strings.TrimSpace(r.FormValue("dpr"))
	if mode == "auto" {
		dpr = "system"
	}
	display := fptemplates.DisplayTemplate{
		ID:     strings.TrimSpace(r.FormValue("id")),
		Name:   strings.TrimSpace(r.FormValue("name")),
		Mode:   mode,
		Width:  width,
		Height: height,
		DPR:    dpr,
	}
	if err := s.SaveCustomDisplay(display); err != nil {
		s.setFlash(sessionID, "保存自定义屏幕失败（宽 640-3840、高 480-2160，自适应模式须为 system，固定模式须为 fixed-1/2/3）："+err.Error(), "danger")
		http.Redirect(w, r, "/fingerprints?tab=displays", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("自定义屏幕「%s」已保存，新建或编辑浏览器时可立即选用", display.Name), "success")
	http.Redirect(w, r, "/fingerprints?tab=displays", http.StatusSeeOther)
}

func buildProxyNodeDetailTitle(nodeName string, decision ProxyRouteDecision, selected ProxyProbeResult, rec StructuredProxy, byEndpoint map[string]ProxyProbeResult, timeText string) string {
	lines := make([]string, 0, 2+len(rec.AlternateEndpoints))
	if decision.JumpNodeID != "" {
		line := fmt.Sprintf("节点 %s · %s", nodeName, decision.Summary)
		if selected.ExitIP != "" {
			line += " · 出口 " + selected.ExitIP
		}
		if timeText != "" {
			line += " · " + timeText
		}
		lines = append(lines, line)
	}
	if decision.JumpNodeID == "" && selected.OK {
		line := fmt.Sprintf("节点 %s · %s · 端到端 %d ms · 纯建连 %d ms", nodeName, decision.Summary, selected.LatencyMs, selected.DialMs)
		if selected.ExitIP != "" {
			line += " · 出口 " + selected.ExitIP
		}
		if timeText != "" {
			line += " · " + timeText
		}
		lines = append(lines, line)
	}
	if decision.JumpNodeID == "" && !selected.OK {
		line := fmt.Sprintf("节点 %s · 测通失败：%s", nodeName, selected.Error)
		if timeText != "" {
			line += " · " + timeText
		}
		lines = append(lines, line)
	}
	if len(rec.AlternateEndpoints) == 0 {
		return strings.Join(lines, "\n")
	}
	if defProbe, ok := byEndpoint[DefaultProxyEndpointID]; ok {
		if defProbe.OK {
			lines = append(lines, fmt.Sprintf("默认入口：%d ms（纯建连 %d ms）", defProbe.LatencyMs, defProbe.DialMs))
		}
		if !defProbe.OK {
			lines = append(lines, fmt.Sprintf("默认入口：失败（%s）", defProbe.Error))
		}
	}
	for _, alt := range rec.AlternateEndpoints {
		altProbe, ok := byEndpoint[alt.ID]
		if !ok {
			continue
		}
		name := endpointDisplayName(alt)
		if altProbe.OK {
			lines = append(lines, fmt.Sprintf("备用 %s：%d ms（纯建连 %d ms）", name, altProbe.LatencyMs, altProbe.DialMs))
		}
		if !altProbe.OK {
			lines = append(lines, fmt.Sprintf("备用 %s：失败（%s）", name, altProbe.Error))
		}
	}
	return strings.Join(lines, "\n")
}

func parseAlternateEndpointsForm(r *http.Request) []ProxyEndpoint {
	ids := r.Form["alt_id"]
	names := r.Form["alt_name"]
	protocols := r.Form["alt_protocol"]
	hosts := r.Form["alt_host"]
	ports := r.Form["alt_port"]
	cas := r.Form["alt_ca_pem"]
	count := len(hosts)
	if len(names) > count {
		count = len(names)
	}
	if len(protocols) > count {
		count = len(protocols)
	}
	if len(ports) > count {
		count = len(ports)
	}
	if count == 0 {
		return nil
	}
	fieldAt := func(values []string, index int) string {
		if index >= len(values) {
			return ""
		}
		return strings.TrimSpace(values[index])
	}
	endpoints := make([]ProxyEndpoint, 0, count)
	for index := 0; index < count; index++ {
		host := fieldAt(hosts, index)
		name := fieldAt(names, index)
		portText := fieldAt(ports, index)
		if host == "" && name == "" && portText == "" {
			continue
		}
		port, _ := strconv.Atoi(portText)
		endpoints = append(endpoints, ProxyEndpoint{
			ID:       fieldAt(ids, index),
			Name:     name,
			Protocol: strings.ToLower(fieldAt(protocols, index)),
			Host:     host,
			Port:     port,
			CAPEM:    fieldAt(cas, index),
		})
	}
	return endpoints
}

func parseNodeJumpOverridesForm(r *http.Request) (map[string]string, error) {
	fromNodes := r.Form["jump_from_node"]
	toNodes := r.Form["jump_to_node"]
	count := len(fromNodes)
	if len(toNodes) > count {
		count = len(toNodes)
	}
	if count == 0 {
		return nil, nil
	}
	fieldAt := func(values []string, index int) string {
		if index >= len(values) {
			return ""
		}
		return strings.TrimSpace(values[index])
	}
	overrides := make(map[string]string, count)
	for index := 0; index < count; index++ {
		fromID := fieldAt(fromNodes, index)
		toID := fieldAt(toNodes, index)
		if fromID == "" && toID == "" {
			continue
		}
		if fromID == "" || toID == "" {
			return nil, errors.New("跳板规则需同时选择源节点和目标跳板节点")
		}
		if fromID == toID {
			return nil, errors.New("跳板规则的源节点与目标跳板节点不能相同")
		}
		if _, duplicate := overrides[fromID]; duplicate {
			return nil, errors.New("同一源节点只能配置一条跳板规则")
		}
		overrides[fromID] = toID
	}
	if len(overrides) == 0 {
		return nil, nil
	}
	return overrides, nil
}

func (s *Server) saveGlobalProxy(w http.ResponseWriter, r *http.Request, sessionID string) {
	jumpOverrides, jumpErr := parseNodeJumpOverridesForm(r)
	if jumpErr != nil {
		s.setFlash(sessionID, "保存代理失败："+jumpErr.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	input := StructuredProxyInput{
		ID:                 strings.TrimSpace(r.FormValue("id")),
		Name:               strings.TrimSpace(r.FormValue("name")),
		Protocol:           strings.ToLower(strings.TrimSpace(r.FormValue("protocol"))),
		Auth:               strings.TrimSpace(r.FormValue("auth")),
		Host:               strings.TrimSpace(r.FormValue("host")),
		Username:           strings.TrimSpace(r.FormValue("username")),
		Password:           r.FormValue("password"),
		ExitIPMode:         strings.TrimSpace(r.FormValue("exit_ip_mode")),
		ExitCountry:        strings.ToUpper(strings.TrimSpace(r.FormValue("exit_country"))),
		UsernameSuffixMode: strings.TrimSpace(r.FormValue("username_suffix_mode")),
		CAPEM:              strings.TrimSpace(r.FormValue("ca_pem")),
		State:              strings.TrimSpace(r.FormValue("state")),
		RouteMode:          strings.TrimSpace(r.FormValue("route_mode")),
		AlternateEndpoints: parseAlternateEndpointsForm(r),
		NodeJumpOverrides:  jumpOverrides,
	}
	input.Port, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if rawServer := strings.TrimSpace(r.FormValue("server")); rawServer != "" && input.Host == "" {
		if parsed, err := url.Parse(rawServer); err == nil && parsed.Hostname() != "" {
			input.Protocol = strings.ToLower(parsed.Scheme)
			input.Host = parsed.Hostname()
			input.Port, _ = strconv.Atoi(parsed.Port())
		}
	}
	if input.Auth == "" {
		input.Auth = "none"
		if input.Username != "" || input.Password != "" {
			input.Auth = "username_password"
		}
	}
	if input.ExitIPMode == "" {
		input.ExitIPMode = "dynamic"
	}
	if input.State == "" {
		input.State = "active"
	}
	if _, err := s.SaveStructuredProxy(input); err != nil {
		s.setFlash(sessionID, "保存代理失败："+err.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	s.setFlash(sessionID, fmt.Sprintf("全局加密代理「%s」已保存", input.Name), "success")
	http.Redirect(w, r, "/proxies", http.StatusSeeOther)
}

func parseSelectedNodeIDs(values []string) ([]string, bool) {
	allOnline := false
	ids := make([]string, 0, len(values))
	for _, raw := range values {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if id == AllOnlineNodesID {
			allOnline = true
			continue
		}
		ids = append(ids, id)
	}
	return ids, allOnline
}

func (s *Server) testSingleProxyAction(w http.ResponseWriter, r *http.Request, sessionID, proxyID string) {
	nodeIDs, allOnline := parseSelectedNodeIDs(r.Form["node_id"])
	if wantsJSONResponse(r) {
		if len(nodeIDs) == 0 && !allOnline {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请至少勾选一台在线节点"})
			return
		}
		var draftOverrides map[string]string
		hasDraft := r.FormValue("use_draft") == "1"
		if hasDraft {
			var parseErr error
			draftOverrides, parseErr = parseNodeJumpOverridesForm(r)
			if parseErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": parseErr.Error()})
				return
			}
		}
		targetNodes := nodeIDs
		if allOnline {
			targetNodes = nil
		}
		rows, err := s.ProbeProxyRoutingComparison(r.Context(), proxyID, targetNodes, strings.TrimSpace(r.FormValue("route_mode")), draftOverrides, hasDraft)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Results   []ProxyRouteProbeComparison `json:"results"`
			CheckedAt string                      `json:"checked_at"`
		}{Results: rows, CheckedAt: s.now().UTC().Format("15:04:05 UTC")})
		return
	}
	if len(nodeIDs) == 0 && !allOnline {
		s.setFlash(sessionID, "请选择执行连通性测通的在线节点", "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	if allOnline || len(nodeIDs) > 1 {
		targetNodes := nodeIDs
		if allOnline {
			targetNodes = nil
		}
		results, err := s.TestProxyAcrossNodes(r.Context(), proxyID, targetNodes)
		if err != nil {
			s.setFlash(sessionID, "多节点测通失败："+err.Error(), "danger")
			http.Redirect(w, r, "/proxies", http.StatusSeeOther)
			return
		}
		okCount, failCount := 0, 0
		hasMismatch := false
		nodeSeen := make(map[string]struct{}, len(results))
		var fastest *ProxyProbeResult
		for index := range results {
			item := &results[index]
			if item.NodeID != "" {
				nodeSeen[item.NodeID] = struct{}{}
			}
			if !item.OK {
				failCount++
				continue
			}
			okCount++
			if item.CountryMismatch {
				hasMismatch = true
			}
			if fastest == nil || item.LatencyMs < fastest.LatencyMs {
				fastest = item
			}
		}
		summary := fmt.Sprintf("多节点测通完成：共 %d 台，成功 %d 台，失败 %d 台", len(results), okCount, failCount)
		if len(nodeSeen) > 0 && len(results) > len(nodeSeen) {
			summary = fmt.Sprintf("多节点测通完成：共 %d 台 %d 条入口，成功 %d，失败 %d", len(nodeSeen), len(results), okCount, failCount)
		}
		if fastest != nil {
			label := fastest.NodeName
			if fastest.EndpointName != "" && fastest.EndpointID != DefaultProxyEndpointID {
				label += "·" + fastest.EndpointName
			}
			summary += fmt.Sprintf("（最快 %s %d ms · 建连 %d ms）", label, fastest.LatencyMs, fastest.DialMs)
		}
		tone := "success"
		if okCount == 0 {
			tone = "danger"
		}
		if okCount > 0 && (failCount > 0 || hasMismatch) {
			tone = "warning"
		}
		s.setFlash(sessionID, summary, tone)
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	nodeID := nodeIDs[0]
	if proxy, err := s.GetStructuredProxy(proxyID); err == nil && len(proxy.AlternateEndpoints) > 0 {
		results, probeErr := s.TestProxyAllEndpointsViaNode(r.Context(), proxyID, nodeID)
		if probeErr != nil {
			s.setFlash(sessionID, "代理多入口测通失败："+probeErr.Error(), "danger")
			http.Redirect(w, r, "/proxies", http.StatusSeeOther)
			return
		}
		okCount, failCount := 0, 0
		for _, item := range results {
			if item.OK {
				okCount++
			}
			if !item.OK {
				failCount++
			}
		}
		refreshed, _ := s.GetStructuredProxy(proxyID)
		decision := s.resolveProxyRouteForNode(refreshed, nodeID)
		tone := "success"
		if okCount == 0 {
			tone = "danger"
		}
		if okCount > 0 && failCount > 0 {
			tone = "warning"
		}
		s.setFlash(sessionID, fmt.Sprintf("多入口测通完成（共 %d 入口，成功 %d，失败 %d）：%s", len(results), okCount, failCount, decision.Summary), tone)
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	res, err := s.TestProxyViaNode(r.Context(), proxyID, nodeID)
	if err != nil {
		s.setFlash(sessionID, "代理测通请求失败："+err.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	if !res.OK {
		s.setFlash(sessionID, fmt.Sprintf("代理测通失败（节点 %s）：%s", res.NodeName, res.Error), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	detail := fmt.Sprintf("代理测通成功（%d ms · 建连 %d ms", res.LatencyMs, res.DialMs)
	if res.ExitIP != "" {
		detail += " · 出口 " + res.ExitIP
	}
	if res.DetectedCountry != "" {
		detail += " · " + res.DetectedCountry
	}
	detail += "）"
	tone := "success"
	if res.CountryMismatch {
		detail += "（注意：实测国家与声明出口国家不一致）"
		tone = "warning"
	}
	s.setFlash(sessionID, detail, tone)
	http.Redirect(w, r, "/proxies", http.StatusSeeOther)
}

func (s *Server) batchTestProxiesAction(w http.ResponseWriter, r *http.Request, sessionID string) {
	nodeIDs, allOnline := parseSelectedNodeIDs(r.Form["node_id"])
	if allOnline {
		online, err := s.resolveOnlineProbeNodes(nil)
		if err == nil {
			for _, node := range online {
				nodeIDs = append(nodeIDs, node.ID)
			}
		}
	}
	if len(nodeIDs) == 0 {
		s.setFlash(sessionID, "请至少勾选一台在线节点执行巡检", "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	var ids []string
	if r.FormValue("scope") != "all" {
		ids = r.Form["proxy_ids"]
	}
	results, err := s.BatchTestProxiesAcrossNodes(r.Context(), nodeIDs, ids)
	if err != nil {
		s.setFlash(sessionID, "批量巡检失败："+err.Error(), "danger")
		http.Redirect(w, r, "/proxies", http.StatusSeeOther)
		return
	}
	okCount, failCount := 0, 0
	for _, item := range results {
		if item.OK {
			okCount++
		}
		if !item.OK {
			failCount++
		}
	}
	tone := "success"
	if failCount > 0 {
		tone = "warning"
	}
	s.setFlash(sessionID, fmt.Sprintf("批量代理巡检完成：共 %d 项，成功 %d 项，失败 %d 项", len(results), okCount, failCount), tone)
	http.Redirect(w, r, "/proxies", http.StatusSeeOther)
}
