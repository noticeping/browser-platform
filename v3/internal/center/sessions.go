package center

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

const automationSessionsEnabledKey = "automation_sessions_enabled"

type centerAutomationSession struct {
	NodeID        string
	NodeName      string
	TokenHash     string
	TokenLabel    string
	ConnectSecret string
	Summary       noderuntime.EphemeralSessionSummary
	Recovered     bool
}

type ActiveSessionRow struct {
	SessionID     string
	NodeID        string
	NodeName      string
	Engine        string
	Protocol      string
	DisplayMode   string
	Label         string
	CreatedAt     int64
	ExpiresAt     int64
	RemainingText string
	ActiveClients int
	HasView       bool
	Recovered     bool
}

type automationSessionResponse struct {
	SessionID     string `json:"session_id"`
	NodeID        string `json:"node_id"`
	NodeName      string `json:"node_name"`
	Engine        string `json:"engine"`
	Protocol      string `json:"protocol"`
	DisplayMode   string `json:"display_mode"`
	Label         string `json:"label,omitempty"`
	WSURL         string `json:"ws_url,omitempty"`
	ViewURL       string `json:"view_url,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	ExpiresAt     int64  `json:"expires_at"`
	ActiveClients int    `json:"active_clients"`
}

type automationSessionRequest struct {
	NodeID                 string                       `json:"node_id"`
	Engine                 string                       `json:"engine"`
	Protocol               string                       `json:"protocol"`
	DisplayMode            string                       `json:"display_mode"`
	Label                  string                       `json:"label"`
	OSPersona              string                       `json:"os_persona"`
	RegionID               string                       `json:"region_id"`
	DisplayID              string                       `json:"display_id"`
	Region                 *fptemplates.RegionTemplate  `json:"region"`
	Display                *fptemplates.DisplayTemplate `json:"display"`
	ProxyURL               string                       `json:"proxy_url"`
	GlobalProxyID          string                       `json:"global_proxy_id"`
	ProxyAccount           string                       `json:"proxy_account"`
	TTLSeconds             int                          `json:"ttl_seconds"`
	DisconnectGraceSeconds int                          `json:"disconnect_grace_seconds"`
}

type automationNodeSnapshot struct {
	NodeID           string
	NodeName         string
	Online           bool
	InstalledEngines []string
	AutomationCaps   *noderuntime.AutomationCapabilities
	MaxSessions      int
	TrackedActive    int
	MemTotalMiB      uint64
	MemUsedMiB       uint64
	DiskTotalMiB     uint64
	DiskUsedMiB      uint64
}

type automationSelectionError struct {
	Status  int
	Code    string
	Message string
}

func (s *Server) handleAutomationSessionsAPI(w http.ResponseWriter, r *http.Request) {
	if !s.AutomationSessionsEnabled() {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			_ = s.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
				CreatedAt: s.now().Unix(), RemoteIP: clientIP(r), OK: false,
				ErrorCode: "protocol_disabled", Summary: "automation sessions protocol is disabled",
			})
		}
		writeSessionAPIError(w, http.StatusServiceUnavailable, "protocol_disabled", "automation sessions protocol is disabled")
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
		s.createAutomationSession(w, r)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/"), "/")
	if len(parts) == 2 && validIdentity(parts[0]) && parts[1] == "connect" && r.Method == http.MethodGet {
		s.connectAutomationSession(w, r, parts[0])
		return
	}
	record, ok := s.authenticateAutomationBearer(w, r)
	if !ok {
		return
	}
	if r.URL.Path == "/api/v1/sessions/capabilities" && r.Method == http.MethodGet {
		s.handleAutomationSessionCapabilities(w, record)
		return
	}
	if r.URL.Path == "/api/v1/sessions" && r.Method == http.MethodGet {
		var sessions []automationSessionResponse
		for _, session := range s.automationSessionsForToken(record.TokenHash) {
			sessions = append(sessions, automationSessionView(session, "", ""))
		}
		if sessions == nil {
			sessions = []automationSessionResponse{}
		}
		writeJSON(w, http.StatusOK, struct {
			Sessions []automationSessionResponse `json:"sessions"`
		}{Sessions: sessions})
		return
	}
	parts = strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/"), "/")
	if len(parts) == 1 && validIdentity(parts[0]) {
		s.handleAutomationSessionItem(w, r, record, parts[0])
		return
	}
	if len(parts) == 2 && validIdentity(parts[0]) {
		if parts[1] == "extend" && r.Method == http.MethodPost {
			s.handleAutomationSessionExtend(w, r, record, parts[0])
			return
		}
	}
	writeSessionAPIError(w, http.StatusNotFound, "session_not_found", "session not found")
}

func (s *Server) authenticateAutomationBearer(w http.ResponseWriter, r *http.Request) (sqlstore.CenterMCPTokenRecord, bool) {
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	if authorization == "" {
		writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "bearer token required")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	fields := strings.Fields(authorization)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid bearer token")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	token := fields[1]
	if strings.HasPrefix(token, "bpoa1.") {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			_ = s.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
				CreatedAt: s.now().Unix(), RemoteIP: clientIP(r), OK: false,
				ErrorCode: "forbidden", Summary: "OAuth tokens are not permitted for automation sessions",
			})
		}
		writeSessionAPIError(w, http.StatusForbidden, "forbidden", "OAuth tokens are not permitted for automation sessions")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	if !strings.HasPrefix(token, "bpai1.") {
		writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid bearer token")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	claims, err := s.store.ValidateMCPToken(token)
	if err != nil {
		writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired token")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	record, err := s.store.GetMCPToken(claims.ID)
	if err != nil || record.TokenHash != claims.ID {
		writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired token")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	if !record.AllowAutomationSessions {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			_ = s.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
				CreatedAt: s.now().Unix(), TokenID: record.TokenHash, TokenLabel: record.Label,
				RemoteIP: clientIP(r), OK: false, ErrorCode: "forbidden",
				Summary: "token is not authorized for automation sessions",
			})
		}
		writeSessionAPIError(w, http.StatusForbidden, "forbidden", "token is not authorized for automation sessions")
		return sqlstore.CenterMCPTokenRecord{}, false
	}
	_ = s.store.TouchMCPTokenUsed(record.TokenHash, s.now().Unix())
	return record, true
}

func (s *Server) createAutomationSession(w http.ResponseWriter, r *http.Request) {
	startedAt := time.Now()
	record, ok := s.authenticateAutomationBearer(w, r)
	if !ok {
		return
	}
	remoteIP := clientIP(r)
	var request automationSessionRequest
	selectedNodeID, selectedNodeName := "", ""
	failCreate := func(status int, code, message string) {
		_ = s.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
			CreatedAt: s.now().Unix(), DurationMs: time.Since(startedAt).Milliseconds(),
			TokenID: record.TokenHash, TokenLabel: record.Label,
			NodeID: selectedNodeID, NodeName: selectedNodeName,
			Engine: request.Engine, Protocol: request.Protocol, DisplayMode: request.DisplayMode,
			Label: request.Label, RemoteIP: remoteIP, OK: false, ErrorCode: code, Summary: message,
		})
		writeSessionAPIError(w, status, code, message)
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		failCreate(http.StatusBadRequest, "invalid_request", "invalid session request")
		return
	}
	engine, protocol, err := engines.ResolveAutomationTarget(strings.TrimSpace(request.Engine), strings.TrimSpace(request.Protocol))
	if err != nil {
		failCreate(http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	request.Engine = engine
	request.Protocol = protocol
	request.DisplayMode = strings.TrimSpace(request.DisplayMode)
	if request.DisplayMode == "" {
		request.DisplayMode = "xvnc"
	}
	request.Label = strings.TrimSpace(request.Label)
	if (request.DisplayMode != "xvnc" && request.DisplayMode != "headless") ||
		(request.TTLSeconds != 0 && (request.TTLSeconds < 60 || request.TTLSeconds > 7200)) ||
		request.DisconnectGraceSeconds < 0 || utf8.RuneCountInString(request.Label) > 120 ||
		(request.GlobalProxyID != "" && strings.TrimSpace(request.ProxyURL) != "") {
		failCreate(http.StatusBadRequest, "invalid_request", "invalid session options")
		return
	}
	region, err := s.resolveRegionTemplate(request.RegionID, request.Region)
	if err != nil {
		failCreate(http.StatusBadRequest, "invalid_request", "invalid region")
		return
	}
	display, err := s.resolveDisplayTemplate(request.DisplayID, request.Display)
	if err != nil {
		failCreate(http.StatusBadRequest, "invalid_request", "invalid display")
		return
	}
	proxyURL, suffixMode, caPEM := request.ProxyURL, "", ""
	var selectedGlobalProxy StructuredProxy
	hasGlobalProxy := false
	if request.GlobalProxyID != "" {
		structured, proxyErr := s.GetStructuredProxy(request.GlobalProxyID)
		if proxyErr != nil {
			failCreate(http.StatusBadRequest, "invalid_request", "invalid global proxy")
			return
		}
		selectedGlobalProxy = structured
		hasGlobalProxy = true
	}
	releaseTokenSlot, reserved := s.reserveTokenAutomationSlot(r.Context(), record)
	if !reserved {
		failCreate(http.StatusTooManyRequests, "token_quota_exceeded", "token automation session concurrency limit reached")
		return
	}
	slotReleased := false
	defer func() {
		if !slotReleased {
			releaseTokenSlot()
		}
	}()
	candidates, err := s.automationNodeSnapshots()
	if err != nil {
		failCreate(http.StatusServiceUnavailable, "node_unavailable", "node directory unavailable")
		return
	}
	defaults, _ := s.GetBrowserDefaults()
	minFreeMemMiB, minFreeDiskMiB := defaults.MinFreeMemMiB, defaults.MinFreeDiskMiB
	var proxyAffinity map[string]automationProxyScore
	if hasGlobalProxy && request.NodeID == "" {
		proxyAffinity = buildAutomationProxyAffinity(selectedGlobalProxy, candidates)
	}
	candidate, selectionErr := selectAutomationNodeWithAffinity(candidates, request, minFreeMemMiB, minFreeDiskMiB, proxyAffinity)
	if selectionErr != nil {
		if selectionErr.Code == "quota_exceeded" && s.refreshFullAutomationNodes(r.Context(), candidates, request, minFreeMemMiB, minFreeDiskMiB) {
			candidate, selectionErr = selectAutomationNodeWithAffinity(candidates, request, minFreeMemMiB, minFreeDiskMiB, proxyAffinity)
		}
		if selectionErr != nil {
			failCreate(selectionErr.Status, selectionErr.Code, selectionErr.Message)
			return
		}
	}
	selectedNodeID, selectedNodeName = candidate.NodeID, candidate.NodeName
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		failCreate(http.StatusInternalServerError, "session_start_failed", "session secret generation failed")
		return
	}
	connectSecret := hex.EncodeToString(secretBytes)
	pendingJumpOwner := ""
	if hasGlobalProxy {
		pendingJumpOwner = "pending-session:" + connectSecret[:16]
		resolvedURL, resolvedSuffix, resolvedCA, _, resolveErr := s.prepareGlobalProxyForOwner(pendingJumpOwner, "", request.GlobalProxyID, candidate.NodeID)
		if resolveErr != nil {
			failCreate(http.StatusBadRequest, "invalid_request", "invalid global proxy")
			return
		}
		proxyURL, suffixMode, caPEM = resolvedURL, resolvedSuffix, resolvedCA
	}
	jumpBound := false
	defer func() {
		if pendingJumpOwner != "" && !jumpBound {
			s.revokeJumpGrantForOwner(pendingJumpOwner)
		}
	}()
	requestBody, err := json.Marshal(struct {
		Label                  string                      `json:"label"`
		Engine                 string                      `json:"engine"`
		Protocol               string                      `json:"protocol"`
		DisplayMode            string                      `json:"display_mode"`
		OSPersona              string                      `json:"os_persona"`
		Region                 fptemplates.RegionTemplate  `json:"region"`
		Display                fptemplates.DisplayTemplate `json:"display"`
		ProxyURL               string                      `json:"proxy_url,omitempty"`
		ProxySuffixMode        string                      `json:"proxy_suffix_mode,omitempty"`
		ProxyAccount           string                      `json:"proxy_account,omitempty"`
		ProxyCAPEM             string                      `json:"proxy_ca_pem,omitempty"`
		TTLSeconds             int                         `json:"ttl_seconds"`
		DisconnectGraceSeconds int                         `json:"disconnect_grace_seconds"`
		MaxSessions            int                         `json:"max_sessions"`
		MinFreeMemMiB          *int                        `json:"min_free_mem_mib,omitempty"`
		MinFreeDiskMiB         *int                        `json:"min_free_disk_mib,omitempty"`
	}{request.Label, request.Engine, request.Protocol, request.DisplayMode, request.OSPersona, region, display,
		proxyURL, suffixMode, request.ProxyAccount, caPEM, request.TTLSeconds, request.DisconnectGraceSeconds,
		candidate.MaxSessions, &minFreeMemMiB, &minFreeDiskMiB})
	if err != nil {
		failCreate(http.StatusInternalServerError, "session_start_failed", "session request encoding failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	response, err := s.nodeTunnelRequest(ctx, candidate.NodeID, http.MethodPost, "/_center/sessions", bytes.NewReader(requestBody), jsonHeader())
	if err != nil {
		failCreate(http.StatusBadGateway, "node_unavailable", "selected node is unavailable")
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		failCreate(http.StatusTooManyRequests, "quota_exceeded", "node automation session quota is full")
		return
	}
	if response.StatusCode == http.StatusServiceUnavailable {
		failCreate(http.StatusServiceUnavailable, "insufficient_resources", "selected node does not meet minimum free memory or disk guardrail")
		return
	}
	if response.StatusCode == http.StatusBadRequest {
		failCreate(http.StatusBadRequest, "invalid_request", "node rejected the session request")
		return
	}
	if response.StatusCode != http.StatusCreated {
		failCreate(http.StatusBadGateway, "session_start_failed", "node could not start the session")
		return
	}
	var summary noderuntime.EphemeralSessionSummary
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&summary); err != nil || summary.SessionID == "" {
		failCreate(http.StatusBadGateway, "session_start_failed", "node returned an invalid session")
		return
	}
	session := &centerAutomationSession{NodeID: candidate.NodeID, NodeName: candidate.NodeName, TokenHash: record.TokenHash,
		TokenLabel: record.Label, ConnectSecret: connectSecret, Summary: summary}
	if pendingJumpOwner != "" {
		s.rebindJumpGrantOwner(pendingJumpOwner, "session:"+summary.SessionID)
		jumpBound = true
	}
	s.autoSessMu.Lock()
	s.autoSessions[summary.SessionID] = session
	if record.MaxAutomationSessions > 0 && s.autoTokenInflight[record.TokenHash] > 0 {
		s.autoTokenInflight[record.TokenHash]--
		if s.autoTokenInflight[record.TokenHash] == 0 {
			delete(s.autoTokenInflight, record.TokenHash)
		}
	}
	slotReleased = true
	s.autoSessMu.Unlock()
	_ = s.store.AppendSessionAudit(sqlstore.SessionAuditRecord{
		SessionID: summary.SessionID, CreatedAt: s.now().Unix(),
		TokenID: record.TokenHash, TokenLabel: record.Label,
		NodeID: candidate.NodeID, NodeName: candidate.NodeName,
		Engine: summary.Engine, Protocol: summary.Protocol, DisplayMode: summary.DisplayMode,
		Label: summary.Label, RemoteIP: remoteIP, OK: true,
	})
	wsURL, viewURL := s.automationSessionURLs(session)
	writeJSON(w, http.StatusCreated, automationSessionView(session, wsURL, viewURL))
}

func (s *Server) reserveTokenAutomationSlot(ctx context.Context, record sqlstore.CenterMCPTokenRecord) (func(), bool) {
	if record.MaxAutomationSessions <= 0 {
		return func() {}, true
	}
	tryReserve := func() (bool, map[string]string) {
		s.autoSessMu.Lock()
		defer s.autoSessMu.Unlock()
		active := 0
		idleNodes := make(map[string]string)
		for _, session := range s.autoSessions {
			if session.TokenHash != record.TokenHash {
				continue
			}
			active++
			if session.Summary.ActiveClients == 0 {
				idleNodes[session.NodeID] = session.NodeName
			}
		}
		if active+s.autoTokenInflight[record.TokenHash] < record.MaxAutomationSessions {
			s.autoTokenInflight[record.TokenHash]++
			return true, nil
		}
		return false, idleNodes
	}
	ok, idleNodes := tryReserve()
	if ok {
		return func() { s.releaseTokenInflight(record.TokenHash) }, true
	}
	if len(idleNodes) == 0 {
		return nil, false
	}
	const maxAttempts = 12
	for attempt := 0; attempt < maxAttempts; attempt++ {
		for nodeID, nodeName := range idleNodes {
			s.refreshNodeAutomationSessionsOnce(ctx, nodeID, nodeName)
		}
		ok, idleNodes = tryReserve()
		if ok {
			return func() { s.releaseTokenInflight(record.TokenHash) }, true
		}
		if len(idleNodes) == 0 || attempt == maxAttempts-1 {
			return nil, false
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false
		case <-timer.C:
		}
	}
	return nil, false
}

func (s *Server) releaseTokenInflight(tokenHash string) {
	s.autoSessMu.Lock()
	defer s.autoSessMu.Unlock()
	if s.autoTokenInflight[tokenHash] <= 1 {
		delete(s.autoTokenInflight, tokenHash)
		return
	}
	s.autoTokenInflight[tokenHash]--
}

func (s *Server) refreshNodeAutomationSessionsOnce(ctx context.Context, nodeID, nodeName string) {
	requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	response, err := s.nodeTunnelRequest(requestCtx, nodeID, http.MethodGet, "/_center/sessions", nil, nil)
	if err != nil {
		return
	}
	var result struct {
		Sessions []noderuntime.EphemeralSessionSummary `json:"sessions"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || decodeErr != nil || result.Sessions == nil {
		return
	}
	s.reconcileNodeAutomationSessions(nodeID, nodeName, &noderuntime.AutomationCapabilities{
		ActiveSessions: len(result.Sessions), Sessions: result.Sessions,
	})
}

type automationCapabilitiesResponse struct {
	Enabled    bool                             `json:"enabled"`
	Defaults   automationCapabilityDefaults     `json:"defaults"`
	Guardrails automationCapabilityGuardrails   `json:"guardrails"`
	Token      automationCapabilityToken        `json:"token"`
	Engines    []automationCapabilityEngineInfo `json:"engines"`
	Nodes      []automationCapabilityNodeInfo   `json:"nodes"`
}

type automationCapabilityGuardrails struct {
	MinFreeMemMiB  int `json:"min_free_mem_mib"`
	MinFreeDiskMiB int `json:"min_free_disk_mib"`
}

type automationCapabilityDefaults struct {
	Engine                 string `json:"engine"`
	Protocol               string `json:"protocol"`
	DisplayMode            string `json:"display_mode"`
	TTLSeconds             int    `json:"ttl_seconds"`
	MaxInitialTTLSeconds   int    `json:"max_initial_ttl_seconds"`
	MaxLifetimeSeconds     int    `json:"max_lifetime_seconds"`
	DisconnectGraceSeconds int    `json:"disconnect_grace_seconds"`
}

type automationCapabilityToken struct {
	ActiveSessions    int  `json:"active_sessions"`
	MaxSessions       int  `json:"max_sessions"`
	RemainingSessions *int `json:"remaining_sessions,omitempty"`
}

type automationCapabilityEngineInfo struct {
	Engine         string   `json:"engine"`
	Protocols      []string `json:"protocols"`
	DisplayModes   []string `json:"display_modes"`
	EligibleNodes  int      `json:"eligible_nodes"`
	TotalQuota     int      `json:"total_quota"`
	AvailableQuota int      `json:"available_quota"`
}

type automationCapabilityNodeInfo struct {
	NodeID            string              `json:"node_id"`
	NodeName          string              `json:"node_name"`
	Engines           map[string][]string `json:"engines"`
	DisplayModes      []string            `json:"display_modes"`
	MaxSessions       int                 `json:"max_sessions"`
	ActiveSessions    int                 `json:"active_sessions"`
	AvailableSessions int                 `json:"available_sessions"`
	FreeMemMiB        uint64              `json:"free_mem_mib,omitempty"`
	FreeDiskMiB       uint64              `json:"free_disk_mib,omitempty"`
}

func (s *Server) handleAutomationSessionCapabilities(w http.ResponseWriter, record sqlstore.CenterMCPTokenRecord) {
	candidates, err := s.automationNodeSnapshots()
	if err != nil {
		writeSessionAPIError(w, http.StatusServiceUnavailable, "node_unavailable", "node directory unavailable")
		return
	}
	defaults, _ := s.GetBrowserDefaults()
	minFreeMemMiB, minFreeDiskMiB := defaults.MinFreeMemMiB, defaults.MinFreeDiskMiB
	tokenActive := len(s.automationSessionsForToken(record.TokenHash))
	tokenInfo := automationCapabilityToken{
		ActiveSessions: tokenActive,
		MaxSessions:    record.MaxAutomationSessions,
	}
	if record.MaxAutomationSessions > 0 {
		remaining := record.MaxAutomationSessions - tokenActive
		if remaining < 0 {
			remaining = 0
		}
		tokenInfo.RemainingSessions = &remaining
	}
	type engineAgg struct {
		protocols      map[string]struct{}
		displayModes   map[string]struct{}
		eligibleNodes  int
		totalQuota     int
		availableQuota int
	}
	engineMap := make(map[string]*engineAgg)
	nodeInfos := make([]automationCapabilityNodeInfo, 0, len(candidates))
	for _, candidate := range candidates {
		if !candidate.Online || candidate.MaxSessions <= 0 || candidate.AutomationCaps == nil {
			continue
		}
		nodeEngines := make(map[string][]string)
		for _, installed := range candidate.InstalledEngines {
			protocols := candidate.AutomationCaps.EngineProtocols[installed]
			if len(protocols) == 0 {
				continue
			}
			copied := append([]string(nil), protocols...)
			sort.Strings(copied)
			nodeEngines[installed] = copied
		}
		if len(nodeEngines) == 0 {
			continue
		}
		active := candidate.TrackedActive
		if candidate.AutomationCaps.ActiveSessions > active {
			active = candidate.AutomationCaps.ActiveSessions
		}
		available := candidate.MaxSessions - active
		if available < 0 {
			available = 0
		}
		if !automationNodeHasResources(candidate, minFreeMemMiB, minFreeDiskMiB) {
			available = 0
		}
		modes := append([]string(nil), candidate.AutomationCaps.DisplayModes...)
		sort.Strings(modes)
		nodeInfos = append(nodeInfos, automationCapabilityNodeInfo{
			NodeID:            candidate.NodeID,
			NodeName:          candidate.NodeName,
			Engines:           nodeEngines,
			DisplayModes:      modes,
			MaxSessions:       candidate.MaxSessions,
			ActiveSessions:    active,
			AvailableSessions: available,
			FreeMemMiB:        automationFreeMemory(candidate),
			FreeDiskMiB:       automationFreeDisk(candidate),
		})
		for engineName, protocols := range nodeEngines {
			agg := engineMap[engineName]
			if agg == nil {
				agg = &engineAgg{
					protocols:    make(map[string]struct{}),
					displayModes: make(map[string]struct{}),
				}
				engineMap[engineName] = agg
			}
			agg.eligibleNodes++
			agg.totalQuota += candidate.MaxSessions
			agg.availableQuota += available
			for _, proto := range protocols {
				agg.protocols[proto] = struct{}{}
			}
			for _, mode := range modes {
				agg.displayModes[mode] = struct{}{}
			}
		}
	}
	sort.Slice(nodeInfos, func(i, j int) bool {
		if nodeInfos[i].NodeName != nodeInfos[j].NodeName {
			return nodeInfos[i].NodeName < nodeInfos[j].NodeName
		}
		return nodeInfos[i].NodeID < nodeInfos[j].NodeID
	})
	engineInfos := make([]automationCapabilityEngineInfo, 0, len(engineMap))
	for engineName, agg := range engineMap {
		protocols := make([]string, 0, len(agg.protocols))
		for proto := range agg.protocols {
			protocols = append(protocols, proto)
		}
		sort.Strings(protocols)
		modes := make([]string, 0, len(agg.displayModes))
		for mode := range agg.displayModes {
			modes = append(modes, mode)
		}
		sort.Strings(modes)
		engineInfos = append(engineInfos, automationCapabilityEngineInfo{
			Engine:         engineName,
			Protocols:      protocols,
			DisplayModes:   modes,
			EligibleNodes:  agg.eligibleNodes,
			TotalQuota:     agg.totalQuota,
			AvailableQuota: agg.availableQuota,
		})
	}
	sort.Slice(engineInfos, func(i, j int) bool { return engineInfos[i].Engine < engineInfos[j].Engine })
	writeJSON(w, http.StatusOK, automationCapabilitiesResponse{
		Enabled: true,
		Defaults: automationCapabilityDefaults{
			Engine:                 "chromix",
			Protocol:               "cdp",
			DisplayMode:            "xvnc",
			TTLSeconds:             1800,
			MaxInitialTTLSeconds:   7200,
			MaxLifetimeSeconds:     86400,
			DisconnectGraceSeconds: 60,
		},
		Guardrails: automationCapabilityGuardrails{
			MinFreeMemMiB:  minFreeMemMiB,
			MinFreeDiskMiB: minFreeDiskMiB,
		},
		Token:   tokenInfo,
		Engines: engineInfos,
		Nodes:   nodeInfos,
	})
}

func (s *Server) refreshFullAutomationNodes(ctx context.Context, candidates []automationNodeSnapshot, request automationSessionRequest, minFreeMemMiB, minFreeDiskMiB int) bool {
	const maxAttempts = 12
	for attempt := 0; attempt < maxAttempts; attempt++ {
		available := false
		hasIdleSession := false
		for index := range candidates {
			candidate := candidates[index]
			if request.NodeID != "" && candidate.NodeID != request.NodeID {
				continue
			}
			_, selectionErr := selectAutomationNode([]automationNodeSnapshot{candidate}, request, minFreeMemMiB, minFreeDiskMiB)
			if selectionErr == nil || selectionErr.Code != "quota_exceeded" {
				continue
			}
			requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			response, err := s.nodeTunnelRequest(requestCtx, candidate.NodeID, http.MethodGet, "/_center/sessions", nil, nil)
			if err != nil {
				cancel()
				continue
			}
			var result struct {
				Sessions []noderuntime.EphemeralSessionSummary `json:"sessions"`
			}
			decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
			response.Body.Close()
			cancel()
			if response.StatusCode != http.StatusOK || decodeErr != nil || result.Sessions == nil {
				continue
			}
			s.reconcileNodeAutomationSessions(candidate.NodeID, candidate.NodeName, &noderuntime.AutomationCapabilities{
				ActiveSessions: len(result.Sessions), Sessions: result.Sessions,
			})
			caps := *candidate.AutomationCaps
			caps.ActiveSessions = len(result.Sessions)
			caps.Sessions = result.Sessions
			candidates[index].AutomationCaps = &caps
			candidates[index].TrackedActive = len(result.Sessions)
			if len(result.Sessions) < candidate.MaxSessions {
				available = true
				continue
			}
			for _, summary := range result.Sessions {
				if summary.ActiveClients == 0 {
					hasIdleSession = true
					break
				}
			}
		}
		if available {
			return true
		}
		if !hasIdleSession || attempt == maxAttempts-1 {
			return false
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
	return false
}

func (s *Server) AutomationSessionsEnabled() bool {
	value, _ := s.store.GetSetting(automationSessionsEnabledKey)
	return value != "0"
}

func (s *Server) SetAutomationSessionsEnabled(enabled bool) (int, error) {
	value := "0"
	if enabled {
		value = "1"
	}
	if err := s.store.SetSetting(automationSessionsEnabledKey, value); err != nil {
		return 0, err
	}
	if !enabled {
		return s.RevokeAllAutomationSessions(), nil
	}
	return 0, nil
}

func (s *Server) RevokeAllAutomationSessions() int {
	s.autoSessMu.Lock()
	sessions := make([]centerAutomationSession, 0, len(s.autoSessions))
	for _, session := range s.autoSessions {
		sessions = append(sessions, *session)
	}
	s.autoSessMu.Unlock()
	for _, session := range sessions {
		s.cancelAutomationSessionConnections(session.Summary.SessionID)
	}
	terminated := 0
	for _, session := range sessions {
		sid := session.Summary.SessionID
		if s.HasNodeTunnel(session.NodeID) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			response, err := s.nodeTunnelRequest(ctx, session.NodeID, http.MethodDelete,
				"/_center/sessions/"+url.PathEscape(sid), nil, nil)
			cancel()
			if err == nil {
				if response.StatusCode == http.StatusNoContent {
					terminated++
				}
				response.Body.Close()
			}
		}
		s.autoSessMu.Lock()
		delete(s.autoSessions, sid)
		s.autoSessMu.Unlock()
		_ = s.store.FinishSessionAudit(sid, s.now().Unix(), "protocol_disabled")
	}
	return terminated
}

func (s *Server) handleAutomationSessionItem(w http.ResponseWriter, r *http.Request, record sqlstore.CenterMCPTokenRecord, sid string) {
	session := s.getAutomationSession(sid)
	if session == nil || session.TokenHash != record.TokenHash {
		writeSessionAPIError(w, http.StatusNotFound, "session_not_found", "session not found")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, automationSessionView(session, "", ""))
		return
	}
	if r.Method == http.MethodDelete {
		if err := s.deleteAutomationSession(r.Context(), sid, session, "client_delete"); err != nil {
			writeSessionAPIError(w, http.StatusBadGateway, "node_unavailable", "session node is unavailable")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeSessionAPIError(w, http.StatusBadRequest, "invalid_request", "unsupported session operation")
}

func (s *Server) handleAutomationSessionExtend(w http.ResponseWriter, r *http.Request, record sqlstore.CenterMCPTokenRecord, sid string) {
	session := s.getAutomationSession(sid)
	if session == nil || session.TokenHash != record.TokenHash {
		writeSessionAPIError(w, http.StatusNotFound, "session_not_found", "session not found")
		return
	}
	var request struct {
		ExtendSeconds int `json:"extend_seconds"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request) != nil || request.ExtendSeconds <= 0 {
		writeSessionAPIError(w, http.StatusBadRequest, "invalid_request", "extend_seconds must be positive")
		return
	}
	body, _ := json.Marshal(request)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	response, err := s.nodeTunnelRequest(ctx, session.NodeID, http.MethodPost,
		"/_center/sessions/"+url.PathEscape(sid)+"/extend", bytes.NewReader(body), jsonHeader())
	if err != nil {
		writeSessionAPIError(w, http.StatusBadGateway, "node_unavailable", "session node is unavailable")
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		writeSessionAPIError(w, http.StatusNotFound, "session_not_found", "session not found")
		return
	}
	if response.StatusCode == http.StatusBadRequest {
		writeSessionAPIError(w, http.StatusBadRequest, "invalid_request", "invalid session extension")
		return
	}
	if response.StatusCode != http.StatusOK {
		writeSessionAPIError(w, http.StatusBadGateway, "node_unavailable", "session node is unavailable")
		return
	}
	var summary noderuntime.EphemeralSessionSummary
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&summary) != nil {
		writeSessionAPIError(w, http.StatusBadGateway, "node_unavailable", "node returned an invalid session")
		return
	}
	s.autoSessMu.Lock()
	session.Summary = summary
	s.autoSessMu.Unlock()
	writeJSON(w, http.StatusOK, automationSessionView(session, "", ""))
}

func (s *Server) automationNodeSnapshots() ([]automationNodeSnapshot, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return nil, err
	}
	activeByNode := make(map[string]int)
	s.autoSessMu.Lock()
	for _, session := range s.autoSessions {
		activeByNode[session.NodeID]++
	}
	s.autoSessMu.Unlock()
	snapshots := make([]automationNodeSnapshot, 0, len(nodes))
	for _, node := range nodes {
		var capabilities struct {
			MemTotalMiB  uint64                              `json:"mem_total_mib"`
			MemUsedMiB   uint64                              `json:"mem_used_mib"`
			DiskTotalMiB uint64                              `json:"disk_total_mib"`
			DiskUsedMiB  uint64                              `json:"disk_used_mib"`
			Automation   *noderuntime.AutomationCapabilities `json:"automation_capabilities"`
		}
		_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities)
		settings, err := s.NodeDirectConfig(node.ID)
		if err != nil {
			return nil, err
		}
		installed := parseNodeRuntimeCaps(node.CapabilitiesJSON).InstalledEngines
		installedEngines := make([]string, 0, len(installed))
		for _, engine := range installed {
			installedEngines = append(installedEngines, engine.Engine)
		}
		online := s.HasNodeTunnel(node.ID) || node.LastHeartbeat > 0 && s.now().Unix()-node.LastHeartbeat <= noderuntime.NodeOfflineWindowSeconds(s.EffectiveNodeHeartbeatSeconds(node.ID))
		snapshots = append(snapshots, automationNodeSnapshot{NodeID: node.ID, NodeName: node.Name, Online: online,
			InstalledEngines: installedEngines, AutomationCaps: capabilities.Automation, MaxSessions: settings.MaxEphemeralSessions,
			TrackedActive: activeByNode[node.ID], MemTotalMiB: capabilities.MemTotalMiB, MemUsedMiB: capabilities.MemUsedMiB,
			DiskTotalMiB: capabilities.DiskTotalMiB, DiskUsedMiB: capabilities.DiskUsedMiB})
	}
	return snapshots, nil
}

type automationProxyScore struct {
	HasProbe bool
	OK       bool
	CostMs   int64
}

func buildAutomationProxyAffinity(proxy StructuredProxy, candidates []automationNodeSnapshot) map[string]automationProxyScore {
	scores := make(map[string]automationProxyScore, len(candidates))
	for _, candidate := range candidates {
		costMs, ok, hasProbe := ProxyNodeRouteCost(proxy, candidate.NodeID)
		if !hasProbe {
			continue
		}
		scores[candidate.NodeID] = automationProxyScore{HasProbe: true, OK: ok, CostMs: costMs}
	}
	if len(scores) == 0 {
		return nil
	}
	return scores
}

func selectAutomationNode(candidates []automationNodeSnapshot, request automationSessionRequest, minFreeMemMiB, minFreeDiskMiB int) (automationNodeSnapshot, *automationSelectionError) {
	return selectAutomationNodeWithAffinity(candidates, request, minFreeMemMiB, minFreeDiskMiB, nil)
}

func selectAutomationNodeWithAffinity(candidates []automationNodeSnapshot, request automationSessionRequest, minFreeMemMiB, minFreeDiskMiB int, proxyAffinity map[string]automationProxyScore) (automationNodeSnapshot, *automationSelectionError) {
	if request.NodeID != "" {
		var selected *automationNodeSnapshot
		for index := range candidates {
			if candidates[index].NodeID == request.NodeID {
				selected = &candidates[index]
				break
			}
		}
		if selected == nil || !selected.Online {
			return automationNodeSnapshot{}, &automationSelectionError{http.StatusServiceUnavailable, "node_unavailable", "requested node is unavailable"}
		}
		if selected.MaxSessions <= 0 {
			return automationNodeSnapshot{}, &automationSelectionError{http.StatusForbidden, "forbidden", "automation sessions are disabled for this node"}
		}
		if selected.AutomationCaps == nil || !containsString(selected.AutomationCaps.EngineProtocols[request.Engine], request.Protocol) ||
			!containsString(selected.AutomationCaps.DisplayModes, request.DisplayMode) {
			return automationNodeSnapshot{}, &automationSelectionError{http.StatusUnprocessableEntity, "no_eligible_node", "node does not support the requested engine, protocol, or display mode"}
		}
		if !containsString(selected.InstalledEngines, request.Engine) {
			return automationNodeSnapshot{}, &automationSelectionError{http.StatusUnprocessableEntity, "engine_not_installed", "requested engine is not installed on the node"}
		}
		if automationEffectiveActive(*selected) >= selected.MaxSessions {
			return automationNodeSnapshot{}, &automationSelectionError{http.StatusTooManyRequests, "quota_exceeded", "node automation session quota is full"}
		}
		if !automationNodeHasResources(*selected, minFreeMemMiB, minFreeDiskMiB) {
			return automationNodeSnapshot{}, &automationSelectionError{http.StatusServiceUnavailable, "insufficient_resources", "requested node does not meet minimum free memory or disk guardrail"}
		}
		return *selected, nil
	}
	var base []automationNodeSnapshot
	for _, candidate := range candidates {
		if candidate.Online && candidate.AutomationCaps != nil && candidate.MaxSessions > 0 &&
			containsString(candidate.AutomationCaps.EngineProtocols[request.Engine], request.Protocol) &&
			containsString(candidate.AutomationCaps.DisplayModes, request.DisplayMode) {
			base = append(base, candidate)
		}
	}
	if len(base) == 0 {
		return automationNodeSnapshot{}, &automationSelectionError{http.StatusUnprocessableEntity, "no_eligible_node", "no node supports the requested engine, protocol, and display mode"}
	}
	var withEngine []automationNodeSnapshot
	for _, candidate := range base {
		if containsString(candidate.InstalledEngines, request.Engine) {
			withEngine = append(withEngine, candidate)
		}
	}
	if len(withEngine) == 0 {
		return automationNodeSnapshot{}, &automationSelectionError{http.StatusUnprocessableEntity, "engine_not_installed", "requested engine is not installed on an eligible node"}
	}
	var available []automationNodeSnapshot
	for _, candidate := range withEngine {
		if automationEffectiveActive(candidate) < candidate.MaxSessions {
			available = append(available, candidate)
		}
	}
	if len(available) == 0 {
		return automationNodeSnapshot{}, &automationSelectionError{http.StatusTooManyRequests, "quota_exceeded", "all eligible nodes have reached their automation session quota"}
	}
	var withResources []automationNodeSnapshot
	for _, candidate := range available {
		if automationNodeHasResources(candidate, minFreeMemMiB, minFreeDiskMiB) {
			withResources = append(withResources, candidate)
		}
	}
	if len(withResources) == 0 {
		return automationNodeSnapshot{}, &automationSelectionError{http.StatusServiceUnavailable, "insufficient_resources", "all eligible nodes are below minimum free memory or disk guardrail"}
	}
	available = withResources
	sort.Slice(available, func(i, j int) bool {
		if len(proxyAffinity) > 0 {
			scoreI, hasI := proxyAffinity[available[i].NodeID]
			scoreJ, hasJ := proxyAffinity[available[j].NodeID]
			if hasI && hasJ {
				if scoreI.OK != scoreJ.OK {
					return scoreI.OK
				}
				if scoreI.OK && scoreI.CostMs != scoreJ.CostMs {
					diff := scoreI.CostMs - scoreJ.CostMs
					if diff < 0 {
						diff = -diff
					}
					if diff >= routeHysteresisMinGainMs {
						return scoreI.CostMs < scoreJ.CostMs
					}
				}
			}
			if hasI && !hasJ && !scoreI.OK {
				return false
			}
			if !hasI && hasJ && !scoreJ.OK {
				return true
			}
		}
		activeI, activeJ := automationEffectiveActive(available[i]), automationEffectiveActive(available[j])
		if activeI != activeJ {
			return activeI < activeJ
		}
		freeI, freeJ := automationFreeMemory(available[i]), automationFreeMemory(available[j])
		if freeI != freeJ {
			return freeI > freeJ
		}
		return available[i].NodeID < available[j].NodeID
	})
	return available[0], nil
}

func automationNodeHasResources(candidate automationNodeSnapshot, minFreeMemMiB, minFreeDiskMiB int) bool {
	if minFreeMemMiB > 0 && candidate.MemTotalMiB > 0 && automationFreeMemory(candidate) < uint64(minFreeMemMiB) {
		return false
	}
	if minFreeDiskMiB > 0 && candidate.DiskTotalMiB > 0 && automationFreeDisk(candidate) < uint64(minFreeDiskMiB) {
		return false
	}
	return true
}

func automationFreeDisk(candidate automationNodeSnapshot) uint64 {
	if candidate.DiskTotalMiB <= candidate.DiskUsedMiB {
		return 0
	}
	return candidate.DiskTotalMiB - candidate.DiskUsedMiB
}

func automationEffectiveActive(candidate automationNodeSnapshot) int {
	active := candidate.TrackedActive
	if candidate.AutomationCaps != nil && candidate.AutomationCaps.ActiveSessions > active {
		active = candidate.AutomationCaps.ActiveSessions
	}
	return active
}

func automationFreeMemory(candidate automationNodeSnapshot) uint64 {
	if candidate.MemUsedMiB >= candidate.MemTotalMiB {
		return 0
	}
	return candidate.MemTotalMiB - candidate.MemUsedMiB
}

func (s *Server) resolveRegionTemplate(id string, custom *fptemplates.RegionTemplate) (fptemplates.RegionTemplate, error) {
	if custom != nil {
		if custom.Name == "" || custom.Timezone == "" || len(custom.Languages) == 0 {
			return fptemplates.RegionTemplate{}, errors.New("invalid region")
		}
		return *custom, nil
	}
	if id == "" {
		id = "region-us"
	}
	region, found := s.FindRegion(id)
	if !found {
		return fptemplates.RegionTemplate{}, errors.New("region not found")
	}
	return region, nil
}

func (s *Server) resolveDisplayTemplate(id string, custom *fptemplates.DisplayTemplate) (fptemplates.DisplayTemplate, error) {
	if custom != nil {
		if custom.Name == "" || (custom.Mode != "fixed" && custom.Mode != "auto") || custom.Width < 640 || custom.Width > 3840 ||
			custom.Height < 480 || custom.Height > 2160 || custom.Mode == "auto" && custom.DPR != "system" ||
			custom.Mode == "fixed" && custom.DPR != "fixed-1" && custom.DPR != "fixed-2" && custom.DPR != "fixed-3" {
			return fptemplates.DisplayTemplate{}, errors.New("invalid display")
		}
		return *custom, nil
	}
	if id == "" {
		id = "fixed"
	}
	display, found := s.FindDisplay(id)
	if !found {
		return fptemplates.DisplayTemplate{}, errors.New("display not found")
	}
	return display, nil
}

func (s *Server) getAutomationSession(sid string) *centerAutomationSession {
	s.autoSessMu.Lock()
	defer s.autoSessMu.Unlock()
	session := s.autoSessions[sid]
	if session == nil {
		return nil
	}
	copy := *session
	return &copy
}

func (s *Server) automationSessionsForToken(tokenHash string) []*centerAutomationSession {
	s.autoSessMu.Lock()
	defer s.autoSessMu.Unlock()
	var sessions []*centerAutomationSession
	for _, session := range s.autoSessions {
		if session.TokenHash == tokenHash {
			copy := *session
			sessions = append(sessions, &copy)
		}
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].Summary.CreatedAt > sessions[j].Summary.CreatedAt })
	return sessions
}

func (s *Server) automationSessionURLs(session *centerAutomationSession) (string, string) {
	origin, _ := url.Parse(s.cfg.PanelOrigin)
	origin.Scheme = "ws"
	if s.secureCookie {
		origin.Scheme = "wss"
	}
	origin.Path = "/api/v1/sessions/" + url.PathEscape(session.Summary.SessionID) + "/connect"
	query := make(url.Values)
	query.Set("token", session.ConnectSecret)
	origin.RawQuery = query.Encode()
	viewURL := ""
	if session.Summary.HasView {
		viewURL = strings.TrimRight(s.cfg.PanelOrigin, "/") + "/sessions/" + url.PathEscape(session.Summary.SessionID) + "/view/"
	}
	return origin.String(), viewURL
}

func automationSessionView(session *centerAutomationSession, wsURL, viewURL string) automationSessionResponse {
	summary := session.Summary
	return automationSessionResponse{SessionID: summary.SessionID, NodeID: session.NodeID, NodeName: session.NodeName,
		Engine: summary.Engine, Protocol: summary.Protocol, DisplayMode: summary.DisplayMode, Label: summary.Label,
		WSURL: wsURL, ViewURL: viewURL, CreatedAt: summary.CreatedAt, ExpiresAt: summary.ExpiresAt,
		ActiveClients: summary.ActiveClients}
}

func (s *Server) ListAllAutomationSessions() []ActiveSessionRow {
	nowUnix := s.now().Unix()
	s.autoSessMu.Lock()
	rows := make([]ActiveSessionRow, 0, len(s.autoSessions))
	for _, session := range s.autoSessions {
		summary := session.Summary
		rows = append(rows, ActiveSessionRow{SessionID: summary.SessionID, NodeID: session.NodeID, NodeName: session.NodeName,
			Engine: summary.Engine, Protocol: summary.Protocol, DisplayMode: summary.DisplayMode, Label: summary.Label,
			CreatedAt: summary.CreatedAt, ExpiresAt: summary.ExpiresAt,
			RemainingText: formatSessionRemaining(summary.ExpiresAt, nowUnix),
			ActiveClients: summary.ActiveClients, HasView: summary.HasView, Recovered: session.Recovered})
	}
	s.autoSessMu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].CreatedAt > rows[j].CreatedAt })
	return rows
}

func formatSessionRemaining(expiresAt, nowUnix int64) string {
	if expiresAt <= 0 {
		return "运行中"
	}
	remaining := expiresAt - nowUnix
	if remaining <= 0 {
		return "即将到期"
	}
	if remaining < 60 {
		return "剩余 <1 分钟"
	}
	minutes := (remaining + 30) / 60
	if minutes < 60 {
		return fmt.Sprintf("剩余 %d 分钟", minutes)
	}
	hours := minutes / 60
	remMinutes := minutes % 60
	if remMinutes == 0 {
		return fmt.Sprintf("剩余 %d 小时", hours)
	}
	return fmt.Sprintf("剩余 %d 小时 %d 分钟", hours, remMinutes)
}

func (s *Server) trackedAutomationSessions(nodeID string, reported *noderuntime.AutomationCapabilities) int {
	s.autoSessMu.Lock()
	tracked := 0
	for _, session := range s.autoSessions {
		if session.NodeID == nodeID {
			tracked++
		}
	}
	s.autoSessMu.Unlock()
	if reported != nil && reported.ActiveSessions > tracked {
		return reported.ActiveSessions
	}
	return tracked
}

func (s *Server) reconcileNodeAutomationSessions(nodeID, nodeName string, capabilities *noderuntime.AutomationCapabilities) {
	if capabilities == nil {
		return
	}
	nowUnix := s.now().Unix()
	reported := make(map[string]noderuntime.EphemeralSessionSummary, len(capabilities.Sessions))
	activeIDs := make([]string, 0, len(capabilities.Sessions))
	for _, summary := range capabilities.Sessions {
		reported[summary.SessionID] = summary
		activeIDs = append(activeIDs, summary.SessionID)
	}
	type finishedSession struct {
		sid    string
		reason string
	}
	var finished []finishedSession
	var cancels []context.CancelFunc
	s.autoSessMu.Lock()
	for sid, session := range s.autoSessions {
		if session.NodeID == nodeID {
			if _, found := reported[sid]; !found {
				for _, cancel := range s.autoSessCancels[sid] {
					cancels = append(cancels, cancel)
				}
				delete(s.autoSessCancels, sid)
				delete(s.autoSessions, sid)
				reason := "closed_or_idle"
				if session.Summary.ExpiresAt > 0 && nowUnix >= session.Summary.ExpiresAt {
					reason = "ttl_expired"
				}
				finished = append(finished, finishedSession{sid: sid, reason: reason})
				continue
			}
			session.Summary.ExpiresAt = reported[sid].ExpiresAt
			session.Summary.ActiveClients = reported[sid].ActiveClients
		}
	}
	for sid, summary := range reported {
		if s.autoSessions[sid] == nil {
			s.autoSessions[sid] = &centerAutomationSession{NodeID: nodeID, NodeName: nodeName, Summary: summary, Recovered: true}
		}
	}
	s.autoSessMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	for _, item := range finished {
		_ = s.store.FinishSessionAudit(item.sid, nowUnix, item.reason)
	}
	_ = s.store.FinishMissingNodeSessionAudits(nodeID, activeIDs, nowUnix, "closed_or_idle")
}

func (s *Server) cancelAutomationSessionConnections(sid string) {
	s.autoSessMu.Lock()
	cancels := s.autoSessCancels[sid]
	delete(s.autoSessCancels, sid)
	s.autoSessMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (s *Server) deleteAutomationSession(ctx context.Context, sid string, session *centerAutomationSession, endReason string) error {
	s.cancelAutomationSessionConnections(sid)
	s.revokeJumpGrantForOwner("session:" + sid)
	requestCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	response, err := s.nodeTunnelRequest(requestCtx, session.NodeID, http.MethodDelete,
		"/_center/sessions/"+url.PathEscape(sid), nil, nil)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusNotFound {
		return errors.New("node session deletion failed")
	}
	s.autoSessMu.Lock()
	delete(s.autoSessions, sid)
	s.autoSessMu.Unlock()
	_ = s.store.FinishSessionAudit(sid, s.now().Unix(), endReason)
	return nil
}

func (s *Server) RevokeAutomationSessionsForToken(tokenHash string) {
	nowUnix := s.now().Unix()
	for _, session := range s.automationSessionsForToken(tokenHash) {
		sid := session.Summary.SessionID
		s.cancelAutomationSessionConnections(sid)
		if s.HasNodeTunnel(session.NodeID) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			response, err := s.nodeTunnelRequest(ctx, session.NodeID, http.MethodDelete,
				"/_center/sessions/"+url.PathEscape(sid), nil, nil)
			cancel()
			if err == nil {
				response.Body.Close()
			}
		}
		s.autoSessMu.Lock()
		delete(s.autoSessions, sid)
		s.autoSessMu.Unlock()
		_ = s.store.FinishSessionAudit(sid, nowUnix, "token_revoked")
	}
}

func (s *Server) connectAutomationSession(w http.ResponseWriter, r *http.Request, sid string) {
	if !isCenterWebSocket(r) {
		writeSessionAPIError(w, http.StatusBadRequest, "invalid_request", "websocket upgrade required")
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 0 && (len(origins) != 1 || origins[0] != s.cfg.PanelOrigin) {
		writeSessionAPIError(w, http.StatusForbidden, "forbidden", "websocket origin is not allowed")
		return
	}
	session := s.getAutomationSession(sid)
	if session == nil {
		writeSessionAPIError(w, http.StatusNotFound, "session_not_found", "session not found")
		return
	}
	querySecret := r.URL.Query().Get("token")
	if querySecret == "" {
		owner, ok := s.authenticateAutomationBearer(w, r)
		if !ok {
			return
		}
		if owner.TokenHash != session.TokenHash {
			writeSessionAPIError(w, http.StatusNotFound, "session_not_found", "session not found")
			return
		}
	}
	if querySecret != "" {
		if subtle.ConstantTimeCompare([]byte(querySecret), []byte(session.ConnectSecret)) != 1 || session.ConnectSecret == "" {
			writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid connect token")
			return
		}
		owner, err := s.store.GetMCPToken(session.TokenHash)
		if err != nil || owner.TokenHash != session.TokenHash || !owner.AllowAutomationSessions {
			writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "session token is no longer valid")
			return
		}
		claims, err := s.store.ValidateMCPToken(owner.SecretPlain)
		if err != nil || claims.ID != session.TokenHash {
			writeSessionAPIError(w, http.StatusUnauthorized, "unauthorized", "session token is no longer valid")
			return
		}
		_ = s.store.TouchMCPTokenUsed(owner.TokenHash, s.now().Unix())
	}
	ctx, cancel := context.WithCancel(r.Context())
	s.autoSessMu.Lock()
	if s.autoSessCancels[sid] == nil {
		s.autoSessCancels[sid] = make(map[string]context.CancelFunc)
	}
	connectionID, err := randomToken(16)
	if err != nil {
		s.autoSessMu.Unlock()
		cancel()
		writeSessionAPIError(w, http.StatusInternalServerError, "session_start_failed", "websocket registration failed")
		return
	}
	s.autoSessCancels[sid][connectionID] = cancel
	s.autoSessMu.Unlock()
	defer func() {
		cancel()
		s.autoSessMu.Lock()
		delete(s.autoSessCancels[sid], connectionID)
		if len(s.autoSessCancels[sid]) == 0 {
			delete(s.autoSessCancels, sid)
		}
		s.autoSessMu.Unlock()
	}()
	proxy := &httputil.ReverseProxy{
		Transport: s.nodeTunnelClient(session.NodeID).Transport,
		Director: func(out *http.Request) {
			out.URL.Scheme = "http"
			out.URL.Host = "bp-node"
			out.URL.Path = "/_center/sessions/" + url.PathEscape(sid) + "/connect"
			out.URL.RawPath = ""
			out.URL.RawQuery = ""
			out.Host = "bp-node"
			out.Header.Del("Cookie")
			out.Header.Del("Authorization")
			out.Header.Del("Origin")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeSessionAPIError(w, http.StatusBadGateway, "node_unavailable", "session websocket is unavailable")
		},
	}
	proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) handleAdminSessionRoute(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/sessions/"), "/")
	sessionID, adminSession, ok := s.session(r)
	if !ok {
		target := "/login"
		isViewRoot := len(parts) == 2 || (len(parts) == 3 && (parts[2] == "" || parts[2] == "index.html"))
		if r.Method == http.MethodGet && !isCenterWebSocket(r) && len(parts) >= 2 && parts[0] != "" && parts[1] == "view" && isViewRoot {
			target = loginRedirectWithNext(r)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	if len(parts) == 2 && parts[0] != "" && parts[1] == "stop" && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if r.ParseForm() != nil || r.FormValue("csrf") != adminSession.CSRF {
			http.Error(w, "CSRF validation failed", http.StatusForbidden)
			return
		}
		session := s.getAutomationSession(parts[0])
		if session == nil {
			s.setFlash(sessionID, "临时会话已不存在", "warning")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if err := s.deleteAutomationSession(r.Context(), parts[0], session, "admin_stop"); err != nil {
			s.setFlash(sessionID, "停止临时会话失败：节点不可用", "danger")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		s.setFlash(sessionID, "临时会话已停止", "success")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if len(parts) >= 2 && parts[0] != "" && parts[1] == "view" && r.Method == http.MethodGet {
		if len(parts) == 2 {
			http.Redirect(w, r, "/sessions/"+url.PathEscape(parts[0])+"/view/", http.StatusTemporaryRedirect)
			return
		}
		session := s.getAutomationSession(parts[0])
		if session == nil || !session.Summary.HasView {
			http.NotFound(w, r)
			return
		}
		if isCenterWebSocket(r) {
			origins := r.Header.Values("Origin")
			if len(origins) != 1 || origins[0] != s.cfg.PanelOrigin {
				http.Error(w, "origin forbidden", http.StatusForbidden)
				return
			}
		}
		subpath := strings.Join(parts[2:], "/")
		viewContext := r.Context()
		if isCenterWebSocket(r) {
			var cancel context.CancelFunc
			viewContext, cancel = context.WithCancel(r.Context())
			connectionID, err := randomToken(16)
			if err != nil {
				cancel()
				http.Error(w, "display session unavailable", http.StatusInternalServerError)
				return
			}
			s.autoSessMu.Lock()
			if s.autoSessCancels[parts[0]] == nil {
				s.autoSessCancels[parts[0]] = make(map[string]context.CancelFunc)
			}
			s.autoSessCancels[parts[0]][connectionID] = cancel
			s.autoSessMu.Unlock()
			defer func() {
				cancel()
				s.autoSessMu.Lock()
				delete(s.autoSessCancels[parts[0]], connectionID)
				if len(s.autoSessCancels[parts[0]]) == 0 {
					delete(s.autoSessCancels, parts[0])
				}
				s.autoSessMu.Unlock()
			}()
		}
		proxy := &httputil.ReverseProxy{
			Transport: s.nodeTunnelClient(session.NodeID).Transport,
			Director: func(out *http.Request) {
				out.URL.Scheme = "http"
				out.URL.Host = "bp-node"
				out.URL.Path = "/_center/sessions/" + url.PathEscape(parts[0]) + "/view/" + subpath
				out.URL.RawPath = ""
				out.Host = "bp-node"
				out.Header.Del("Cookie")
				for _, cookie := range r.Cookies() {
					if cookie.Name != "bp_center_session" {
						out.AddCookie(cookie)
					}
				}
			},
			ModifyResponse: func(response *http.Response) error {
				if strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
					response.Header.Set("Cache-Control", "no-store")
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				http.Error(w, "node display unavailable", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, r.WithContext(viewContext))
		return
	}
	http.NotFound(w, r)
}

func writeSessionAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{Code: code, Message: message})
}
