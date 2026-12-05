package center

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

const (
	nodeJumpProbesSettingKey = "node_jump_probes_json"
	jumpGrantTTL             = 24 * time.Hour
	jumpGrantRenewThreshold  = 12 * time.Hour
	jumpProbeFreshness       = 10 * time.Minute
	jumpResyncCooldown       = 2 * time.Second
)

type NodeJumpProbe struct {
	OK          bool   `json:"ok"`
	DialMs      int64  `json:"dial_ms"`
	JumpAddress string `json:"jump_address"`
	ObservedAt  int64  `json:"observed_at"`
	Error       string `json:"error,omitempty"`
}

type jumpUpstreamPayload struct {
	Protocol           string `json:"protocol"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	UsernameSuffixMode string `json:"username_suffix_mode,omitempty"`
	CAPEM              string `json:"ca_pem,omitempty"`
}

type jumpGrantPayload struct {
	GrantID   string              `json:"grant_id"`
	Secret    string              `json:"secret"`
	BrowserID string              `json:"browser_id,omitempty"`
	ExpiresAt int64               `json:"expires_at"`
	Upstream  jumpUpstreamPayload `json:"upstream"`
}

type centerJumpGrant struct {
	OwnerKey     string
	JumpNodeID   string
	JumpNodeName string
	JumpAddress  string
	GrantID      string
	Secret       string
	BrowserID    string
	RouteSummary string
	Upstream     jumpUpstreamPayload
	ExpiresAt    int64
}

func (s *Server) loadNodeJumpProbes() map[string]map[string]NodeJumpProbe {
	s.jumpMu.Lock()
	defer s.jumpMu.Unlock()
	return s.loadNodeJumpProbesLocked()
}

func (s *Server) loadNodeJumpProbesLocked() map[string]map[string]NodeJumpProbe {
	raw, err := s.store.GetSetting(nodeJumpProbesSettingKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return map[string]map[string]NodeJumpProbe{}
	}
	var parsed map[string]map[string]NodeJumpProbe
	if json.Unmarshal([]byte(raw), &parsed) != nil || parsed == nil {
		return map[string]map[string]NodeJumpProbe{}
	}
	return parsed
}

func (s *Server) saveNodeJumpProbe(fromNodeID, jumpNodeID string, probe NodeJumpProbe) {
	s.jumpMu.Lock()
	defer s.jumpMu.Unlock()
	probes := s.loadNodeJumpProbesLocked()
	if probes[fromNodeID] == nil {
		probes[fromNodeID] = make(map[string]NodeJumpProbe)
	}
	probes[fromNodeID][jumpNodeID] = probe
	if encoded, err := json.Marshal(probes); err == nil {
		_ = s.store.SetSetting(nodeJumpProbesSettingKey, string(encoded))
	}
}

func (s *Server) jumpNodeEndpoint(node sqlstore.CenterNodeRecord, settings NodeDirectSettings) (string, bool) {
	if !settings.AllowProxyJump || !s.HasNodeTunnel(node.ID) {
		return "", false
	}
	mode := settings.DirectMode
	if mode == "" {
		mode = DirectModeManual
	}
	if mode == DirectModeManagedCaddy {
		return "", false
	}
	var caps struct {
		RemoteIP      string `json:"remote_ip"`
		TLSListenAddr string `json:"tls_listen_addr"`
		TLSCertState  string `json:"tls_cert_state"`
	}
	_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &caps)
	if mode == DirectModeManagedBuiltin && (caps.TLSListenAddr == "" || caps.TLSCertState != "ready") {
		return "", false
	}
	directOrigin, _, _, _, _ := s.ResolveNodeDirect(node.ID, settings, caps.RemoteIP)
	parsed, err := url.Parse(directOrigin)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" {
		return "", false
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(parsed.Hostname(), port), true
}

func (s *Server) ProbeNodeToJump(ctx context.Context, fromNodeID, jumpNodeID string) (NodeJumpProbe, error) {
	if fromNodeID == "" || jumpNodeID == "" || fromNodeID == jumpNodeID {
		return NodeJumpProbe{}, errors.New("invalid node pair for jump probe")
	}
	if !s.HasNodeTunnel(fromNodeID) {
		return NodeJumpProbe{}, errors.New("source node tunnel is offline")
	}
	jumpNode, err := s.store.GetNode(jumpNodeID)
	if err != nil {
		return NodeJumpProbe{}, err
	}
	jumpSettings, err := s.NodeDirectConfig(jumpNodeID)
	if err != nil {
		return NodeJumpProbe{}, err
	}
	jumpAddr, ready := s.jumpNodeEndpoint(jumpNode, jumpSettings)
	if !ready {
		return NodeJumpProbe{}, errors.New("jump node is not ready")
	}
	body, err := json.Marshal(struct {
		Address string `json:"address"`
	}{Address: jumpAddr})
	if err != nil {
		return NodeJumpProbe{}, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	resp, err := s.nodeTunnelRequest(probeCtx, fromNodeID, http.MethodPost, "/_center/probe-tcp", bytes.NewReader(body), jsonHeader())
	if err != nil {
		probe := NodeJumpProbe{OK: false, JumpAddress: jumpAddr, ObservedAt: s.now().Unix(), Error: err.Error()}
		s.saveNodeJumpProbe(fromNodeID, jumpNodeID, probe)
		return probe, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err = nodeTunnelHTTPError("node tcp probe", resp)
		probe := NodeJumpProbe{OK: false, JumpAddress: jumpAddr, ObservedAt: s.now().Unix(), Error: err.Error()}
		s.saveNodeJumpProbe(fromNodeID, jumpNodeID, probe)
		return probe, err
	}
	var payload struct {
		OK     bool   `json:"ok"`
		DialMs int64  `json:"dial_ms"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<14)).Decode(&payload); err != nil {
		return NodeJumpProbe{}, err
	}
	probe := NodeJumpProbe{
		OK:          payload.OK,
		DialMs:      payload.DialMs,
		JumpAddress: jumpAddr,
		ObservedAt:  s.now().Unix(),
		Error:       payload.Error,
	}
	s.saveNodeJumpProbe(fromNodeID, jumpNodeID, probe)
	return probe, nil
}

func (s *Server) RefreshJumpProbes(ctx context.Context, force bool) (int, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return 0, err
	}
	onlineNodes := make([]sqlstore.CenterNodeRecord, 0, len(nodes))
	jumpAddresses := make(map[string]string)
	for _, node := range nodes {
		if !s.HasNodeTunnel(node.ID) {
			continue
		}
		onlineNodes = append(onlineNodes, node)
		settings, sErr := s.NodeDirectConfig(node.ID)
		if sErr != nil {
			continue
		}
		if addr, ready := s.jumpNodeEndpoint(node, settings); ready {
			jumpAddresses[node.ID] = addr
		}
	}
	if len(jumpAddresses) == 0 || len(onlineNodes) < 2 {
		return 0, nil
	}
	cached := s.loadNodeJumpProbes()
	nowUnix := s.now().Unix()
	type pair struct {
		fromID string
		jumpID string
	}
	var tasks []pair
	for _, from := range onlineNodes {
		for jumpID, jumpAddr := range jumpAddresses {
			if from.ID == jumpID {
				continue
			}
			if !force {
				if existing, ok := cached[from.ID][jumpID]; ok && existing.JumpAddress == jumpAddr && nowUnix-existing.ObservedAt < int64(jumpProbeFreshness/time.Second) {
					continue
				}
			}
			tasks = append(tasks, pair{fromID: from.ID, jumpID: jumpID})
		}
	}
	if len(tasks) == 0 {
		return 0, nil
	}
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].fromID != tasks[j].fromID {
			return tasks[i].fromID < tasks[j].fromID
		}
		return tasks[i].jumpID < tasks[j].jumpID
	})
	probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var okMu sync.Mutex
	completed := 0
	for _, task := range tasks {
		wg.Add(1)
		go func(t pair) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				return
			}
			if _, pErr := s.ProbeNodeToJump(probeCtx, t.fromID, t.jumpID); pErr == nil {
				okMu.Lock()
				completed++
				okMu.Unlock()
			}
		}(task)
	}
	wg.Wait()
	return completed, nil
}

func (s *Server) jumpCandidatesForNode(proxy StructuredProxy, nodeID string) []JumpRouteCandidate {
	if normalizeProxyRouteMode(proxy.RouteMode) == ProxyRouteDirectOnly {
		return nil
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return nil
	}
	pinnedJumpID := proxy.NodeJumpOverrides[nodeID]
	cached := s.loadNodeJumpProbes()
	fromProbes := cached[nodeID]
	if len(fromProbes) == 0 && pinnedJumpID == "" {
		return nil
	}
	var candidates []JumpRouteCandidate
	for _, jumpNode := range nodes {
		if jumpNode.ID == nodeID {
			continue
		}
		settings, sErr := s.NodeDirectConfig(jumpNode.ID)
		if sErr != nil {
			continue
		}
		jumpAddr, ready := s.jumpNodeEndpoint(jumpNode, settings)
		if !ready {
			continue
		}
		isPinned := pinnedJumpID != "" && jumpNode.ID == pinnedJumpID
		linkMs := int64(0)
		if linkProbe, hasLink := fromProbes[jumpNode.ID]; hasLink && linkProbe.OK && linkProbe.DialMs > 0 && linkProbe.JumpAddress == jumpAddr {
			linkMs = linkProbe.DialMs
		}
		// Jump nodes strictly choose their own direct/alternate path (max 1 jump hop, no loops).
		jumpUpstream := ResolveProxyRoute(proxy, jumpNode.ID, nil)
		jumpUpMs := int64(0)
		if jumpUpstream.HasMetrics && jumpUpstream.SelectedOK && jumpUpstream.SelectedMs > 0 {
			jumpUpMs = jumpUpstream.SelectedMs
		}
		if !isPinned && (linkMs <= 0 || jumpUpMs <= 0) {
			continue
		}
		candidates = append(candidates, JumpRouteCandidate{
			JumpNodeID:    jumpNode.ID,
			JumpNodeName:  jumpNode.Name,
			JumpAddress:   jumpAddr,
			NodeToJumpMs:  linkMs,
			JumpToProxyMs: jumpUpMs,
			OK:            true,
		})
	}
	return candidates
}

func (s *Server) resolveProxyRouteForNode(proxy StructuredProxy, nodeID string) ProxyRouteDecision {
	return ResolveProxyRoute(proxy, nodeID, s.jumpCandidatesForNode(proxy, nodeID))
}

func (s *Server) browserProxyRouteDecision(browser sqlstore.CenterBrowserRecord, nodeID string) (ProxyRouteDecision, bool) {
	if len(browser.DesiredConfigCipher) == 0 {
		return ProxyRouteDecision{}, false
	}
	plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
	if err != nil {
		return ProxyRouteDecision{}, false
	}
	var desired centerDispatchedBrowser
	if err := json.Unmarshal([]byte(plain), &desired); err != nil || desired.GlobalProxyID == "" {
		return ProxyRouteDecision{}, false
	}
	structured, err := s.GetStructuredProxy(desired.GlobalProxyID)
	if err != nil {
		return ProxyRouteDecision{}, false
	}
	return s.resolveProxyRouteForNode(structured, nodeID), true
}

func (s *Server) prepareGlobalProxyForOwner(ownerKey, browserID, proxyID, nodeID string) (string, string, string, ProxyRouteDecision, error) {
	structured, err := s.GetStructuredProxy(proxyID)
	if err != nil {
		return "", "", "", ProxyRouteDecision{}, err
	}
	_, password, err := s.store.GetGlobalProxy(proxyID)
	if err != nil {
		return "", "", "", ProxyRouteDecision{}, err
	}
	decision := s.resolveProxyRouteForNode(structured, nodeID)
	if decision.JumpNodeID != "" {
		jumpURL, jumpCA, ok := s.provisionJumpGrant(ownerKey, browserID, structured, password, decision)
		if ok {
			return jumpURL, structured.UsernameSuffixMode, jumpCA, decision, nil
		}
		// Graceful fallback to non-jump route so browser launch never fails if a jump node just dropped.
		decision = ResolveProxyRoute(structured, nodeID, nil)
	}
	s.revokeJumpGrantForOwner(ownerKey)
	server := fmt.Sprintf("%s://%s", decision.Protocol, net.JoinHostPort(decision.Host, strconv.Itoa(decision.Port)))
	proxyURL, err := globalProxyURL(server, structured.Username, password)
	if err != nil {
		return "", "", "", ProxyRouteDecision{}, err
	}
	return proxyURL, structured.UsernameSuffixMode, decision.CAPEM, decision, nil
}

func (s *Server) prepareBrowserRuntimeProxy(browser sqlstore.CenterBrowserRecord, nodeID string) (*noderuntime.RuntimeProxyOverride, ProxyRouteDecision, bool) {
	if len(browser.DesiredConfigCipher) == 0 {
		s.revokeJumpGrantForOwner("browser:" + browser.ID)
		return nil, ProxyRouteDecision{}, false
	}
	plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
	if err != nil {
		return nil, ProxyRouteDecision{}, false
	}
	var desired centerDispatchedBrowser
	if err := json.Unmarshal([]byte(plain), &desired); err != nil || desired.GlobalProxyID == "" {
		s.revokeJumpGrantForOwner("browser:" + browser.ID)
		return nil, ProxyRouteDecision{}, false
	}
	proxyURL, suffixMode, caPEM, decision, err := s.prepareGlobalProxyForOwner("browser:"+browser.ID, browser.ID, desired.GlobalProxyID, nodeID)
	if err != nil {
		return nil, ProxyRouteDecision{}, false
	}
	if decision.SelectedEndpointID == DefaultProxyEndpointID {
		return nil, decision, true
	}
	return &noderuntime.RuntimeProxyOverride{
		ProxyURL:           proxyURL,
		UsernameSuffixMode: suffixMode,
		CAPEM:              caPEM,
	}, decision, true
}

func (s *Server) provisionJumpGrant(ownerKey, browserID string, proxy StructuredProxy, password string, decision ProxyRouteDecision) (string, string, bool) {
	jumpUpstream := ResolveProxyRoute(proxy, decision.JumpNodeID, nil)
	if jumpUpstream.Host == "" || jumpUpstream.Port < 1 {
		return "", "", false
	}
	grantToken, err := randomToken(12)
	if err != nil {
		return "", "", false
	}
	secret, err := randomToken(24)
	if err != nil {
		return "", "", false
	}
	jumpNodeName := strings.TrimSpace(strings.TrimPrefix(decision.SelectedName, "跳板 "))
	if jumpNodeName == "" {
		if nodeRec, nErr := s.store.GetNode(decision.JumpNodeID); nErr == nil && nodeRec.Name != "" {
			jumpNodeName = nodeRec.Name
		}
	}
	if jumpNodeName == "" {
		jumpNodeName = decision.JumpNodeID
	}
	grant := centerJumpGrant{
		OwnerKey:     ownerKey,
		JumpNodeID:   decision.JumpNodeID,
		JumpNodeName: jumpNodeName,
		JumpAddress:  net.JoinHostPort(decision.Host, strconv.Itoa(decision.Port)),
		GrantID:      "jp" + grantToken,
		Secret:       secret,
		BrowserID:    browserID,
		RouteSummary: decision.Summary,
		ExpiresAt:    s.now().Add(jumpGrantTTL).Unix(),
		Upstream: jumpUpstreamPayload{
			Protocol:           jumpUpstream.Protocol,
			Host:               jumpUpstream.Host,
			Port:               jumpUpstream.Port,
			Username:           proxy.Username,
			Password:           password,
			UsernameSuffixMode: proxy.UsernameSuffixMode,
			CAPEM:              jumpUpstream.CAPEM,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	err = s.pushJumpGrant(ctx, grant)
	cancel()
	if err != nil {
		return "", "", false
	}

	s.jumpMu.Lock()
	previous, hadPrevious := s.activeJumpGrants[ownerKey]
	s.activeJumpGrants[ownerKey] = grant
	s.jumpMu.Unlock()
	if hadPrevious && (previous.JumpNodeID != grant.JumpNodeID || previous.GrantID != grant.GrantID) {
		s.deleteJumpGrantBestEffort(previous)
	}
	proxyURL := "https://" + grant.GrantID + ":" + grant.Secret + "@" + grant.JumpAddress
	return proxyURL, s.cfg.JumpCAPEM, true
}

func (s *Server) pushJumpGrant(ctx context.Context, grant centerJumpGrant) error {
	if !s.HasNodeTunnel(grant.JumpNodeID) {
		return errors.New("jump node tunnel is offline")
	}
	body, err := json.Marshal(jumpGrantPayload{
		GrantID:   grant.GrantID,
		Secret:    grant.Secret,
		BrowserID: grant.BrowserID,
		ExpiresAt: grant.ExpiresAt,
		Upstream:  grant.Upstream,
	})
	if err != nil {
		return err
	}
	resp, err := s.nodeTunnelRequest(ctx, grant.JumpNodeID, http.MethodPut, "/_center/jump/grants", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nodeTunnelHTTPError("push jump grant", resp)
	}
	return nil
}

func (s *Server) deleteJumpGrantBestEffort(grant centerJumpGrant) {
	if grant.JumpNodeID == "" || grant.GrantID == "" || !s.HasNodeTunnel(grant.JumpNodeID) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := s.nodeTunnelRequest(ctx, grant.JumpNodeID, http.MethodDelete, "/_center/jump/grants/"+url.PathEscape(grant.GrantID), nil, nil)
	if err == nil {
		resp.Body.Close()
	}
}

func (s *Server) activeBrowserJumpGrant(browserID string) (centerJumpGrant, bool) {
	s.jumpMu.Lock()
	grant, ok := s.activeJumpGrants["browser:"+browserID]
	s.jumpMu.Unlock()
	if !ok || grant.ExpiresAt <= s.now().Unix() {
		return centerJumpGrant{}, false
	}
	return grant, true
}

func (s *Server) revokeJumpGrantForOwner(ownerKey string) {
	s.jumpMu.Lock()
	grant, ok := s.activeJumpGrants[ownerKey]
	delete(s.activeJumpGrants, ownerKey)
	s.jumpMu.Unlock()
	if ok {
		s.deleteJumpGrantBestEffort(grant)
	}
}

func (s *Server) rebindJumpGrantOwner(fromKey, toKey string) {
	if fromKey == "" || toKey == "" || fromKey == toKey {
		return
	}
	s.jumpMu.Lock()
	grant, ok := s.activeJumpGrants[fromKey]
	if ok {
		delete(s.activeJumpGrants, fromKey)
		grant.OwnerKey = toKey
		s.activeJumpGrants[toKey] = grant
	}
	s.jumpMu.Unlock()
}

func (s *Server) revokeAllGrantsForJumpNode(jumpNodeID string) {
	s.jumpMu.Lock()
	var revoked []centerJumpGrant
	for ownerKey, grant := range s.activeJumpGrants {
		if grant.JumpNodeID == jumpNodeID {
			revoked = append(revoked, grant)
			delete(s.activeJumpGrants, ownerKey)
		}
	}
	s.jumpMu.Unlock()
	for _, grant := range revoked {
		s.deleteJumpGrantBestEffort(grant)
	}
}

func (s *Server) isJumpGrantOwnerAlive(grant centerJumpGrant) bool {
	if strings.HasPrefix(grant.OwnerKey, "browser:") {
		browserID := strings.TrimPrefix(grant.OwnerKey, "browser:")
		browser, err := s.store.GetBrowser(browserID)
		if err != nil {
			return false
		}
		var snap browserSnapshot
		_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snap)
		return snap.RunState == "running" || (snap.RunState == "" && browser.LeaseDeadlineUnix > s.now().Unix())
	}
	if strings.HasPrefix(grant.OwnerKey, "session:") {
		sid := strings.TrimPrefix(grant.OwnerKey, "session:")
		return s.getAutomationSession(sid) != nil
	}
	return false
}

func (s *Server) scheduleJumpGrantResync(jumpNodeID string) {
	now := s.now()
	s.jumpMu.Lock()
	hasMatching := false
	for _, grant := range s.activeJumpGrants {
		if grant.JumpNodeID == jumpNodeID {
			hasMatching = true
			break
		}
	}
	if !hasMatching {
		s.jumpMu.Unlock()
		return
	}
	if last, ok := s.jumpResyncAt[jumpNodeID]; ok && now.Sub(last) < jumpResyncCooldown {
		s.jumpMu.Unlock()
		return
	}
	s.jumpResyncAt[jumpNodeID] = now
	s.jumpMu.Unlock()

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		s.resyncJumpGrantsForNode(jumpNodeID)
	}()
}

func (s *Server) resyncJumpGrantsForNode(jumpNodeID string) {
	settings, err := s.NodeDirectConfig(jumpNodeID)
	if err != nil || !settings.AllowProxyJump {
		s.revokeAllGrantsForJumpNode(jumpNodeID)
		return
	}
	s.jumpMu.Lock()
	var targets []centerJumpGrant
	for _, grant := range s.activeJumpGrants {
		if grant.JumpNodeID == jumpNodeID {
			targets = append(targets, grant)
		}
	}
	s.jumpMu.Unlock()
	for _, grant := range targets {
		if !s.isJumpGrantOwnerAlive(grant) {
			s.revokeJumpGrantForOwner(grant.OwnerKey)
			continue
		}
		grant.ExpiresAt = s.now().Add(jumpGrantTTL).Unix()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		pushErr := s.pushJumpGrant(ctx, grant)
		cancel()
		if pushErr == nil {
			s.jumpMu.Lock()
			if current, ok := s.activeJumpGrants[grant.OwnerKey]; ok && current.GrantID == grant.GrantID {
				current.ExpiresAt = grant.ExpiresAt
				s.activeJumpGrants[grant.OwnerKey] = current
			}
			s.jumpMu.Unlock()
		}
	}
}

func (s *Server) renewActiveJumpGrants() {
	now := s.now()
	s.jumpMu.Lock()
	snapshot := make([]centerJumpGrant, 0, len(s.activeJumpGrants))
	for _, grant := range s.activeJumpGrants {
		snapshot = append(snapshot, grant)
	}
	s.jumpMu.Unlock()
	for _, grant := range snapshot {
		if !s.isJumpGrantOwnerAlive(grant) {
			s.revokeJumpGrantForOwner(grant.OwnerKey)
			continue
		}
		if time.Unix(grant.ExpiresAt, 0).Sub(now) > jumpGrantRenewThreshold {
			continue
		}
		grant.ExpiresAt = now.Add(jumpGrantTTL).Unix()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		pushErr := s.pushJumpGrant(ctx, grant)
		cancel()
		if pushErr == nil {
			s.jumpMu.Lock()
			if current, ok := s.activeJumpGrants[grant.OwnerKey]; ok && current.GrantID == grant.GrantID {
				current.ExpiresAt = grant.ExpiresAt
				s.activeJumpGrants[grant.OwnerKey] = current
			}
			s.jumpMu.Unlock()
		}
	}
}

func (s *Server) pushNodeJumpConfig(ctx context.Context, nodeID string, allow bool) error {
	body, err := json.Marshal(struct {
		AllowProxyJump bool `json:"allow_proxy_jump"`
	}{AllowProxyJump: allow})
	if err != nil {
		return err
	}
	resp, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/jump/config", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// Older pre-Phase-3 nodes don't expose /_center/jump/config yet; ignore cleanly when disabled.
		if !allow {
			return nil
		}
		return errors.New("node version does not support proxy jump yet; please upgrade bp-node first")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nodeTunnelHTTPError("node jump config sync", resp)
	}
	return nil
}

type ProxyRouteProbeComparison struct {
	NodeID          string `json:"node_id"`
	NodeName        string `json:"node_name"`
	DirectOK        bool   `json:"direct_ok"`
	DirectDialMs    int64  `json:"direct_dial_ms"`
	DirectLatencyMs int64  `json:"direct_latency_ms"`
	DirectExitIP    string `json:"direct_exit_ip,omitempty"`
	DirectCountry   string `json:"direct_country,omitempty"`
	DirectError     string `json:"direct_error,omitempty"`
	RouteReason     string `json:"route_reason"`
	RouteSummary    string `json:"route_summary"`
	JumpNodeID      string `json:"jump_node_id,omitempty"`
	JumpNodeName    string `json:"jump_node_name,omitempty"`
	JumpProbed      bool   `json:"jump_probed,omitempty"`
	JumpOK          bool   `json:"jump_ok,omitempty"`
	JumpDialMs      int64  `json:"jump_dial_ms,omitempty"`
	JumpLatencyMs   int64  `json:"jump_latency_ms,omitempty"`
	JumpExitIP      string `json:"jump_exit_ip,omitempty"`
	JumpCountry     string `json:"jump_country,omitempty"`
	JumpError       string `json:"jump_error,omitempty"`
	EndToEndDeltaMs int64  `json:"end_to_end_delta_ms,omitempty"`
}

func (s *Server) testProxyJumpViaNode(ctx context.Context, proxy StructuredProxy, password, fromNodeID string, decision ProxyRouteDecision) (ProxyProbeResult, error) {
	if decision.JumpNodeID == "" || decision.Host == "" || decision.Port < 1 {
		return ProxyProbeResult{}, errors.New("jump target is not configured")
	}
	jumpUpstream := ResolveProxyRoute(proxy, decision.JumpNodeID, nil)
	if jumpUpstream.Host == "" || jumpUpstream.Port < 1 {
		return ProxyProbeResult{}, errors.New("jump upstream endpoint unavailable")
	}
	grantToken, err := randomToken(12)
	if err != nil {
		return ProxyProbeResult{}, err
	}
	secret, err := randomToken(24)
	if err != nil {
		return ProxyProbeResult{}, err
	}
	ephemeralGrant := centerJumpGrant{
		OwnerKey:    "probe:" + fromNodeID + ":" + grantToken,
		JumpNodeID:  decision.JumpNodeID,
		JumpAddress: net.JoinHostPort(decision.Host, strconv.Itoa(decision.Port)),
		GrantID:     "jp" + grantToken,
		Secret:      secret,
		ExpiresAt:   s.now().Add(time.Minute).Unix(),
		Upstream: jumpUpstreamPayload{
			Protocol:           jumpUpstream.Protocol,
			Host:               jumpUpstream.Host,
			Port:               jumpUpstream.Port,
			Username:           proxy.Username,
			Password:           password,
			UsernameSuffixMode: proxy.UsernameSuffixMode,
			CAPEM:              jumpUpstream.CAPEM,
		},
	}
	pushCtx, pushCancel := context.WithTimeout(ctx, 6*time.Second)
	err = s.pushJumpGrant(pushCtx, ephemeralGrant)
	pushCancel()
	if err != nil {
		return ProxyProbeResult{}, err
	}
	defer s.deleteJumpGrantBestEffort(ephemeralGrant)

	encoded, err := json.Marshal(struct {
		Protocol           string `json:"protocol"`
		Host               string `json:"host"`
		Port               int    `json:"port"`
		Username           string `json:"username"`
		Password           string `json:"password"`
		UsernameSuffixMode string `json:"username_suffix_mode"`
		CAPEM              string `json:"ca_pem"`
	}{
		Protocol:           "https",
		Host:               decision.Host,
		Port:               decision.Port,
		Username:           ephemeralGrant.GrantID,
		Password:           ephemeralGrant.Secret,
		UsernameSuffixMode: proxy.UsernameSuffixMode,
		CAPEM:              s.cfg.JumpCAPEM,
	})
	if err != nil {
		return ProxyProbeResult{}, err
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 12*time.Second)
	defer probeCancel()
	resp, err := s.nodeTunnelRequest(probeCtx, fromNodeID, http.MethodPost, "/_center/proxies/test", bytes.NewReader(encoded), jsonHeader())
	if err != nil {
		return ProxyProbeResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ProxyProbeResult{}, nodeTunnelHTTPError("node jump proxy test", resp)
	}
	var remote struct {
		OK        bool   `json:"ok"`
		DialMs    int64  `json:"dial_ms"`
		LatencyMs int64  `json:"latency_ms"`
		ExitIP    string `json:"exit_ip"`
		Error     string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&remote); err != nil {
		return ProxyProbeResult{}, err
	}
	return ProxyProbeResult{
		OK:              remote.OK,
		DialMs:          remote.DialMs,
		LatencyMs:       remote.LatencyMs,
		ExitIP:          remote.ExitIP,
		DetectedCountry: s.Country(remote.ExitIP),
		NodeID:          fromNodeID,
		ObservedAt:      s.now().Unix(),
		Error:           remote.Error,
	}, nil
}

func (s *Server) ProbeProxyRoutingComparison(ctx context.Context, proxyID string, nodeIDs []string, draftRouteMode string, draftOverrides map[string]string, hasDraft bool) ([]ProxyRouteProbeComparison, error) {
	selectedNodes, err := s.resolveOnlineProbeNodes(nodeIDs)
	if err != nil {
		return nil, err
	}
	var normalizedOverrides map[string]string
	if hasDraft {
		normalizedOverrides, err = validateAndNormalizeNodeJumpOverrides(draftOverrides)
		if err != nil {
			return nil, err
		}
	}
	// Run fresh direct/alternate probes on selected nodes (and ensure jump RTT matrix is warm).
	if _, err := s.TestProxyAcrossNodes(ctx, proxyID, nodeIDs); err != nil {
		return nil, err
	}
	proxy, err := s.GetStructuredProxy(proxyID)
	if err != nil {
		return nil, err
	}
	_, password, err := s.store.GetGlobalProxy(proxyID)
	if err != nil {
		return nil, err
	}
	if hasDraft {
		if draftRouteMode != "" {
			proxy.RouteMode = normalizeProxyRouteMode(draftRouteMode)
		}
		proxy.NodeJumpOverrides = normalizedOverrides
	}

	sort.Slice(selectedNodes, func(i, j int) bool {
		if selectedNodes[i].Name != selectedNodes[j].Name {
			return selectedNodes[i].Name < selectedNodes[j].Name
		}
		return selectedNodes[i].ID < selectedNodes[j].ID
	})
	rows := make([]ProxyRouteProbeComparison, len(selectedNodes))
	decisions := make([]ProxyRouteDecision, len(selectedNodes))
	for index, node := range selectedNodes {
		decision := s.resolveProxyRouteForNode(proxy, node.ID)
		decisions[index] = decision
		byEndpoint := nodeEndpointProbeMap(proxy, node.ID)
		directProbe := byEndpoint[DefaultProxyEndpointID]
		row := ProxyRouteProbeComparison{
			NodeID:          node.ID,
			NodeName:        node.Name,
			DirectOK:        directProbe.OK,
			DirectDialMs:    directProbe.DialMs,
			DirectLatencyMs: directProbe.LatencyMs,
			DirectExitIP:    directProbe.ExitIP,
			DirectCountry:   directProbe.DetectedCountry,
			DirectError:     directProbe.Error,
			RouteReason:     decision.Reason,
			RouteSummary:    decision.Summary,
			JumpNodeID:      decision.JumpNodeID,
		}
		if decision.JumpNodeID != "" {
			row.JumpNodeName = strings.TrimSpace(strings.TrimPrefix(decision.SelectedName, "跳板 "))
			if row.JumpNodeName == "" {
				row.JumpNodeName = decision.JumpNodeID
			}
		}
		rows[index] = row
	}

	// Execute real end-to-end jump probes concurrently for any node whose active/draft route uses a jump node.
	jumpCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for index, node := range selectedNodes {
		if decisions[index].JumpNodeID == "" {
			continue
		}
		wg.Add(1)
		go func(index int, nodeID string, decision ProxyRouteDecision) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-jumpCtx.Done():
				rows[index].JumpProbed = true
				rows[index].JumpError = jumpCtx.Err().Error()
				return
			}
			res, jErr := s.testProxyJumpViaNode(jumpCtx, proxy, password, nodeID, decision)
			rows[index].JumpProbed = true
			if jErr != nil {
				rows[index].JumpError = jErr.Error()
				return
			}
			rows[index].JumpOK = res.OK
			rows[index].JumpDialMs = res.DialMs
			rows[index].JumpLatencyMs = res.LatencyMs
			rows[index].JumpExitIP = res.ExitIP
			rows[index].JumpCountry = res.DetectedCountry
			rows[index].JumpError = res.Error
			if res.OK && rows[index].DirectOK && rows[index].DirectLatencyMs > 0 && res.LatencyMs > 0 {
				rows[index].EndToEndDeltaMs = rows[index].DirectLatencyMs - res.LatencyMs
			}
		}(index, node.ID, decisions[index])
	}
	wg.Wait()
	return rows, nil
}
