package center

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

const (
	AllOnlineNodesID        = "__all_online__"
	MaxBatchProxyProbeTasks = 24
)

type ProxyProbeResult struct {
	OK              bool   `json:"ok"`
	DialMs          int64  `json:"dial_ms"`
	LatencyMs       int64  `json:"latency_ms"`
	ExitIP          string `json:"exit_ip"`
	DetectedCountry string `json:"detected_country"`
	CountryMismatch bool   `json:"country_mismatch"`
	NodeID          string `json:"node_id"`
	NodeName        string `json:"node_name"`
	EndpointID      string `json:"endpoint_id,omitempty"`
	EndpointName    string `json:"endpoint_name,omitempty"`
	ObservedAt      int64  `json:"observed_at"`
	Error           string `json:"error"`
}

type StructuredProxy struct {
	ID                  string                                 `json:"id"`
	Name                string                                 `json:"name"`
	Protocol            string                                 `json:"protocol"`
	Auth                string                                 `json:"auth"`
	Host                string                                 `json:"host"`
	Port                int                                    `json:"port"`
	Username            string                                 `json:"username"`
	HasPassword         bool                                   `json:"has_password"`
	ExitIPMode          string                                 `json:"exit_ip_mode"`
	ExitCountry         string                                 `json:"exit_country"`
	UsernameSuffixMode  string                                 `json:"username_suffix_mode"`
	CAPEM               string                                 `json:"ca_pem"`
	State               string                                 `json:"state"`
	RouteMode           string                                 `json:"route_mode,omitempty"`
	AlternateEndpoints  []ProxyEndpoint                        `json:"alternate_endpoints,omitempty"`
	NodeJumpOverrides   map[string]string                      `json:"node_jump_overrides,omitempty"`
	UpdatedAt           int64                                  `json:"updated_at"`
	Server              string                                 `json:"server"`
	LatestProbe         *ProxyProbeResult                      `json:"latest_probe,omitempty"`
	NodeProbes          map[string]ProxyProbeResult            `json:"node_probes,omitempty"`
	EndpointProbes      map[string]map[string]ProxyProbeResult `json:"endpoint_probes,omitempty"`
	ReferencingBrowsers []PresetChoice                         `json:"referencing_browsers"`
}

type StructuredProxyInput struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	Protocol           string          `json:"protocol"`
	Auth               string          `json:"auth"`
	Host               string          `json:"host"`
	Port               int             `json:"port"`
	Username           string          `json:"username"`
	Password           string          `json:"password"`
	ExitIPMode         string          `json:"exit_ip_mode"`
	ExitCountry        string          `json:"exit_country"`
	UsernameSuffixMode string          `json:"username_suffix_mode"`
	CAPEM              string          `json:"ca_pem"`
	State              string            `json:"state"`
	RouteMode          string            `json:"route_mode"`
	AlternateEndpoints []ProxyEndpoint   `json:"alternate_endpoints"`
	NodeJumpOverrides  map[string]string `json:"node_jump_overrides,omitempty"`
}

type proxyMetadata struct {
	Protocol           string                                 `json:"protocol"`
	Auth               string                                 `json:"auth"`
	Host               string                                 `json:"host"`
	Port               int                                    `json:"port"`
	ExitIPMode         string                                 `json:"exit_ip_mode"`
	ExitCountry        string                                 `json:"exit_country"`
	UsernameSuffixMode string                                 `json:"username_suffix_mode"`
	CAPEM              string                                 `json:"ca_pem"`
	State              string                                 `json:"state"`
	RouteMode          string                                 `json:"route_mode,omitempty"`
	AlternateEndpoints []ProxyEndpoint                        `json:"alternate_endpoints,omitempty"`
	NodeJumpOverrides  map[string]string                      `json:"node_jump_overrides,omitempty"`
	ConfigVersion      uint64                                 `json:"config_version,omitempty"`
	LatestProbe        *ProxyProbeResult                      `json:"latest_probe,omitempty"`
	NodeProbes         map[string]ProxyProbeResult            `json:"node_probes,omitempty"`
	EndpointProbes     map[string]map[string]ProxyProbeResult `json:"endpoint_probes,omitempty"`
}

func normalizeProxyNodeProbes(meta proxyMetadata) map[string]ProxyProbeResult {
	normalized := make(map[string]ProxyProbeResult, len(meta.NodeProbes))
	for nodeID, entry := range meta.NodeProbes {
		if nodeID == "" || entry.NodeID == "" {
			continue
		}
		if entry.EndpointID == "" {
			entry.EndpointID = DefaultProxyEndpointID
		}
		normalized[nodeID] = entry
	}
	if len(normalized) == 0 && meta.LatestProbe != nil && meta.LatestProbe.NodeID != "" {
		entry := *meta.LatestProbe
		if entry.EndpointID == "" {
			entry.EndpointID = DefaultProxyEndpointID
		}
		normalized[entry.NodeID] = entry
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func normalizeProxyEndpointProbes(meta proxyMetadata) map[string]map[string]ProxyProbeResult {
	normalized := make(map[string]map[string]ProxyProbeResult)
	for nodeID, byEndpoint := range meta.EndpointProbes {
		if nodeID == "" || len(byEndpoint) == 0 {
			continue
		}
		copied := make(map[string]ProxyProbeResult, len(byEndpoint))
		for endpointID, entry := range byEndpoint {
			if endpointID == "" || entry.NodeID == "" {
				continue
			}
			entry.EndpointID = endpointID
			copied[endpointID] = entry
		}
		if len(copied) > 0 {
			normalized[nodeID] = copied
		}
	}
	for nodeID, entry := range normalizeProxyNodeProbes(meta) {
		if normalized[nodeID] == nil {
			normalized[nodeID] = make(map[string]ProxyProbeResult, 1)
		}
		if _, exists := normalized[nodeID][DefaultProxyEndpointID]; !exists {
			entry.EndpointID = DefaultProxyEndpointID
			normalized[nodeID][DefaultProxyEndpointID] = entry
		}
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func validateAndNormalizeAlternateEndpoints(raw []ProxyEndpoint) ([]ProxyEndpoint, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxAlternateProxyEndpoints {
		return nil, fmt.Errorf("at most %d alternate endpoints are allowed", MaxAlternateProxyEndpoints)
	}
	seenIDs := make(map[string]struct{}, len(raw))
	normalized := make([]ProxyEndpoint, 0, len(raw))
	for _, item := range raw {
		protocol := strings.ToLower(strings.TrimSpace(item.Protocol))
		host := strings.TrimSpace(item.Host)
		name := strings.TrimSpace(item.Name)
		caPEM := strings.TrimSpace(item.CAPEM)
		id := strings.TrimSpace(item.ID)
		if (protocol != "socks5" && protocol != "http" && protocol != "https") ||
			host == "" || item.Port < 1 || item.Port > 65535 {
			return nil, errors.New("invalid alternate proxy endpoint")
		}
		if id == DefaultProxyEndpointID {
			return nil, errors.New("alternate endpoint ID cannot be default")
		}
		if id == "" {
			token, err := randomToken(6)
			if err != nil {
				return nil, err
			}
			id = "ep-" + token
		}
		if _, duplicate := seenIDs[id]; duplicate {
			return nil, errors.New("duplicate alternate proxy endpoint ID")
		}
		seenIDs[id] = struct{}{}
		if name == "" {
			name = net.JoinHostPort(host, strconv.Itoa(item.Port))
		}
		normalized = append(normalized, ProxyEndpoint{
			ID: id, Name: name, Protocol: protocol, Host: host, Port: item.Port, CAPEM: caPEM,
		})
	}
	return normalized, nil
}

func alternateEndpointsEqual(a, b []ProxyEndpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if a[index].ID != b[index].ID || a[index].Protocol != b[index].Protocol ||
			a[index].Host != b[index].Host || a[index].Port != b[index].Port || a[index].CAPEM != b[index].CAPEM {
			return false
		}
	}
	return true
}

func cloneAlternateEndpoints(items []ProxyEndpoint) []ProxyEndpoint {
	if len(items) == 0 {
		return nil
	}
	copied := make([]ProxyEndpoint, len(items))
	copy(copied, items)
	return copied
}

func validateAndNormalizeNodeJumpOverrides(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	normalized := make(map[string]string, len(raw))
	for rawFrom, rawJump := range raw {
		fromID := strings.TrimSpace(rawFrom)
		jumpID := strings.TrimSpace(rawJump)
		if fromID == "" && jumpID == "" {
			continue
		}
		if !validIdentity(fromID) || !validIdentity(jumpID) {
			return nil, errors.New("invalid node jump override")
		}
		if fromID == jumpID {
			return nil, errors.New("jump override source and target node cannot be the same")
		}
		normalized[fromID] = jumpID
	}
	if len(normalized) == 0 {
		return nil, nil
	}
	return normalized, nil
}

func cloneNodeJumpOverrides(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	copied := make(map[string]string, len(src))
	for k, v := range src {
		copied[k] = v
	}
	return copied
}

func hydrateProxyMetadata(proxy sqlstore.GlobalProxyRecord, metadata proxyMetadata) (proxyMetadata, error) {
	if metadata.Protocol != "" {
		return metadata, nil
	}
	parsed, err := url.Parse(proxy.Server)
	if err != nil {
		return proxyMetadata{}, err
	}
	metadata.Protocol = parsed.Scheme
	metadata.Host = parsed.Hostname()
	metadata.Port, _ = strconv.Atoi(parsed.Port())
	metadata.Auth = "none"
	if proxy.Username != "" {
		metadata.Auth = "username_password"
	}
	metadata.ExitIPMode = "dynamic"
	metadata.State = "active"
	return metadata, nil
}

func (s *Server) ListStructuredProxies() ([]StructuredProxy, error) {
	proxies, err := s.store.ListGlobalProxies()
	if err != nil {
		return nil, err
	}
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		return nil, err
	}
	result := make([]StructuredProxy, 0, len(proxies))
	for _, proxy := range proxies {
		structured, err := s.GetStructuredProxy(proxy.ID)
		if err != nil {
			return nil, err
		}
		for _, browser := range browsers {
			if browserReferencesProxy(s, browser, structured) {
				var snap browserSnapshot
				_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snap)
				name := snap.Name
				if name == "" {
					name = browser.ID
				}
				structured.ReferencingBrowsers = append(structured.ReferencingBrowsers, PresetChoice{ID: browser.ID, Name: name, Summary: browser.OwnerNodeID})
			}
		}
		result = append(result, structured)
	}
	return result, nil
}

func (s *Server) GetStructuredProxy(id string) (StructuredProxy, error) {
	s.proxyMetaMu.Lock()
	proxy, password, err := s.store.GetGlobalProxy(id)
	if err != nil {
		s.proxyMetaMu.Unlock()
		return StructuredProxy{}, err
	}
	metadataMap, err := s.proxyMetadataMap()
	s.proxyMetaMu.Unlock()
	if err != nil {
		return StructuredProxy{}, err
	}
	metadata, err := hydrateProxyMetadata(proxy, metadataMap[id])
	if err != nil {
		return StructuredProxy{}, err
	}
	var latest *ProxyProbeResult
	if metadata.LatestProbe != nil {
		copied := *metadata.LatestProbe
		latest = &copied
	}
	return StructuredProxy{ID: proxy.ID, Name: proxy.Name, Protocol: metadata.Protocol, Auth: metadata.Auth,
		Host: metadata.Host, Port: metadata.Port, Username: proxy.Username, HasPassword: password != "",
		ExitIPMode: metadata.ExitIPMode, ExitCountry: metadata.ExitCountry, UsernameSuffixMode: metadata.UsernameSuffixMode,
		CAPEM: metadata.CAPEM, State: metadata.State, RouteMode: normalizeProxyRouteMode(metadata.RouteMode),
		AlternateEndpoints: cloneAlternateEndpoints(metadata.AlternateEndpoints),
		NodeJumpOverrides:  cloneNodeJumpOverrides(metadata.NodeJumpOverrides),
		UpdatedAt:          proxy.UpdatedAt, Server: proxy.Server,
		LatestProbe: latest, NodeProbes: normalizeProxyNodeProbes(metadata), EndpointProbes: normalizeProxyEndpointProbes(metadata),
		ReferencingBrowsers: []PresetChoice{}}, nil
}

func (s *Server) SaveStructuredProxy(input StructuredProxyInput) (string, error) {
	if input.RouteMode == "" {
		input.RouteMode = ProxyRouteAuto
	}
	if input.Name == "" || input.Host == "" || input.Port < 1 || input.Port > 65535 ||
		(input.Protocol != "socks5" && input.Protocol != "http" && input.Protocol != "https") ||
		(input.Auth != "none" && input.Auth != "username_password" && input.Auth != "basic") ||
		(input.UsernameSuffixMode != "" && input.UsernameSuffixMode != "dot") ||
		(input.ExitIPMode != "fixed" && input.ExitIPMode != "dynamic") ||
		(input.State != "active" && input.State != "disabled") ||
		(input.RouteMode != ProxyRouteAuto && input.RouteMode != ProxyRouteDirectOnly) ||
		(input.ExitCountry != "" && (len(input.ExitCountry) != 2 || input.ExitCountry[0] < 'A' || input.ExitCountry[0] > 'Z' || input.ExitCountry[1] < 'A' || input.ExitCountry[1] > 'Z')) {
		return "", errors.New("invalid structured proxy")
	}
	if input.Auth == "none" && (input.Username != "" || input.Password != "") {
		return "", errors.New("credentials require proxy authentication")
	}
	alternates, err := validateAndNormalizeAlternateEndpoints(input.AlternateEndpoints)
	if err != nil {
		return "", err
	}
	jumpOverrides, err := validateAndNormalizeNodeJumpOverrides(input.NodeJumpOverrides)
	if err != nil {
		return "", err
	}
	if input.ID == "" {
		id, err := randomToken(12)
		if err != nil {
			return "", err
		}
		input.ID = "px-" + id
	}
	s.proxyMetaMu.Lock()
	defer s.proxyMetaMu.Unlock()
	existing, oldPassword, existingErr := s.store.GetGlobalProxy(input.ID)
	if existingErr != nil && !errors.Is(existingErr, sql.ErrNoRows) {
		return "", existingErr
	}
	hadExisting := existingErr == nil
	password := input.Password
	if password == "" && input.Auth != "none" && hadExisting {
		if input.Username == "" {
			input.Username = existing.Username
		}
		password = oldPassword
	}
	if input.Auth == "none" {
		input.Username, password = "", ""
	}
	metadataMap, err := s.proxyMetadataMap()
	if err != nil {
		return "", err
	}
	existingMeta := metadataMap[input.ID]
	if hadExisting && existingMeta.Protocol == "" {
		existingMeta, _ = hydrateProxyMetadata(existing, existingMeta)
	}
	server := fmt.Sprintf("%s://%s", input.Protocol, net.JoinHostPort(input.Host, strconv.Itoa(input.Port)))
	if err := s.store.SaveGlobalProxy(input.ID, input.Name, server, input.Username, password); err != nil {
		return "", err
	}
	connectionChanged := !hadExisting ||
		existingMeta.Protocol != input.Protocol ||
		existingMeta.Host != input.Host ||
		existingMeta.Port != input.Port ||
		existingMeta.Auth != input.Auth ||
		existing.Username != input.Username ||
		oldPassword != password ||
		existingMeta.UsernameSuffixMode != input.UsernameSuffixMode ||
		existingMeta.CAPEM != input.CAPEM ||
		!alternateEndpointsEqual(existingMeta.AlternateEndpoints, alternates)
	metadata := proxyMetadata{Protocol: input.Protocol, Auth: input.Auth, Host: input.Host, Port: input.Port,
		ExitIPMode: input.ExitIPMode, ExitCountry: input.ExitCountry, UsernameSuffixMode: input.UsernameSuffixMode,
		CAPEM: input.CAPEM, State: input.State, RouteMode: input.RouteMode, AlternateEndpoints: alternates,
		NodeJumpOverrides: jumpOverrides, ConfigVersion: existingMeta.ConfigVersion}
	if connectionChanged {
		metadata.ConfigVersion = existingMeta.ConfigVersion + 1
	}
	if !connectionChanged {
		if probes := normalizeProxyNodeProbes(existingMeta); len(probes) > 0 {
			for nodeID, probe := range probes {
				probe.CountryMismatch = metadata.ExitCountry != "" && probe.DetectedCountry != "" && metadata.ExitCountry != probe.DetectedCountry
				probes[nodeID] = probe
			}
			metadata.NodeProbes = probes
		}
		if endpointProbes := normalizeProxyEndpointProbes(existingMeta); len(endpointProbes) > 0 {
			for nodeID, byEndpoint := range endpointProbes {
				for endpointID, probe := range byEndpoint {
					probe.CountryMismatch = metadata.ExitCountry != "" && probe.DetectedCountry != "" && metadata.ExitCountry != probe.DetectedCountry
					byEndpoint[endpointID] = probe
				}
				endpointProbes[nodeID] = byEndpoint
			}
			metadata.EndpointProbes = endpointProbes
		}
		if existingMeta.LatestProbe != nil {
			probe := *existingMeta.LatestProbe
			probe.CountryMismatch = metadata.ExitCountry != "" && probe.DetectedCountry != "" && metadata.ExitCountry != probe.DetectedCountry
			metadata.LatestProbe = &probe
		}
	}
	metadataMap[input.ID] = metadata
	if err := s.saveProxyMetadataMap(metadataMap); err != nil {
		return "", err
	}
	return input.ID, nil
}

func (s *Server) DeleteStructuredProxy(id string) error {
	s.proxyMetaMu.Lock()
	defer s.proxyMetaMu.Unlock()
	metadataMap, err := s.proxyMetadataMap()
	if err != nil {
		return err
	}
	if _, ok := metadataMap[id]; !ok {
		if _, _, err := s.store.GetGlobalProxy(id); err != nil {
			return err
		}
	}
	if err := s.store.DeleteGlobalProxy(id); err != nil {
		return err
	}
	delete(metadataMap, id)
	return s.saveProxyMetadataMap(metadataMap)
}

func (s *Server) SetStructuredProxyState(id, state string) error {
	if state != "active" && state != "disabled" {
		return errors.New("invalid proxy state")
	}
	s.proxyMetaMu.Lock()
	defer s.proxyMetaMu.Unlock()
	metadataMap, err := s.proxyMetadataMap()
	if err != nil {
		return err
	}
	metadata := metadataMap[id]
	if metadata.Protocol == "" {
		proxy, _, getErr := s.store.GetGlobalProxy(id)
		if getErr != nil {
			return getErr
		}
		metadata, err = hydrateProxyMetadata(proxy, metadata)
		if err != nil {
			return err
		}
	}
	metadata.State = state
	metadataMap[id] = metadata
	return s.saveProxyMetadataMap(metadataMap)
}

func (s *Server) proxyMetadata(id string) (proxyMetadata, error) {
	s.proxyMetaMu.Lock()
	defer s.proxyMetaMu.Unlock()
	metadata, err := s.proxyMetadataMap()
	if err != nil {
		return proxyMetadata{}, err
	}
	return metadata[id], nil
}

func (s *Server) proxyMetadataMap() (map[string]proxyMetadata, error) {
	encoded, err := s.store.GetSetting("proxy_meta_json")
	if errors.Is(err, sql.ErrNoRows) {
		return make(map[string]proxyMetadata), nil
	}
	if err != nil {
		return nil, err
	}
	metadata := make(map[string]proxyMetadata)
	if err := json.Unmarshal([]byte(encoded), &metadata); err != nil {
		return nil, err
	}
	return metadata, nil
}

func (s *Server) saveProxyMetadataMap(metadata map[string]proxyMetadata) error {
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return s.store.SetSetting("proxy_meta_json", string(encoded))
}

func browserReferencesProxy(s *Server, browser sqlstore.CenterBrowserRecord, proxy StructuredProxy) bool {
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	if strings.EqualFold(strings.TrimSpace(snapshot.ProxySummary), "direct") {
		return false
	}

	proxyHost := net.JoinHostPort(proxy.Host, strconv.Itoa(proxy.Port))
	if len(browser.DesiredConfigCipher) > 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err == nil {
			var desired centerDispatchedBrowser
			if json.Unmarshal([]byte(plain), &desired) == nil {
				if desired.GlobalProxyID == proxy.ID {
					return true
				}
				if desired.ProxyURL != "" {
					parsed, err := url.Parse(desired.ProxyURL)
					if err == nil && parsed.Host == proxyHost {
						return true
					}
				}
			}
		}
	}

	proxySummary := strings.TrimSpace(snapshot.ProxySummary)
	parsed, err := url.Parse(proxySummary)
	proxySummaryHost := ""
	if err == nil {
		proxySummaryHost = parsed.Host
	}
	if proxySummaryHost == "" {
		parts := strings.Fields(proxySummary)
		if len(parts) == 2 {
			parsed, err := url.Parse("//" + parts[1])
			if err == nil {
				proxySummaryHost = parsed.Host
			}
		}
	}
	return proxySummaryHost == proxyHost
}

func (s *Server) TestProxyViaNode(ctx context.Context, proxyID, nodeID string) (ProxyProbeResult, error) {
	return s.TestProxyEndpointViaNode(ctx, proxyID, DefaultProxyEndpointID, nodeID)
}

func (s *Server) TestProxyEndpointViaNode(ctx context.Context, proxyID, endpointID, nodeID string) (ProxyProbeResult, error) {
	if endpointID == "" {
		endpointID = DefaultProxyEndpointID
	}
	s.proxyMetaMu.Lock()
	proxy, password, err := s.store.GetGlobalProxy(proxyID)
	if err != nil {
		s.proxyMetaMu.Unlock()
		return ProxyProbeResult{}, err
	}
	metadataMap, err := s.proxyMetadataMap()
	s.proxyMetaMu.Unlock()
	if err != nil {
		return ProxyProbeResult{}, err
	}
	metadata, err := hydrateProxyMetadata(proxy, metadataMap[proxyID])
	if err != nil {
		return ProxyProbeResult{}, err
	}
	protocol, host, port, caPEM, endpointName := metadata.Protocol, metadata.Host, metadata.Port, metadata.CAPEM, "默认入口"
	if endpointID != DefaultProxyEndpointID {
		found := false
		for _, alt := range metadata.AlternateEndpoints {
			if alt.ID != endpointID {
				continue
			}
			protocol, host, port = alt.Protocol, alt.Host, alt.Port
			endpointName = endpointDisplayName(alt)
			if alt.CAPEM != "" {
				caPEM = alt.CAPEM
			}
			found = true
			break
		}
		if !found {
			return ProxyProbeResult{}, errors.New("proxy endpoint not found")
		}
	}
	expectedVersion := metadata.ConfigVersion
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		return ProxyProbeResult{}, err
	}
	encoded, err := json.Marshal(struct {
		Protocol           string `json:"protocol"`
		Host               string `json:"host"`
		Port               int    `json:"port"`
		Username           string `json:"username"`
		Password           string `json:"password"`
		UsernameSuffixMode string `json:"username_suffix_mode"`
		CAPEM              string `json:"ca_pem"`
	}{protocol, host, port, proxy.Username, password, metadata.UsernameSuffixMode, caPEM})
	if err != nil {
		return ProxyProbeResult{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, nodeID, http.MethodPost, "/_center/proxies/test", strings.NewReader(string(encoded)), jsonHeader())
	if err != nil {
		return ProxyProbeResult{}, err
	}
	defer response.Body.Close()
	var remote struct {
		OK        bool   `json:"ok"`
		DialMs    int64  `json:"dial_ms"`
		LatencyMs int64  `json:"latency_ms"`
		ExitIP    string `json:"exit_ip"`
		Error     string `json:"error"`
	}
	if response.StatusCode != http.StatusOK {
		return ProxyProbeResult{}, nodeTunnelHTTPError("node proxy test", response)
	}
	if err := json.NewDecoder(response.Body).Decode(&remote); err != nil {
		return ProxyProbeResult{}, err
	}
	result := ProxyProbeResult{OK: remote.OK, DialMs: remote.DialMs, LatencyMs: remote.LatencyMs, ExitIP: remote.ExitIP,
		DetectedCountry: s.Country(remote.ExitIP), NodeID: node.ID, NodeName: node.Name,
		EndpointID: endpointID, EndpointName: endpointName, ObservedAt: s.now().Unix(), Error: remote.Error}
	return s.recordProxyEndpointProbe(proxyID, endpointID, expectedVersion, result)
}

func (s *Server) recordProxyEndpointProbe(proxyID, endpointID string, expectedVersion uint64, result ProxyProbeResult) (ProxyProbeResult, error) {
	s.proxyMetaMu.Lock()
	defer s.proxyMetaMu.Unlock()
	proxy, _, err := s.store.GetGlobalProxy(proxyID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return ProxyProbeResult{}, err
	}
	metadataMap, err := s.proxyMetadataMap()
	if err != nil {
		return ProxyProbeResult{}, err
	}
	current, err := hydrateProxyMetadata(proxy, metadataMap[proxyID])
	if err != nil {
		return ProxyProbeResult{}, err
	}
	result.CountryMismatch = current.ExitCountry != "" && result.DetectedCountry != "" && current.ExitCountry != result.DetectedCountry
	if current.ConfigVersion != expectedVersion {
		return result, nil
	}
	endpointProbes := normalizeProxyEndpointProbes(current)
	if endpointProbes == nil {
		endpointProbes = make(map[string]map[string]ProxyProbeResult, 1)
	}
	if endpointProbes[result.NodeID] == nil {
		endpointProbes[result.NodeID] = make(map[string]ProxyProbeResult, 1)
	}
	endpointProbes[result.NodeID][endpointID] = result
	current.EndpointProbes = endpointProbes
	if endpointID == DefaultProxyEndpointID {
		probes := normalizeProxyNodeProbes(current)
		if probes == nil {
			probes = make(map[string]ProxyProbeResult, 1)
		}
		probes[result.NodeID] = result
		current.NodeProbes = probes
		latest := result
		current.LatestProbe = &latest
	}
	metadataMap[proxyID] = current
	if err := s.saveProxyMetadataMap(metadataMap); err != nil {
		return ProxyProbeResult{}, err
	}
	return result, nil
}

func (s *Server) proxyEndpointTargets(proxy StructuredProxy) []ProxyEndpoint {
	targets := make([]ProxyEndpoint, 0, 1+len(proxy.AlternateEndpoints))
	targets = append(targets, ProxyEndpoint{
		ID: DefaultProxyEndpointID, Name: "默认入口", Protocol: proxy.Protocol, Host: proxy.Host, Port: proxy.Port, CAPEM: proxy.CAPEM,
	})
	targets = append(targets, proxy.AlternateEndpoints...)
	return targets
}

func (s *Server) TestProxyAllEndpointsViaNode(ctx context.Context, proxyID, nodeID string) ([]ProxyProbeResult, error) {
	proxy, err := s.GetStructuredProxy(proxyID)
	if err != nil {
		return nil, err
	}
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		return nil, err
	}
	targets := s.proxyEndpointTargets(proxy)
	probeCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	results := make([]ProxyProbeResult, len(targets))
	semaphore := make(chan struct{}, 4)
	var wait sync.WaitGroup
	for index, target := range targets {
		wait.Add(1)
		go func(index int, target ProxyEndpoint) {
			defer wait.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-probeCtx.Done():
				results[index] = ProxyProbeResult{NodeID: node.ID, NodeName: node.Name, EndpointID: target.ID,
					EndpointName: endpointDisplayName(target), ObservedAt: s.now().Unix(), Error: probeCtx.Err().Error()}
				return
			}
			result, err := s.TestProxyEndpointViaNode(probeCtx, proxyID, target.ID, node.ID)
			if err != nil {
				results[index] = ProxyProbeResult{NodeID: node.ID, NodeName: node.Name, EndpointID: target.ID,
					EndpointName: endpointDisplayName(target), ObservedAt: s.now().Unix(), Error: err.Error()}
				return
			}
			results[index] = result
		}(index, target)
	}
	wait.Wait()
	return results, nil
}

func (s *Server) TestProxyAcrossOnlineNodes(ctx context.Context, proxyID string) ([]ProxyProbeResult, error) {
	return s.TestProxyAcrossNodes(ctx, proxyID, nil)
}

func (s *Server) TestProxyAcrossNodes(ctx context.Context, proxyID string, nodeIDs []string) ([]ProxyProbeResult, error) {
	proxy, err := s.GetStructuredProxy(proxyID)
	if err != nil {
		return nil, err
	}
	selectedNodes, err := s.resolveOnlineProbeNodes(nodeIDs)
	if err != nil {
		return nil, err
	}
	targets := s.proxyEndpointTargets(proxy)
	type probeTask struct {
		node     sqlstore.CenterNodeRecord
		endpoint ProxyEndpoint
	}
	tasks := make([]probeTask, 0, len(selectedNodes)*len(targets))
	for _, node := range selectedNodes {
		for _, target := range targets {
			tasks = append(tasks, probeTask{node: node, endpoint: target})
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	results := make([]ProxyProbeResult, len(tasks))
	semaphore := make(chan struct{}, 4)
	var wait sync.WaitGroup
	for index, task := range tasks {
		wait.Add(1)
		go func(index int, task probeTask) {
			defer wait.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-probeCtx.Done():
				results[index] = ProxyProbeResult{NodeID: task.node.ID, NodeName: task.node.Name, EndpointID: task.endpoint.ID,
					EndpointName: endpointDisplayName(task.endpoint), ObservedAt: s.now().Unix(), Error: probeCtx.Err().Error()}
				return
			}
			result, err := s.TestProxyEndpointViaNode(probeCtx, proxyID, task.endpoint.ID, task.node.ID)
			if err != nil {
				results[index] = ProxyProbeResult{NodeID: task.node.ID, NodeName: task.node.Name, EndpointID: task.endpoint.ID,
					EndpointName: endpointDisplayName(task.endpoint), ObservedAt: s.now().Unix(), Error: err.Error()}
				return
			}
			results[index] = result
		}(index, task)
	}
	wait.Wait()
	_, _ = s.RefreshJumpProbes(probeCtx, false)
	return results, nil
}

func (s *Server) resolveOnlineProbeNodes(nodeIDs []string) ([]sqlstore.CenterNodeRecord, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]sqlstore.CenterNodeRecord, len(nodes))
	onlineAll := make([]sqlstore.CenterNodeRecord, 0, len(nodes))
	for _, node := range nodes {
		byID[node.ID] = node
		if s.HasNodeTunnel(node.ID) {
			onlineAll = append(onlineAll, node)
		}
	}
	if len(nodeIDs) == 0 {
		if len(onlineAll) == 0 {
			return nil, errors.New("no online nodes available")
		}
		sort.Slice(onlineAll, func(i, j int) bool { return onlineAll[i].ID < onlineAll[j].ID })
		return onlineAll, nil
	}
	seen := make(map[string]struct{}, len(nodeIDs))
	selected := make([]sqlstore.CenterNodeRecord, 0, len(nodeIDs))
	for _, rawID := range nodeIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || id == AllOnlineNodesID {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		node, exists := byID[id]
		if !exists {
			return nil, fmt.Errorf("node %s not found", id)
		}
		if !s.HasNodeTunnel(id) {
			return nil, fmt.Errorf("node %s is offline", node.Name)
		}
		selected = append(selected, node)
	}
	if len(selected) == 0 {
		return nil, errors.New("no online nodes selected")
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	return selected, nil
}

func (s *Server) resolveGlobalProxyForNode(proxyID, nodeID string) (string, string, string, ProxyRouteDecision, error) {
	structured, err := s.GetStructuredProxy(proxyID)
	if err != nil {
		return "", "", "", ProxyRouteDecision{}, err
	}
	_, password, err := s.store.GetGlobalProxy(proxyID)
	if err != nil {
		return "", "", "", ProxyRouteDecision{}, err
	}
	decision := s.resolveProxyRouteForNode(structured, nodeID)
	server := fmt.Sprintf("%s://%s", decision.Protocol, net.JoinHostPort(decision.Host, strconv.Itoa(decision.Port)))
	proxyURL, err := globalProxyURL(server, structured.Username, password)
	if err != nil {
		return "", "", "", ProxyRouteDecision{}, err
	}
	return proxyURL, structured.UsernameSuffixMode, decision.CAPEM, decision, nil
}

func (s *Server) resolveBrowserRuntimeProxy(browser sqlstore.CenterBrowserRecord, nodeID string) (*noderuntime.RuntimeProxyOverride, ProxyRouteDecision, bool) {
	if len(browser.DesiredConfigCipher) == 0 {
		return nil, ProxyRouteDecision{}, false
	}
	plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
	if err != nil {
		return nil, ProxyRouteDecision{}, false
	}
	var desired centerDispatchedBrowser
	if err := json.Unmarshal([]byte(plain), &desired); err != nil || desired.GlobalProxyID == "" {
		return nil, ProxyRouteDecision{}, false
	}
	proxyURL, suffixMode, caPEM, decision, err := s.resolveGlobalProxyForNode(desired.GlobalProxyID, nodeID)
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

func (s *Server) BatchTestProxiesViaNode(ctx context.Context, nodeID string, proxyIDs []string) ([]ProxyProbeResult, error) {
	if nodeID == "" || nodeID == AllOnlineNodesID {
		return nil, errors.New("batch proxy probe requires a single online node")
	}
	return s.BatchTestProxiesAcrossNodes(ctx, []string{nodeID}, proxyIDs)
}

func (s *Server) BatchTestProxiesAcrossNodes(ctx context.Context, nodeIDs, proxyIDs []string) ([]ProxyProbeResult, error) {
	if len(nodeIDs) == 0 {
		return nil, errors.New("at least one online node is required")
	}
	selectedNodes, err := s.resolveOnlineProbeNodes(nodeIDs)
	if err != nil {
		return nil, err
	}
	selectedProxies := make([]string, 0, len(proxyIDs))
	if len(proxyIDs) == 0 {
		proxies, listErr := s.ListStructuredProxies()
		if listErr != nil {
			return nil, listErr
		}
		for _, proxy := range proxies {
			if proxy.State == "active" {
				selectedProxies = append(selectedProxies, proxy.ID)
			}
		}
	}
	if len(proxyIDs) > 0 {
		seen := make(map[string]struct{}, len(proxyIDs))
		for _, rawID := range proxyIDs {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			if _, duplicate := seen[id]; duplicate {
				continue
			}
			seen[id] = struct{}{}
			selectedProxies = append(selectedProxies, id)
		}
	}
	if len(selectedProxies) == 0 {
		return nil, errors.New("no proxies selected for probe")
	}
	totalTasks := len(selectedNodes) * len(selectedProxies)
	if totalTasks > MaxBatchProxyProbeTasks {
		return nil, fmt.Errorf("单次批量巡检最多支持 %d 项（当前 %d 条代理 × %d 台节点 = %d 项），请减少勾选数量后分批巡检", MaxBatchProxyProbeTasks, len(selectedProxies), len(selectedNodes), totalTasks)
	}
	type batchTask struct {
		nodeID  string
		proxyID string
	}
	tasks := make([]batchTask, 0, totalTasks)
	for _, proxyID := range selectedProxies {
		for _, node := range selectedNodes {
			tasks = append(tasks, batchTask{nodeID: node.ID, proxyID: proxyID})
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	results := make([]ProxyProbeResult, len(tasks))
	semaphore := make(chan struct{}, 4)
	var wait sync.WaitGroup
	for index, task := range tasks {
		wait.Add(1)
		go func(index int, task batchTask) {
			defer wait.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-probeCtx.Done():
				results[index] = ProxyProbeResult{NodeID: task.nodeID, ObservedAt: s.now().Unix(), Error: probeCtx.Err().Error()}
				return
			}
			result, err := s.TestProxyViaNode(probeCtx, task.proxyID, task.nodeID)
			if err != nil {
				result.Error = err.Error()
				result.NodeID = task.nodeID
				result.ObservedAt = s.now().Unix()
			}
			results[index] = result
		}(index, task)
	}
	wait.Wait()
	_, _ = s.RefreshJumpProbes(probeCtx, false)
	return results, nil
}

func (s *Server) GeoIPStatus() (bool, string, string) {
	defaultPath := filepath.Join(s.cfg.Dir, "dbip-country-lite.mmdb")
	path := strings.TrimSpace(os.Getenv("BP_GEOIP_MMDB"))
	if path == "" {
		path = defaultPath
	}
	reader, err := OpenGeoIP(path)
	if err != nil || reader == nil {
		return false, "", defaultPath
	}
	return true, path, defaultPath
}
