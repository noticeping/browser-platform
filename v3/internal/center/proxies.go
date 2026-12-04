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

	"browser-platform/v3/internal/sqlstore"
)

const AllOnlineNodesID = "__all_online__"

type ProxyProbeResult struct {
	OK              bool   `json:"ok"`
	DialMs          int64  `json:"dial_ms"`
	LatencyMs       int64  `json:"latency_ms"`
	ExitIP          string `json:"exit_ip"`
	DetectedCountry string `json:"detected_country"`
	CountryMismatch bool   `json:"country_mismatch"`
	NodeID          string `json:"node_id"`
	NodeName        string `json:"node_name"`
	ObservedAt      int64  `json:"observed_at"`
	Error           string `json:"error"`
}

type StructuredProxy struct {
	ID                  string                      `json:"id"`
	Name                string                      `json:"name"`
	Protocol            string                      `json:"protocol"`
	Auth                string                      `json:"auth"`
	Host                string                      `json:"host"`
	Port                int                         `json:"port"`
	Username            string                      `json:"username"`
	HasPassword         bool                        `json:"has_password"`
	ExitIPMode          string                      `json:"exit_ip_mode"`
	ExitCountry         string                      `json:"exit_country"`
	UsernameSuffixMode  string                      `json:"username_suffix_mode"`
	CAPEM               string                      `json:"ca_pem"`
	State               string                      `json:"state"`
	UpdatedAt           int64                       `json:"updated_at"`
	Server              string                      `json:"server"`
	LatestProbe         *ProxyProbeResult           `json:"latest_probe,omitempty"`
	NodeProbes          map[string]ProxyProbeResult `json:"node_probes,omitempty"`
	ReferencingBrowsers []PresetChoice              `json:"referencing_browsers"`
}

type StructuredProxyInput struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Protocol           string `json:"protocol"`
	Auth               string `json:"auth"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	ExitIPMode         string `json:"exit_ip_mode"`
	ExitCountry        string `json:"exit_country"`
	UsernameSuffixMode string `json:"username_suffix_mode"`
	CAPEM              string `json:"ca_pem"`
	State              string `json:"state"`
}

type proxyMetadata struct {
	Protocol           string                      `json:"protocol"`
	Auth               string                      `json:"auth"`
	Host               string                      `json:"host"`
	Port               int                         `json:"port"`
	ExitIPMode         string                      `json:"exit_ip_mode"`
	ExitCountry        string                      `json:"exit_country"`
	UsernameSuffixMode string                      `json:"username_suffix_mode"`
	CAPEM              string                      `json:"ca_pem"`
	State              string                      `json:"state"`
	ConfigVersion      uint64                      `json:"config_version,omitempty"`
	LatestProbe        *ProxyProbeResult           `json:"latest_probe,omitempty"`
	NodeProbes         map[string]ProxyProbeResult `json:"node_probes,omitempty"`
}

func normalizeProxyNodeProbes(meta proxyMetadata) map[string]ProxyProbeResult {
	normalized := make(map[string]ProxyProbeResult, len(meta.NodeProbes))
	for nodeID, entry := range meta.NodeProbes {
		if nodeID == "" || entry.NodeID == "" {
			continue
		}
		normalized[nodeID] = entry
	}
	if len(normalized) == 0 && meta.LatestProbe != nil && meta.LatestProbe.NodeID != "" {
		normalized[meta.LatestProbe.NodeID] = *meta.LatestProbe
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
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
		CAPEM: metadata.CAPEM, State: metadata.State, UpdatedAt: proxy.UpdatedAt, Server: proxy.Server,
		LatestProbe: latest, NodeProbes: normalizeProxyNodeProbes(metadata), ReferencingBrowsers: []PresetChoice{}}, nil
}

func (s *Server) SaveStructuredProxy(input StructuredProxyInput) (string, error) {
	if input.Name == "" || input.Host == "" || input.Port < 1 || input.Port > 65535 ||
		(input.Protocol != "socks5" && input.Protocol != "http" && input.Protocol != "https") ||
		(input.Auth != "none" && input.Auth != "username_password" && input.Auth != "basic") ||
		(input.UsernameSuffixMode != "" && input.UsernameSuffixMode != "dot") ||
		(input.ExitIPMode != "fixed" && input.ExitIPMode != "dynamic") ||
		(input.State != "active" && input.State != "disabled") ||
		(input.ExitCountry != "" && (len(input.ExitCountry) != 2 || input.ExitCountry[0] < 'A' || input.ExitCountry[0] > 'Z' || input.ExitCountry[1] < 'A' || input.ExitCountry[1] > 'Z')) {
		return "", errors.New("invalid structured proxy")
	}
	if input.Auth == "none" && (input.Username != "" || input.Password != "") {
		return "", errors.New("credentials require proxy authentication")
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
		existingMeta.CAPEM != input.CAPEM
	metadata := proxyMetadata{Protocol: input.Protocol, Auth: input.Auth, Host: input.Host, Port: input.Port,
		ExitIPMode: input.ExitIPMode, ExitCountry: input.ExitCountry, UsernameSuffixMode: input.UsernameSuffixMode,
		CAPEM: input.CAPEM, State: input.State, ConfigVersion: existingMeta.ConfigVersion}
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
	}{metadata.Protocol, metadata.Host, metadata.Port, proxy.Username, password, metadata.UsernameSuffixMode, metadata.CAPEM})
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
		DetectedCountry: s.Country(remote.ExitIP), NodeID: node.ID, NodeName: node.Name, ObservedAt: s.now().Unix(), Error: remote.Error}
	return s.recordProxyProbe(proxyID, expectedVersion, result)
}

func (s *Server) recordProxyProbe(proxyID string, expectedVersion uint64, result ProxyProbeResult) (ProxyProbeResult, error) {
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
	probes := normalizeProxyNodeProbes(current)
	if probes == nil {
		probes = make(map[string]ProxyProbeResult, 1)
	}
	probes[result.NodeID] = result
	current.NodeProbes = probes
	latest := result
	current.LatestProbe = &latest
	metadataMap[proxyID] = current
	if err := s.saveProxyMetadataMap(metadataMap); err != nil {
		return ProxyProbeResult{}, err
	}
	return result, nil
}

func (s *Server) TestProxyAcrossOnlineNodes(ctx context.Context, proxyID string) ([]ProxyProbeResult, error) {
	if _, _, err := s.store.GetGlobalProxy(proxyID); err != nil {
		return nil, err
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return nil, err
	}
	onlineNodes := make([]sqlstore.CenterNodeRecord, 0, len(nodes))
	for _, node := range nodes {
		if s.HasNodeTunnel(node.ID) {
			onlineNodes = append(onlineNodes, node)
		}
	}
	if len(onlineNodes) == 0 {
		return nil, errors.New("no online nodes available")
	}
	sort.Slice(onlineNodes, func(i, j int) bool { return onlineNodes[i].ID < onlineNodes[j].ID })
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	results := make([]ProxyProbeResult, len(onlineNodes))
	semaphore := make(chan struct{}, 4)
	var wait sync.WaitGroup
	for index, node := range onlineNodes {
		wait.Add(1)
		go func(index int, node sqlstore.CenterNodeRecord) {
			defer wait.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-probeCtx.Done():
				results[index] = ProxyProbeResult{NodeID: node.ID, NodeName: node.Name, ObservedAt: s.now().Unix(), Error: probeCtx.Err().Error()}
				return
			}
			result, err := s.TestProxyViaNode(probeCtx, proxyID, node.ID)
			if err != nil {
				results[index] = ProxyProbeResult{NodeID: node.ID, NodeName: node.Name, ObservedAt: s.now().Unix(), Error: err.Error()}
				return
			}
			results[index] = result
		}(index, node)
	}
	wait.Wait()
	return results, nil
}

func (s *Server) BatchTestProxiesViaNode(ctx context.Context, nodeID string, proxyIDs []string) ([]ProxyProbeResult, error) {
	if nodeID == "" || nodeID == AllOnlineNodesID {
		return nil, errors.New("batch proxy probe requires a single online node")
	}
	if _, err := s.store.GetNode(nodeID); err != nil {
		return nil, err
	}
	if !s.HasNodeTunnel(nodeID) {
		return nil, errors.New("target node is offline")
	}
	if len(proxyIDs) == 0 {
		proxies, err := s.ListStructuredProxies()
		if err != nil {
			return nil, err
		}
		for _, proxy := range proxies {
			if proxy.State == "active" {
				proxyIDs = append(proxyIDs, proxy.ID)
			}
		}
	}
	results := make([]ProxyProbeResult, len(proxyIDs))
	semaphore := make(chan struct{}, 4)
	var wait sync.WaitGroup
	for index, id := range proxyIDs {
		wait.Add(1)
		go func(index int, id string) {
			defer wait.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				results[index] = ProxyProbeResult{NodeID: nodeID, ObservedAt: s.now().Unix(), Error: ctx.Err().Error()}
				return
			}
			result, err := s.TestProxyViaNode(ctx, id, nodeID)
			if err != nil {
				result.Error = err.Error()
				result.NodeID = nodeID
				result.ObservedAt = s.now().Unix()
			}
			results[index] = result
		}(index, id)
	}
	wait.Wait()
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
