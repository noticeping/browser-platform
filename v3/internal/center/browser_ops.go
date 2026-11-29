package center

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

type BrowserSnapshot struct {
	sqlstore.PinnedSnapshotRecord
	SizeBytes int64 `json:"size_bytes"`
}

type BatchActionItem struct {
	BrowserID string `json:"browser_id"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

type BatchActionResult struct {
	Action    string            `json:"action"`
	Succeeded int               `json:"succeeded"`
	Failed    int               `json:"failed"`
	Results   []BatchActionItem `json:"results"`
}

func (s *Server) GetBrowserDefaults() (noderuntime.BrowserDefaults, error) {
	encoded, err := s.store.GetSetting("browser_defaults_json")
	if errors.Is(err, sql.ErrNoRows) {
		defaults := noderuntime.ParseBrowserDefaults("")
		return defaults, nil
	}
	if err != nil {
		return noderuntime.BrowserDefaults{}, err
	}
	defaults := noderuntime.ParseBrowserDefaults(encoded)
	return defaults, noderuntime.ValidateBrowserDefaults(defaults)
}

func (s *Server) SaveAndSyncBrowserDefaults(defaults noderuntime.BrowserDefaults, syncNodes bool) (synced int, failed int, err error) {
	if err := noderuntime.ValidateBrowserDefaults(defaults); err != nil {
		return 0, 0, err
	}
	encoded, err := json.Marshal(defaults)
	if err != nil {
		return 0, 0, err
	}
	if err := s.store.SetSetting("browser_defaults_json", string(encoded)); err != nil {
		return 0, 0, err
	}
	if !syncNodes {
		return 0, 0, nil
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return 0, 0, err
	}
	for _, node := range nodes {
		if !s.HasNodeTunnel(node.ID) {
			failed++
			continue
		}
		nodeDefaults := defaults
		nodeDefaults.HeartbeatIntervalSeconds = s.EffectiveNodeHeartbeatSeconds(node.ID)
		nodeEncoded, marshalErr := json.Marshal(nodeDefaults)
		if marshalErr != nil {
			return synced, failed, marshalErr
		}
		response, requestErr := s.nodeTunnelRequest(context.Background(), node.ID, http.MethodPost, "/_center/policies/defaults", bytes.NewReader(nodeEncoded), jsonHeader())
		if requestErr != nil {
			failed++
			continue
		}
		response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			failed++
			continue
		}
		synced++
	}
	return synced, failed, nil
}

func (s *Server) UpdateBrowserPolicy(ctx context.Context, browserID string, mutate func(*noderuntime.BrowserPolicy) error) (ManagedBrowserState, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if !s.HasNodeTunnel(browser.OwnerNodeID) {
		return ManagedBrowserState{}, errors.New("owner node tunnel is offline")
	}
	var desired centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) != 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return ManagedBrowserState{}, err
		}
		if err := json.Unmarshal([]byte(plain), &desired); err != nil {
			return ManagedBrowserState{}, err
		}
	}
	policy := noderuntime.ParseBrowserPolicy(desired.PolicyJSON)
	if err := mutate(&policy); err != nil {
		return ManagedBrowserState{}, err
	}
	if err := noderuntime.ValidateBrowserPolicy(policy); err != nil {
		return ManagedBrowserState{}, err
	}
	encodedPolicy, err := json.Marshal(policy)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	desired.PolicyJSON = string(encodedPolicy)
	setDispatchedPolicy(&desired, policy, desired.PolicyJSON)
	state, err := s.callNodeState(ctx, browser.OwnerNodeID, http.MethodPost, "/_center/browsers/"+browserID+"/policy", encodedPolicy)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if err := s.syncManagedBrowser(browserID, state, browser.LeasePolicy, browser.LeaseDeadlineUnix); err != nil {
		return ManagedBrowserState{}, err
	}
	desired.ConfigRev = state.ConfigRev
	encodedDesired, err := json.Marshal(desired)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if err := s.store.SaveDesiredBrowserConfig(browserID, string(encodedDesired)); err != nil {
		return ManagedBrowserState{}, err
	}
	return state, nil
}

func (s *Server) CleanBrowserCache(ctx context.Context, browserID string) (int64, uint64, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return 0, 0, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost,
		"/_center/browsers/"+browserID+"/clean-cache", bytes.NewReader([]byte(`{}`)), jsonHeader())
	if err != nil {
		return 0, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return 0, 0, fmt.Errorf("node cache cleanup returned HTTP %d", response.StatusCode)
	}
	var result struct {
		FreedBytes     int64  `json:"freed_bytes"`
		ProfileDiskMiB uint64 `json:"profile_disk_mib"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return 0, 0, err
	}
	return result.FreedBytes, result.ProfileDiskMiB, nil
}

func (s *Server) CleanBrowserDownloads(ctx context.Context, browserID string) (int64, uint64, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return 0, 0, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost,
		"/_center/browsers/"+browserID+"/clean-downloads", bytes.NewReader([]byte(`{}`)), jsonHeader())
	if err != nil {
		return 0, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return 0, 0, fmt.Errorf("node downloads cleanup returned HTTP %d", response.StatusCode)
	}
	var result struct {
		FreedBytes     int64  `json:"freed_bytes"`
		ProfileDiskMiB uint64 `json:"profile_disk_mib"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return 0, 0, err
	}
	return result.FreedBytes, result.ProfileDiskMiB, nil
}

func (s *Server) ListBrowserSnapshots(ctx context.Context, browserID string) ([]BrowserSnapshot, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return nil, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodGet, "/_center/browsers/"+browserID+"/snapshots", nil, nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("node snapshot listing returned HTTP %d", response.StatusCode)
	}
	var result struct {
		Snapshots []BrowserSnapshot `json:"snapshots"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result.Snapshots, nil
}

func (s *Server) CreateBrowserSnapshot(ctx context.Context, browserID, note string) (BrowserSnapshot, error) {
	body, err := json.Marshal(struct {
		Note string `json:"note"`
	}{Note: note})
	if err != nil {
		return BrowserSnapshot{}, err
	}
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return BrowserSnapshot{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost, "/_center/browsers/"+browserID+"/snapshots", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return BrowserSnapshot{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return BrowserSnapshot{}, fmt.Errorf("node snapshot creation returned HTTP %d", response.StatusCode)
	}
	var responseData struct {
		Snapshot BrowserSnapshot     `json:"snapshot"`
		State    ManagedBrowserState `json:"state"`
	}
	if err := json.NewDecoder(response.Body).Decode(&responseData); err != nil {
		return BrowserSnapshot{}, err
	}
	if err := s.syncManagedBrowser(browserID, responseData.State, browser.LeasePolicy, browser.LeaseDeadlineUnix); err != nil {
		return BrowserSnapshot{}, err
	}
	return responseData.Snapshot, nil
}

func (s *Server) RestoreBrowserSnapshot(ctx context.Context, browserID string, targetSeq uint64, passphrase string) (ManagedBrowserState, error) {
	body, err := json.Marshal(struct {
		TargetSeq  uint64 `json:"target_seq"`
		Passphrase string `json:"passphrase,omitempty"`
	}{TargetSeq: targetSeq, Passphrase: passphrase})
	if err != nil {
		return ManagedBrowserState{}, err
	}
	state, browser, err := s.callBrowserState(ctx, browserID, "/snapshots/restore", body)
	if err != nil {
		return ManagedBrowserState{}, err
	}
	if err := s.syncManagedBrowser(browserID, state, browser.LeasePolicy, browser.LeaseDeadlineUnix); err != nil {
		return ManagedBrowserState{}, err
	}
	return state, nil
}

func (s *Server) DeleteBrowserSnapshot(ctx context.Context, browserID string, targetSeq uint64) error {
	body, err := json.Marshal(struct {
		TargetSeq uint64 `json:"target_seq"`
	}{TargetSeq: targetSeq})
	if err != nil {
		return err
	}
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost,
		"/_center/browsers/"+browserID+"/snapshots/delete", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("node snapshot deletion returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (s *Server) GetBrowserRound(ctx context.Context, browserID string) (noderuntime.RoundStatus, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return noderuntime.RoundStatus{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodGet, "/_center/browsers/"+browserID+"/round", nil, nil)
	if err != nil {
		return noderuntime.RoundStatus{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return noderuntime.RoundStatus{}, fmt.Errorf("node round status returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		noderuntime.RoundStatus
		State ManagedBrowserState `json:"state"`
	}
	err = json.NewDecoder(response.Body).Decode(&envelope)
	if err == nil && envelope.State.BrowserID != "" {
		_ = s.syncManagedBrowser(browserID, envelope.State, browser.LeasePolicy, browser.LeaseDeadlineUnix)
	}
	return envelope.RoundStatus, err
}

func (s *Server) OpenBrowserRound(ctx context.Context, browserID, roundID, accountKey string, passphrase string) (noderuntime.RoundStatus, error) {
	body, err := json.Marshal(struct {
		Action     string `json:"action"`
		RoundID    string `json:"round_id"`
		AccountKey string `json:"account_key"`
		Passphrase string `json:"passphrase,omitempty"`
	}{Action: "open", RoundID: roundID, AccountKey: accountKey, Passphrase: passphrase})
	if err != nil {
		return noderuntime.RoundStatus{}, err
	}
	return s.callBrowserRound(ctx, browserID, body)
}

func (s *Server) CloseBrowserRound(ctx context.Context, browserID string) (noderuntime.RoundStatus, error) {
	body, err := json.Marshal(struct {
		Action string `json:"action"`
	}{Action: "close"})
	if err != nil {
		return noderuntime.RoundStatus{}, err
	}
	return s.callBrowserRound(ctx, browserID, body)
}

func (s *Server) callBrowserRound(ctx context.Context, browserID string, body []byte) (noderuntime.RoundStatus, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return noderuntime.RoundStatus{}, err
	}
	response, err := s.nodeTunnelRequest(ctx, browser.OwnerNodeID, http.MethodPost, "/_center/browsers/"+browserID+"/round", bytes.NewReader(body), jsonHeader())
	if err != nil {
		return noderuntime.RoundStatus{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return noderuntime.RoundStatus{}, fmt.Errorf("node round operation returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		noderuntime.RoundStatus
		State ManagedBrowserState `json:"state"`
	}
	err = json.NewDecoder(response.Body).Decode(&envelope)
	if err == nil && envelope.State.BrowserID != "" {
		_ = s.syncManagedBrowser(browserID, envelope.State, browser.LeasePolicy, browser.LeaseDeadlineUnix)
	}
	return envelope.RoundStatus, err
}

func (s *Server) callBrowserState(ctx context.Context, browserID, endpoint string, body []byte) (ManagedBrowserState, sqlstore.CenterBrowserRecord, error) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return ManagedBrowserState{}, sqlstore.CenterBrowserRecord{}, err
	}
	state, err := s.callNodeState(ctx, browser.OwnerNodeID, http.MethodPost, "/_center/browsers/"+browserID+endpoint, body)
	return state, browser, err
}

func (s *Server) BatchBrowserAction(ctx context.Context, action string, browserIDs []string, tags []string, globalProxyID, proxyMode string) BatchActionResult {
	result := BatchActionResult{Action: action, Results: make([]BatchActionItem, 0, len(browserIDs))}
	for _, browserID := range browserIDs {
		item := BatchActionItem{BrowserID: browserID}
		var err error
		switch action {
		case "start":
			_, err = s.StartManagedBrowser(browserID, "")
		case "stop":
			_, err = s.StopManagedBrowser(browserID)
		case "clean_cache":
			_, _, err = s.CleanBrowserCache(ctx, browserID)
		case "tags_add", "tags_remove", "tags_replace":
			err = s.batchBrowserTags(ctx, browserID, action, tags)
		case "network_switch":
			err = s.batchNetworkSwitch(ctx, browserID, globalProxyID, proxyMode)
		default:
			err = errors.New("unsupported browser action")
		}
		item.OK = err == nil
		if err != nil {
			item.Error = err.Error()
			result.Failed++
		}
		if item.OK {
			result.Succeeded++
		}
		result.Results = append(result.Results, item)
	}
	return result
}

func (s *Server) batchBrowserTags(ctx context.Context, browserID, action string, tags []string) error {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	var desired centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) != 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(plain), &desired); err != nil {
			return err
		}
	}
	current := desired.Tags
	if action == "tags_replace" {
		current = append([]string(nil), tags...)
	}
	if action == "tags_add" {
		seen := make(map[string]bool, len(current))
		for _, tag := range current {
			seen[tag] = true
		}
		for _, tag := range tags {
			if tag != "" && !seen[tag] {
				current = append(current, tag)
				seen[tag] = true
			}
		}
	}
	if action == "tags_remove" {
		remove := make(map[string]bool, len(tags))
		for _, tag := range tags {
			remove[tag] = true
		}
		filtered := make([]string, 0, len(current))
		for _, tag := range current {
			if !remove[tag] {
				filtered = append(filtered, tag)
			}
		}
		current = filtered
	}
	encoded, err := json.Marshal(struct {
		Tags []string `json:"tags"`
	}{Tags: current})
	if err != nil {
		return err
	}
	state, err := s.callNodeState(ctx, browser.OwnerNodeID, http.MethodPost, "/_center/browsers/"+browserID+"/tags", encoded)
	if err != nil {
		return err
	}
	if err := s.syncManagedBrowser(browserID, state, browser.LeasePolicy, browser.LeaseDeadlineUnix); err != nil {
		return err
	}
	desired.Tags = current
	desired.ConfigRev = state.ConfigRev
	encodedDesired, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	return s.store.SaveDesiredBrowserConfig(browserID, string(encodedDesired))
}

func (s *Server) batchNetworkSwitch(ctx context.Context, browserID, globalProxyID, proxyMode string) error {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		return err
	}
	var desired centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) != 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(plain), &desired); err != nil {
			return err
		}
	}
	if proxyMode == "set" {
		proxy, password, err := s.store.GetGlobalProxy(globalProxyID)
		if err != nil {
			return err
		}
		proxyURL, err := globalProxyURL(proxy.Server, proxy.Username, password)
		if err != nil {
			return err
		}
		metadata, err := s.proxyMetadata(globalProxyID)
		if err != nil {
			return err
		}
		desired.ProxyURL, desired.GlobalProxyID = proxyURL, globalProxyID
		desired.ProxySuffixMode, desired.ProxyCAPEM = metadata.UsernameSuffixMode, metadata.CAPEM
	}
	if proxyMode == "clear" {
		desired.ProxyURL, desired.GlobalProxyID = "", ""
		desired.ProxySuffixMode, desired.ProxyCAPEM = "", ""
	}
	if proxyMode != "set" && proxyMode != "clear" {
		return errors.New("invalid proxy mode")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = s.UpdateManagedBrowserConfig(browserID, ManagedBrowserConfig{
		Name: desired.Name, Engine: desired.Engine, OSPersona: desired.OSPersona, DisplayDriver: desired.DisplayDriver,
		RegionID: desired.RegionID, DisplayID: desired.DisplayID, FingerprintJSON: desired.FingerprintJSON,
		PolicyJSON: desired.PolicyJSON, ProxyURL: desired.ProxyURL, ProxyMode: proxyMode, GlobalProxyID: globalProxyID,
		ProxySuffixMode: desired.ProxySuffixMode, ProxyCAPEM: desired.ProxyCAPEM,
		CacheMode: desired.CacheMode, LeasePolicy: desired.LeasePolicy, Tags: desired.Tags, Notes: desired.Notes,
	})
	if err != nil {
		return err
	}
	return nil
}
