package nodeweb

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/displayauth"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/osutil"
	"browser-platform/v3/internal/sqlstore"
)

func (s *Server) centerBrowserDefaults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var defaults noderuntime.BrowserDefaults
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&defaults); err != nil ||
		noderuntime.ValidateBrowserDefaults(defaults) != nil {
		http.Error(w, "invalid browser defaults", http.StatusBadRequest)
		return
	}
	encoded, err := json.Marshal(defaults)
	if err != nil {
		http.Error(w, "invalid browser defaults", http.StatusBadRequest)
		return
	}
	if err := s.store.SetSetting("browser_defaults_json", string(encoded)); err != nil {
		http.Error(w, "browser defaults save failed", http.StatusInternalServerError)
		return
	}
	s.setCenterSyncInterval(defaults.HeartbeatIntervalSeconds)
	writeNodeJSON(w, http.StatusOK, defaults)
}

func (s *Server) centerAdvancedBrowser(w http.ResponseWriter, r *http.Request, browserID string, path []string) {
	if len(path) == 1 && path[0] == "policy" {
		s.centerBrowserPolicy(w, r, browserID)
		return
	}
	if len(path) == 1 && path[0] == "clean-cache" {
		s.centerCleanBrowserCache(w, r, browserID)
		return
	}
	if len(path) == 1 && path[0] == "clean-downloads" {
		s.centerCleanBrowserDownloads(w, r, browserID)
		return
	}
	if path[0] == "snapshots" && len(path) == 1 {
		s.centerBrowserSnapshots(w, r, browserID)
		return
	}
	if path[0] == "snapshots" && len(path) == 2 && path[1] == "restore" {
		s.centerRestoreBrowserSnapshot(w, r, browserID)
		return
	}
	if path[0] == "snapshots" && len(path) == 2 && path[1] == "delete" {
		s.centerDeleteBrowserSnapshot(w, r, browserID)
		return
	}
	if len(path) == 1 && path[0] == "round" {
		s.centerBrowserRound(w, r, browserID)
		return
	}
	if len(path) == 1 && path[0] == "tags" {
		s.centerBrowserTags(w, r, browserID)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) centerBrowserTags(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid browser tags", http.StatusBadRequest)
		return
	}
	encoded, err := json.Marshal(request.Tags)
	if err != nil {
		http.Error(w, "invalid browser tags", http.StatusBadRequest)
		return
	}
	if err := s.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.TagsJSON = string(encoded)
		return nil
	}); err != nil {
		http.Error(w, "browser tag update failed", http.StatusConflict)
		return
	}
	writeManagedBrowserState(w, s, browserID)
}

func (s *Server) centerBrowserPolicy(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var policy noderuntime.BrowserPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&policy); err != nil ||
		noderuntime.ValidateBrowserPolicy(policy) != nil {
		http.Error(w, "invalid browser policy", http.StatusBadRequest)
		return
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		http.Error(w, "invalid browser policy", http.StatusBadRequest)
		return
	}
	if err := s.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.PolicyJSON = string(encoded)
		return nil
	}); err != nil {
		http.Error(w, "browser policy update failed", http.StatusConflict)
		return
	}
	writeManagedBrowserState(w, s, browserID)
}

func (s *Server) centerCleanBrowserCache(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	freed, err := s.manager.CleanBrowserCache(browserID)
	if err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "browser cache cleanup failed", "cache-clear", browserID, err)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		FreedBytes     int64  `json:"freed_bytes"`
		ProfileDiskMiB uint64 `json:"profile_disk_mib"`
	}{FreedBytes: freed, ProfileDiskMiB: osutil.DirSizeMiB(filepath.Join(s.cfg.Dir, "profiles", browserID))})
}

func (s *Server) centerCleanBrowserDownloads(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	freed, err := s.manager.CleanBrowserDownloads(browserID)
	if err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "browser downloads cleanup failed", "downloads-clear", browserID, err)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		FreedBytes     int64  `json:"freed_bytes"`
		ProfileDiskMiB uint64 `json:"profile_disk_mib"`
	}{FreedBytes: freed, ProfileDiskMiB: osutil.DirSizeMiB(filepath.Join(s.cfg.Dir, "profiles", browserID))})
}

func (s *Server) centerBrowserSnapshots(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method == http.MethodGet {
		records, err := s.store.ListPinnedSnapshots(browserID)
		if err != nil {
			s.writeNodeActionError(w, http.StatusInternalServerError, "snapshot listing failed", "snapshots-list", browserID, err)
			return
		}
		snapshots := make([]snapshotSummary, 0, len(records))
		for _, record := range records {
			snapshots = append(snapshots, summarizeSnapshot(s.cfg.Dir, record))
		}
		writeNodeJSON(w, http.StatusOK, struct {
			Snapshots []snapshotSummary `json:"snapshots"`
		}{Snapshots: snapshots})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid snapshot request", http.StatusBadRequest)
		return
	}
	record, err := s.manager.CreateNamedSnapshot(browserID, request.Note)
	if err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "snapshot creation failed", "snapshots-create", browserID, err)
		return
	}
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "snapshot created but browser state is unavailable", "snapshots-load-browser", browserID, err)
		return
	}
	writeNodeJSON(w, http.StatusCreated, struct {
		Snapshot snapshotSummary     `json:"snapshot"`
		State    managedBrowserState `json:"state"`
	}{Snapshot: summarizeSnapshot(s.cfg.Dir, record), State: managedBrowserState{BrowserID: browser.ID,
		OwnerEpoch: browser.OwnerEpoch, StateSeq: browser.StateSeq, ConfigRev: browser.ConfigRev,
		RunState: browser.RunState, SnapshotJSON: s.browserSnapshotJSON(browser)}})
}

type snapshotSummary struct {
	sqlstore.PinnedSnapshotRecord
	SizeBytes int64 `json:"size_bytes"`
}

func summarizeSnapshot(dataDir string, record sqlstore.PinnedSnapshotRecord) snapshotSummary {
	path := filepath.Join(dataDir, "capsules", record.BrowserID, capsuleName(record.StateSeq))
	info, err := os.Stat(path)
	if err != nil {
		return snapshotSummary{PinnedSnapshotRecord: record}
	}
	return snapshotSummary{PinnedSnapshotRecord: record, SizeBytes: info.Size()}
}

func capsuleName(seq uint64) string {
	return "seq-" + formatSeq(seq) + ".bpbundle"
}

func formatSeq(seq uint64) string {
	const digits = "00000000000000000000"
	value := []byte(digits)
	for index := len(value) - 1; index >= 0 && seq != 0; index-- {
		value[index] = byte('0' + seq%10)
		seq /= 10
	}
	return string(value)
}

func (s *Server) centerRestoreBrowserSnapshot(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		TargetSeq  uint64 `json:"target_seq"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil || request.TargetSeq == 0 {
		http.Error(w, "invalid snapshot restore request", http.StatusBadRequest)
		return
	}
	path := filepath.Join(s.cfg.Dir, "capsules", browserID, capsuleName(request.TargetSeq))
	file, err := os.Open(path)
	if err != nil {
		http.Error(w, "snapshot capsule unavailable", http.StatusNotFound)
		return
	}
	header, err := capsule.InspectHeader(file)
	file.Close()
	if err != nil || header.BrowserID != browserID || header.StateSeq != request.TargetSeq {
		if err == nil {
			err = errors.New("snapshot capsule header does not match requested browser and sequence")
		}
		s.writeNodeActionError(w, http.StatusBadRequest, "snapshot capsule is invalid", "snapshots-inspect-capsule", browserID, err)
		return
	}
	unlock := noderuntime.UnlockMaterial{Passphrase: request.Passphrase}
	dek, unwrapErr := capsule.UnwrapDEK(header, s.vaultKey.PrivateKey)
	if unwrapErr == nil {
		unlock = noderuntime.UnlockMaterial{DEK: dek}
	}
	if unwrapErr != nil && request.Passphrase == "" {
		s.writeNodeActionError(w, http.StatusBadRequest, "snapshot unlock material is required", "snapshots-unwrap-key", browserID, unwrapErr)
		return
	}
	if _, err := s.manager.RestoreNamedSnapshot(browserID, request.TargetSeq, unlock); err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "snapshot restore failed", "snapshots-restore", browserID, err)
		return
	}
	writeManagedBrowserState(w, s, browserID)
}

func (s *Server) centerDeleteBrowserSnapshot(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		TargetSeq uint64 `json:"target_seq"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil || request.TargetSeq == 0 {
		http.Error(w, "invalid snapshot delete request", http.StatusBadRequest)
		return
	}
	if err := s.manager.DeleteNamedSnapshot(browserID, request.TargetSeq); err != nil {
		s.writeNodeActionError(w, http.StatusInternalServerError, "snapshot delete failed", "snapshots-delete", browserID, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) centerBrowserRound(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method == http.MethodGet {
		status, err := s.manager.AccountRoundStatus(browserID)
		if err != nil {
			s.writeNodeActionError(w, http.StatusNotFound, "round status unavailable", "round-status", browserID, err)
			return
		}
		writeNodeJSON(w, http.StatusOK, status)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Action     string `json:"action"`
		RoundID    string `json:"round_id"`
		AccountKey string `json:"account_key"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid round request", http.StatusBadRequest)
		return
	}
	var status noderuntime.RoundStatus
	var err error
	if request.Action == "open" {
		unlock := noderuntime.UnlockMaterial{Passphrase: request.Passphrase}
		if browser, loadErr := s.store.LoadBrowser(browserID); loadErr == nil && browser.StateSeq > 0 {
			path := filepath.Join(s.cfg.Dir, "capsules", browserID, capsuleName(browser.StateSeq))
			if file, openErr := os.Open(path); openErr == nil {
				header, inspectErr := capsule.InspectHeader(file)
				file.Close()
				if inspectErr == nil {
					if dek, unwrapErr := capsule.UnwrapDEK(header, s.vaultKey.PrivateKey); unwrapErr == nil {
						unlock = noderuntime.UnlockMaterial{DEK: dek}
					}
				}
			}
		}
		status, err = s.manager.OpenAccountRound(r.Context(), browserID, request.RoundID, request.AccountKey, unlock)
		if err == nil {
			if socketPath := s.manager.DisplaySocketPath(browserID); socketPath != "" {
				var masterToken string
				if token, readErr := os.ReadFile(filepath.Join(s.cfg.Dir, "runtime", browserID, "display", "master-token")); readErr == nil {
					masterToken = string(token)
				}
				var fingerprint noderuntime.FingerprintConfig
				if browser, loadErr := s.store.LoadBrowser(browserID); loadErr == nil {
					_ = json.Unmarshal([]byte(browser.Config.FingerprintJSON), &fingerprint)
				}
				s.display.SetBackend(browserID, displayauth.Backend{SocketPath: socketPath, MasterToken: masterToken, DPR: fingerprint.Display.DPR})
			}
		}
	}
	if request.Action == "close" {
		status, err = s.manager.CloseAccountRound(r.Context(), browserID)
	}
	if request.Action != "open" && request.Action != "close" {
		http.Error(w, "invalid round action", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.writeNodeActionError(w, http.StatusConflict, "account round operation failed", "round-operation", browserID, err)
		return
	}
	browser, loadErr := s.store.LoadBrowser(browserID)
	if loadErr != nil {
		writeNodeJSON(w, http.StatusOK, status)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		noderuntime.RoundStatus
		State managedBrowserState `json:"state"`
	}{RoundStatus: status, State: managedBrowserState{BrowserID: browser.ID, OwnerEpoch: browser.OwnerEpoch,
		StateSeq: browser.StateSeq, ConfigRev: browser.ConfigRev, RunState: browser.RunState, SnapshotJSON: s.browserSnapshotJSON(browser)}})
}
