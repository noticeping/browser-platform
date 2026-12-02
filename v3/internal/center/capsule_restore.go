package center

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/sqlstore"
)

const deletedBrowserNamesSetting = "deleted_browser_names_json"

type VaultBrowserBackup struct {
	BrowserID   string
	BrowserName string
	Active      bool
	IsRunning   bool
	NodeName    string
	Seqs        []uint64
	LatestSeq   uint64
	LatestSize  string
	LatestTime  string
}

type RemoteBrowserBackup struct {
	BrowserID   string
	BrowserName string
	Active      bool
	IsRunning   bool
	Seqs        []uint64
	LatestSeq   uint64
}

func (s *Server) ensureCenterCapsule(ctx context.Context, browserID string, seq uint64, knownPath string) (string, error) {
	if !validIdentity(browserID) || browserID == "." || browserID == ".." || seq == 0 {
		return "", errors.New("invalid capsule identity or sequence")
	}
	canonicalPath := filepath.Join(s.cfg.Dir, "capsules", browserID, fmt.Sprintf("%d.bpbundle", seq))
	for _, path := range []string{knownPath, canonicalPath} {
		if path == "" {
			continue
		}
		file, err := os.Open(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		header, inspectErr := capsule.InspectHeader(file)
		closeErr := file.Close()
		if inspectErr != nil {
			return "", inspectErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		if header.BrowserID == browserID && header.StateSeq == seq {
			return path, nil
		}
	}
	sink := s.currentRemoteSink()
	if sink == nil {
		return "", os.ErrNotExist
	}
	capsuleDir := filepath.Dir(canonicalPath)
	if err := os.MkdirAll(capsuleDir, 0o700); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(capsuleDir, ".restore-*.tmp")
	if err != nil {
		return "", err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := sink.Get(ctx, browserID, seq, temporary); err != nil {
		temporary.Close()
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return "", err
	}
	if err := temporary.Close(); err != nil {
		return "", err
	}
	file, err := os.Open(temporaryPath)
	if err != nil {
		return "", err
	}
	header, inspectErr := capsule.InspectHeader(file)
	closeErr := file.Close()
	if inspectErr != nil {
		return "", inspectErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if header.BrowserID != browserID || header.StateSeq != seq {
		return "", errors.New("remote capsule header mismatch")
	}
	if err := os.Rename(temporaryPath, canonicalPath); err != nil {
		return "", err
	}
	return canonicalPath, nil
}

func (s *Server) maxCenterCapsuleSeq(browserID string) uint64 {
	entries, err := os.ReadDir(filepath.Join(s.cfg.Dir, "capsules", browserID))
	if err != nil {
		return 0
	}
	var maximum uint64
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".bpbundle") {
			continue
		}
		seq, err := strconv.ParseUint(strings.TrimSuffix(name, ".bpbundle"), 10, 64)
		if err == nil && seq > maximum {
			maximum = seq
		}
	}
	return maximum
}

func (s *Server) pruneCenterCapsules(browserID string, keep int, protectSeq uint64) {
	directory := filepath.Join(s.cfg.Dir, "capsules", browserID)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	seqs := make([]uint64, 0, len(entries))
	paths := make(map[uint64]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".bpbundle" {
			continue
		}
		seq, err := strconv.ParseUint(strings.TrimSuffix(entry.Name(), ".bpbundle"), 10, 64)
		if err != nil || seq == 0 {
			continue
		}
		seqs = append(seqs, seq)
		paths[seq] = filepath.Join(directory, entry.Name())
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] > seqs[j] })
	if keep < 0 {
		keep = 0
	}
	retained := make(map[uint64]struct{}, keep+1)
	for _, seq := range seqs[:min(keep, len(seqs))] {
		retained[seq] = struct{}{}
	}
	if protectSeq > 0 {
		retained[protectSeq] = struct{}{}
	}
	for _, seq := range seqs {
		if _, keepSeq := retained[seq]; keepSeq {
			continue
		}
		_ = os.Remove(paths[seq])
	}
}

func capsuleSequenceFromPath(path string, fallback uint64) uint64 {
	name := strings.TrimSuffix(filepath.Base(path), ".bpbundle")
	seq, err := strconv.ParseUint(name, 10, 64)
	if err != nil || seq == 0 {
		return fallback
	}
	return seq
}

func (s *Server) pruneAllCenterCapsules(keep int) {
	root := filepath.Join(s.cfg.Dir, "capsules")
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	protected := make(map[string]uint64)
	if browsers, err := s.store.ListBrowsers(); err == nil {
		for _, browser := range browsers {
			if seq := capsuleSequenceFromPath(browser.LatestCapsulePath, browser.LatestStateSeq); seq > 0 {
				protected[browser.ID] = seq
			}
		}
	}
	for _, entry := range entries {
		if entry.IsDir() && validIdentity(entry.Name()) {
			s.pruneCenterCapsules(entry.Name(), keep, protected[entry.Name()])
		}
	}
}

func (s *Server) ListCenterVaultBackups() []VaultBrowserBackup {
	root := filepath.Join(s.cfg.Dir, "capsules")
	entries, err := os.ReadDir(root)
	if err != nil {
		return []VaultBrowserBackup{}
	}
	browsers, _ := s.store.ListBrowsers()
	nodes, _ := s.store.ListNodes()
	deletedNames, _ := s.deletedBrowserNames()
	activeByID := make(map[string]sqlstore.CenterBrowserRecord, len(browsers))
	for _, browser := range browsers {
		activeByID[browser.ID] = browser
	}
	nodeNames := make(map[string]string, len(nodes))
	for _, node := range nodes {
		nodeNames[node.ID] = node.Name
	}
	type sortedBackup struct {
		backup   VaultBrowserBackup
		modified time.Time
	}
	var results []sortedBackup
	for _, entry := range entries {
		if !entry.IsDir() || !validIdentity(entry.Name()) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, entry.Name()))
		if err != nil {
			continue
		}
		backup := VaultBrowserBackup{BrowserID: entry.Name(), Seqs: []uint64{}}
		latestModified := time.Time{}
		for _, file := range files {
			if file.IsDir() || filepath.Ext(file.Name()) != ".bpbundle" {
				continue
			}
			seq, err := strconv.ParseUint(strings.TrimSuffix(file.Name(), ".bpbundle"), 10, 64)
			if err != nil || seq == 0 {
				continue
			}
			info, err := file.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			backup.Seqs = append(backup.Seqs, seq)
			if info.ModTime().After(latestModified) {
				latestModified = info.ModTime()
			}
			if seq >= backup.LatestSeq {
				backup.LatestSeq = seq
				backup.LatestSize = formatHumanBytes(info.Size())
				backup.LatestTime = info.ModTime().UTC().Format("2006-01-02 15:04:05 UTC")
			}
		}
		if len(backup.Seqs) == 0 {
			continue
		}
		sort.Slice(backup.Seqs, func(i, j int) bool { return backup.Seqs[i] > backup.Seqs[j] })
		if browser, ok := activeByID[backup.BrowserID]; ok {
			backup.Active = true
			backup.NodeName = nodeNames[browser.OwnerNodeID]
			var snapshot browserSnapshot
			_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
			backup.BrowserName = snapshot.Name
			backup.IsRunning = snapshot.RunState != "" && snapshot.RunState != "stopped"
			if snapshot.RunState == "" {
				backup.IsRunning = browser.LeaseDeadlineUnix > s.now().Unix()
			}
		}
		if backup.BrowserName == "" {
			backup.BrowserName = deletedNames[backup.BrowserID]
		}
		if backup.BrowserName == "" {
			backup.BrowserName = backup.BrowserID
		}
		results = append(results, sortedBackup{backup: backup, modified: latestModified})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].modified.After(results[j].modified) })
	backups := make([]VaultBrowserBackup, 0, len(results))
	for _, result := range results {
		backups = append(backups, result.backup)
	}
	return backups
}

func (s *Server) ListRemoteBrowserBackups(ctx context.Context) ([]RemoteBrowserBackup, error) {
	sink := s.currentRemoteSink()
	if sink == nil {
		return nil, errors.New("remote backup sink is not configured")
	}
	scopeLister, ok := sink.(backupsink.ScopeLister)
	if !ok {
		return nil, errors.New("remote backup sink cannot list scopes")
	}
	seqLister, ok := sink.(backupsink.SeqLister)
	if !ok {
		return nil, errors.New("remote backup sink cannot list sequences")
	}
	scopes, err := scopeLister.ListScopes(ctx)
	if err != nil {
		return nil, err
	}
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		return nil, err
	}
	deletedNames, err := s.deletedBrowserNames()
	if err != nil {
		return nil, err
	}
	activeByID := make(map[string]sqlstore.CenterBrowserRecord, len(browsers))
	for _, browser := range browsers {
		activeByID[browser.ID] = browser
	}
	backups := make([]RemoteBrowserBackup, 0, len(scopes))
	for _, scope := range scopes {
		if scope == "_center" || scope == "." || scope == ".." || !validIdentity(scope) {
			continue
		}
		seqs, err := seqLister.ListSeqs(ctx, scope)
		if err != nil {
			return nil, err
		}
		if len(seqs) == 0 {
			continue
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] > seqs[j] })
		backup := RemoteBrowserBackup{BrowserID: scope, Seqs: seqs, LatestSeq: seqs[0]}
		if browser, ok := activeByID[scope]; ok {
			backup.Active = true
			var snapshot browserSnapshot
			_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
			backup.BrowserName = snapshot.Name
			backup.IsRunning = snapshot.RunState != "" && snapshot.RunState != "stopped"
			if snapshot.RunState == "" {
				backup.IsRunning = browser.LeaseDeadlineUnix > s.now().Unix()
			}
		}
		if backup.BrowserName == "" {
			backup.BrowserName = deletedNames[scope]
		}
		if backup.BrowserName == "" {
			backup.BrowserName = scope
		}
		backups = append(backups, backup)
	}
	return backups, nil
}

func (s *Server) RestoreFromCenterVault(browserID string, seq uint64, targetNodeID, passphrase string) (string, error) {
	if !validIdentity(browserID) || browserID == "." || browserID == ".." || seq == 0 {
		return "", errors.New("invalid capsule identity or sequence")
	}
	path := filepath.Join(s.cfg.Dir, "capsules", browserID, fmt.Sprintf("%d.bpbundle", seq))
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return s.ImportCapsuleToNode(targetNodeID, file, passphrase)
}

func (s *Server) RestoreFromRemoteSink(ctx context.Context, browserID string, seq uint64, targetNodeID, passphrase string) (string, error) {
	if !validIdentity(browserID) || browserID == "." || browserID == ".." || seq == 0 {
		return "", errors.New("invalid capsule identity or sequence")
	}
	sink := s.currentRemoteSink()
	if sink == nil {
		return "", errors.New("remote backup sink is not configured")
	}
	temporary, err := os.CreateTemp(s.cfg.Dir, ".restore-remote-*.bpbundle")
	if err != nil {
		return "", err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := sink.Get(ctx, browserID, seq, temporary); err != nil {
		temporary.Close()
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return "", err
	}
	if err := temporary.Close(); err != nil {
		return "", err
	}
	file, err := os.Open(temporaryPath)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return s.ImportCapsuleToNode(targetNodeID, file, passphrase)
}

func (s *Server) DeleteCenterVaultBackup(browserID string, seq uint64) error {
	if !validIdentity(browserID) || browserID == "." || browserID == ".." {
		return errors.New("invalid browser identity")
	}
	browser, err := s.store.GetBrowser(browserID)
	active := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	directory := filepath.Join(s.cfg.Dir, "capsules", browserID)
	if active {
		if seq == 0 {
			return errors.New("活跃浏览器不能删除整个本地金库目录")
		}
		if seq == browser.LatestStateSeq || seq == capsuleSequenceFromPath(browser.LatestCapsulePath, 0) {
			return errors.New("不能删除活跃浏览器最新胶囊")
		}
		return os.Remove(filepath.Join(directory, fmt.Sprintf("%d.bpbundle", seq)))
	}
	if seq == 0 {
		return os.RemoveAll(directory)
	}
	if err := os.Remove(filepath.Join(directory, fmt.Sprintf("%d.bpbundle", seq))); err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return os.Remove(directory)
	}
	return nil
}

func (s *Server) deletedBrowserNames() (map[string]string, error) {
	raw, err := s.store.GetSetting(deletedBrowserNamesSetting)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	names := make(map[string]string)
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return nil, err
	}
	return names, nil
}

func (s *Server) rememberDeletedBrowserName(browser sqlstore.CenterBrowserRecord) error {
	var snapshot browserSnapshot
	if err := json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot); err != nil {
		return err
	}
	if strings.TrimSpace(snapshot.Name) == "" {
		return nil
	}
	names, err := s.deletedBrowserNames()
	if err != nil {
		return err
	}
	names[browser.ID] = snapshot.Name
	encoded, err := json.Marshal(names)
	if err != nil {
		return err
	}
	return s.store.SetSetting(deletedBrowserNamesSetting, string(encoded))
}

func (s *Server) deleteDeletedBrowserName(browserID string) error {
	names, err := s.deletedBrowserNames()
	if err != nil {
		return err
	}
	delete(names, browserID)
	encoded, err := json.Marshal(names)
	if err != nil {
		return err
	}
	return s.store.SetSetting(deletedBrowserNamesSetting, string(encoded))
}

var _ backupsink.ScopeLister = (*backupsink.LocalSink)(nil)
