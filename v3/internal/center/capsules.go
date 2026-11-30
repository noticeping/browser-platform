package center

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"browser-platform/v3/internal/capsule"
)

type recoveryRequest struct {
	BrowserID  string `json:"browser_id"`
	NodeID     string `json:"node_id"`
	OwnerEpoch uint64 `json:"owner_epoch"`
}

func (s *Server) handleCapsuleAPI(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v3/capsules/"), "/"), "/")
	if len(parts) != 2 || !validIdentity(parts[0]) {
		http.NotFound(w, r)
		return
	}
	sequence, err := parseSequence(parts[1])
	if err != nil {
		http.Error(w, "invalid capsule sequence", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodPut {
		s.putCapsule(w, r, parts[0], sequence)
		return
	}
	if r.Method == http.MethodGet {
		s.getCapsule(w, r, parts[0], sequence)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) putCapsule(w http.ResponseWriter, r *http.Request, browserID string, sequence uint64) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.Error(w, "browser not found", http.StatusNotFound)
		return
	}
	if _, _, err := s.verifyNode(r, browser.OwnerNodeID); err != nil {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	if browser.LatestStateSeq >= sequence {
		http.Error(w, "capsule sequence is stale", http.StatusConflict)
		return
	}
	capsuleDir := filepath.Join(s.cfg.Dir, "capsules", browserID)
	if err := os.MkdirAll(capsuleDir, 0o700); err != nil {
		http.Error(w, "capsule directory unavailable", http.StatusInternalServerError)
		return
	}
	temporary, err := os.CreateTemp(capsuleDir, ".capsule-*.tmp")
	if err != nil {
		http.Error(w, "capsule write failed", http.StatusInternalServerError)
		return
	}
	defer os.Remove(temporary.Name())
	hasher := sha256.New()
	r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
	if _, err := io.Copy(io.MultiWriter(temporary, hasher), r.Body); err != nil {
		temporary.Close()
		http.Error(w, "capsule upload failed", http.StatusBadRequest)
		return
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		http.Error(w, "capsule write failed", http.StatusInternalServerError)
		return
	}
	if err := temporary.Close(); err != nil {
		http.Error(w, "capsule write failed", http.StatusInternalServerError)
		return
	}
	file, err := os.Open(temporary.Name())
	if err != nil {
		http.Error(w, "capsule read failed", http.StatusInternalServerError)
		return
	}
	header, inspectErr := capsule.InspectHeader(file)
	file.Close()
	if inspectErr != nil || header.BrowserID != browserID || header.StateSeq != sequence || header.OwnerEpoch != browser.OwnerEpoch {
		http.Error(w, "capsule header mismatch", http.StatusBadRequest)
		return
	}
	path := filepath.Join(capsuleDir, fmt.Sprintf("%d.bpbundle", sequence))
	if err := os.Rename(temporary.Name(), path); err != nil {
		http.Error(w, "capsule publish failed", http.StatusInternalServerError)
		return
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if err := s.store.UpdateBrowserSnapshot(browserID, browser.LeaseDeadlineUnix, sequence, path, digest, browser.SnapshotJSON); err != nil {
		http.Error(w, "capsule index update failed", http.StatusInternalServerError)
		return
	}
	s.pruneCenterCapsules(browserID, s.GetBrowserCapsuleBackupConfig().CenterKeepCount, sequence)
	s.mirrorCapsule(browserID, sequence, path, digest)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getCapsule(w http.ResponseWriter, r *http.Request, browserID string, sequence uint64) {
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.Error(w, "browser not found", http.StatusNotFound)
		return
	}
	if _, _, err := s.verifyNode(r, browser.OwnerNodeID); err != nil {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	knownPath := ""
	if browser.LatestStateSeq == sequence {
		knownPath = browser.LatestCapsulePath
	}
	path, err := s.ensureCenterCapsule(r.Context(), browserID, sequence, knownPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/vnd.browser-platform.bpbundle")
	w.Header().Set("Content-Disposition", "attachment; filename=\"capsule.bpbundle\"")
	_, _ = io.Copy(w, file)
}

func (s *Server) handleRecoveryDEK(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request recoveryRequest
	if err := decodeJSON(w, r, &request, 1<<20); err != nil || !validIdentity(request.BrowserID) || !validIdentity(request.NodeID) {
		http.Error(w, "invalid recovery request", http.StatusBadRequest)
		return
	}
	if _, _, err := s.verifyNode(r, request.NodeID); err != nil {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	browser, err := s.store.GetBrowser(request.BrowserID)
	if err != nil || browser.OwnerNodeID != request.NodeID || browser.OwnerEpoch != request.OwnerEpoch {
		http.Error(w, "browser owner epoch rejected", http.StatusConflict)
		return
	}
	if browser.LatestCapsulePath == "" {
		http.Error(w, "latest capsule unavailable", http.StatusNotFound)
		return
	}
	file, err := os.Open(browser.LatestCapsulePath)
	if err != nil {
		http.Error(w, "latest capsule unavailable", http.StatusNotFound)
		return
	}
	defer file.Close()
	header, err := capsule.InspectHeader(file)
	if err != nil || header.BrowserID != request.BrowserID {
		http.Error(w, "latest capsule is invalid", http.StatusConflict)
		return
	}
	dek, err := capsule.UnwrapCenterDEK(header, s.vaultKey.PrivateKey)
	if err != nil {
		http.Error(w, "capsule key recovery failed", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		DEKHex string `json:"dek_hex"`
	}{DEKHex: hex.EncodeToString(dek)})
	clear(dek)
}
