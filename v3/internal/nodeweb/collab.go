package nodeweb

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func (s *Server) GetCollabState(browserID string) noderuntime.CollabState {
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		return noderuntime.CollabState{}
	}
	policy := noderuntime.ParseBrowserPolicy(browser.Config.PolicyJSON)
	allowed := true
	if policy.CollabAllowed != nil {
		allowed = *policy.CollabAllowed
	}
	s.collabMu.Lock()
	state, exists := s.collabStates[browserID]
	if !exists {
		state = noderuntime.CollabState{Allowed: allowed, ReadOnlyView: policy.CollabReadOnly, UpdatedAt: time.Now().Unix()}
		if encoded, loadErr := s.store.GetSetting("collab:" + browserID); loadErr == nil {
			_ = json.Unmarshal([]byte(encoded), &state)
		}
		s.collabStates[browserID] = state
	}
	state.Allowed, state.ReadOnlyView = allowed, policy.CollabReadOnly
	s.collabStates[browserID] = state
	if s.collabNotify[browserID] == nil {
		s.collabNotify[browserID] = make(chan struct{})
	}
	s.collabMu.Unlock()
	return state
}

func (s *Server) ApplyCollabAction(browserID, action, reason string) (noderuntime.CollabState, error) {
	state := s.GetCollabState(browserID)
	switch action {
	case "takeover":
		if !state.Allowed {
			return state, errors.New("human collaboration is not allowed")
		}
		state.Active, state.Owner, state.Reason = true, "human", reason
	case "resume_ai":
		state.Active, state.Owner, state.Reason = true, "ai", reason
	case "abort":
		state.Active, state.Owner, state.Reason, state.AutoStartedByAI = false, "", reason, false
	case "toggle_readonly":
		state.ReadOnlyView = !state.ReadOnlyView
		if err := s.updateCollabPolicy(browserID, func(policy *noderuntime.BrowserPolicy) {
			policy.CollabReadOnly = state.ReadOnlyView
		}); err != nil {
			return state, err
		}
	case "set_allowed":
		state.Allowed = !state.Allowed
		allowed := state.Allowed
		if err := s.updateCollabPolicy(browserID, func(policy *noderuntime.BrowserPolicy) {
			policy.CollabAllowed = &allowed
		}); err != nil {
			return state, err
		}
	case "request_handoff":
		if !state.Allowed {
			return state, errors.New("human collaboration is not allowed")
		}
		state.Active, state.Owner, state.Reason = true, "human", reason
	case "end_operation":
		state.Active, state.Owner, state.Reason, state.AutoStartedByAI = false, "", reason, false
	default:
		return state, errors.New("unknown collaboration action")
	}
	state.UpdatedAt = time.Now().Unix()
	if err := s.storeCollabState(browserID, state); err != nil {
		return state, err
	}
	return state, nil
}

func (s *Server) WaitForHuman(ctx context.Context, browserID string, timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		state := s.GetCollabState(browserID)
		if !state.Active {
			return errors.New("human aborted AI operation")
		}
		if state.Owner == "ai" {
			return nil
		}
		s.collabMu.Lock()
		changed := s.collabNotify[browserID]
		if changed == nil {
			changed = make(chan struct{})
			s.collabNotify[browserID] = changed
		}
		s.collabMu.Unlock()
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-changed:
		}
	}
}

func (s *Server) EndCollabOperation(ctx context.Context, browserID string, restoreState bool) error {
	state := s.GetCollabState(browserID)
	if restoreState && state.AutoStartedByAI {
		browser, err := s.store.LoadBrowser(browserID)
		if err != nil {
			return err
		}
		if browser.RunState == "running" {
			if err := s.manager.Stop(ctx, browserID); err != nil {
				return err
			}
			s.notifyCenterSync()
		}
	}
	_, err := s.ApplyCollabAction(browserID, "end_operation", "")
	return err
}

func (s *Server) markAutoStartedByAI(browserID string) error {
	state := s.GetCollabState(browserID)
	state.Active, state.Owner, state.AutoStartedByAI = true, "ai", true
	state.UpdatedAt = time.Now().Unix()
	return s.storeCollabState(browserID, state)
}

func (s *Server) storeCollabState(browserID string, state noderuntime.CollabState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	s.collabMu.Lock()
	defer s.collabMu.Unlock()
	if err := s.store.SetSetting("collab:"+browserID, string(encoded)); err != nil {
		return err
	}
	s.collabStates[browserID] = state
	changed := s.collabNotify[browserID]
	if changed == nil {
		changed = make(chan struct{})
		s.collabNotify[browserID] = changed
	}
	close(changed)
	s.collabNotify[browserID] = make(chan struct{})
	return nil
}

func (s *Server) updateCollabPolicy(browserID string, update func(*noderuntime.BrowserPolicy)) error {
	if err := s.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		policy := noderuntime.ParseBrowserPolicy(config.PolicyJSON)
		update(&policy)
		encoded, err := json.Marshal(policy)
		if err != nil {
			return err
		}
		config.PolicyJSON = string(encoded)
		return nil
	}); err != nil {
		return err
	}
	s.notifyCenterSync()
	return nil
}

func (s *Server) centerCollab(w http.ResponseWriter, r *http.Request, browserID string) {
	if r.Method == http.MethodGet {
		writeNodeJSON(w, http.StatusOK, s.GetCollabState(browserID))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request.Action == "" {
		http.Error(w, "invalid collaboration action", http.StatusBadRequest)
		return
	}
	state, err := s.ApplyCollabAction(browserID, request.Action, request.Reason)
	if err != nil {
		http.Error(w, "collaboration action failed", http.StatusConflict)
		return
	}
	browser, err := s.store.LoadBrowser(browserID)
	if err != nil {
		http.Error(w, "browser not found", http.StatusNotFound)
		return
	}
	writeNodeJSON(w, http.StatusOK, struct {
		CollabState noderuntime.CollabState `json:"collab_state"`
		State       managedBrowserState     `json:"state"`
	}{CollabState: state, State: managedBrowserState{BrowserID: browser.ID, OwnerEpoch: browser.OwnerEpoch,
		StateSeq: browser.StateSeq, ConfigRev: browser.ConfigRev, RunState: browser.RunState,
		SnapshotJSON: s.browserSnapshotJSON(browser)}})
}
