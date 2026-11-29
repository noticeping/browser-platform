package center

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

type browserCredentialMetadata struct {
	BrowserID string                       `json:"browser_id"`
	Accounts  []noderuntime.BrowserAccount `json:"accounts"`
}

func (s *Server) handleDirectCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	origin := r.Header.Get("Origin")
	if origin != "" && s.directCredentialOriginAllowed(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Add("Vary", "Origin")
	}
	if r.Method == http.MethodOptions {
		if origin == "" || !s.directCredentialOriginAllowed(origin) {
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/api/direct-credentials/list" && r.Method == http.MethodGet {
		s.listDirectCredentialMetadata(w, r)
		return
	}
	if r.URL.Path == "/api/direct-credentials/resolve" && r.Method == http.MethodPost {
		s.resolveDirectCredential(w, r)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) directCredentialOriginAllowed(origin string) bool {
	if origin == s.cfg.PanelOrigin {
		return true
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return false
	}
	for _, node := range nodes {
		settings, err := s.NodeDirectConfig(node.ID)
		if err == nil && settings.DirectOrigin != "" && origin == settings.DirectOrigin {
			return true
		}
	}
	return false
}

func (s *Server) listDirectCredentialMetadata(w http.ResponseWriter, r *http.Request) {
	browserID := r.URL.Query().Get("browser_id")
	admin := s.adminSession(r)
	token := bearerValue(r.Header.Get("Authorization"))
	if !admin && (browserID == "" || !s.ValidateCredToken(token, browserID)) {
		http.Error(w, "credential token rejected", http.StatusUnauthorized)
		return
	}
	var records []sqlstore.CenterBrowserRecord
	if browserID != "" {
		browser, err := s.store.GetBrowser(browserID)
		if err != nil {
			http.Error(w, "browser unavailable", http.StatusNotFound)
			return
		}
		records = []sqlstore.CenterBrowserRecord{browser}
	}
	if browserID == "" {
		var err error
		records, err = s.store.ListBrowsers()
		if err != nil {
			http.Error(w, "browser listing failed", http.StatusInternalServerError)
			return
		}
	}
	result := make([]browserCredentialMetadata, 0, len(records))
	for _, browser := range records {
		policy, err := s.managedBrowserPolicy(browser)
		if err != nil {
			http.Error(w, "browser policy unavailable", http.StatusInternalServerError)
			return
		}
		accounts := append([]noderuntime.BrowserAccount(nil), policy.Accounts...)
		if browserID != "" && policy.AccountPoolFolder != "" && s.credBroker != nil && s.credBroker.Configured() {
			if poolItems, pErr := s.credBroker.Items(r.Context(), policy.AccountPoolFolder, "", ""); pErr == nil {
				seen := make(map[string]bool, len(accounts))
				for _, acc := range accounts {
					if acc.ItemID != "" {
						seen[acc.ItemID] = true
					}
				}
				for _, item := range poolItems {
					if seen[item.ID] {
						continue
					}
					accountName := item.Username
					if accountName == "" {
						accountName = item.Name
					}
					accounts = append(accounts, noderuntime.BrowserAccount{
						ID: "pool-" + item.ID, Site: item.SiteLabel(), Account: accountName, Status: "active",
						Source: "broker", ItemID: item.ID, Folder: item.Folder,
						HasSecret: item.HasPassword, HasTOTP: item.HasTOTP,
					})
				}
			}
		}
		result = append(result, browserCredentialMetadata{BrowserID: browser.ID, Accounts: accounts})
	}
	writeJSON(w, http.StatusOK, struct {
		Browsers []browserCredentialMetadata `json:"browsers"`
	}{Browsers: result})
}

func (s *Server) resolveDirectCredential(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request struct {
		BrowserID string `json:"browser_id"`
		ItemID    string `json:"item_id"`
		Field     string `json:"field"`
		Target    string `json:"target"`
		Reason    string `json:"reason"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil || request.BrowserID == "" || request.ItemID == "" ||
		(request.Field != "username" && request.Field != "password" && request.Field != "totp") {
		http.Error(w, "invalid credential request", http.StatusBadRequest)
		return
	}
	if !s.adminSession(r) && !s.ValidateCredToken(bearerValue(r.Header.Get("Authorization")), request.BrowserID) {
		http.Error(w, "credential token rejected", http.StatusUnauthorized)
		return
	}
	browser, err := s.store.GetBrowser(request.BrowserID)
	if err != nil {
		http.Error(w, "browser unavailable", http.StatusNotFound)
		return
	}
	policy, err := s.managedBrowserPolicy(browser)
	if err != nil {
		http.Error(w, "browser policy unavailable", http.StatusInternalServerError)
		return
	}
	if s.credBroker == nil {
		http.Error(w, "credential broker unavailable", http.StatusServiceUnavailable)
		return
	}
	bound := false
	for _, account := range policy.Accounts {
		if account.Source == "broker" && account.ItemID == request.ItemID {
			bound = true
			break
		}
	}
	if !bound && policy.AccountPoolFolder != "" {
		item, itemErr := s.credBroker.Item(r.Context(), request.ItemID)
		bound = itemErr == nil && item.Folder == policy.AccountPoolFolder
	}
	if !bound {
		http.Error(w, "credential item is not bound to this browser", http.StatusForbidden)
		return
	}
	secret, err := s.credBroker.Resolve(r.Context(), request.ItemID, request.Field, request.Target, request.Reason)
	if err != nil {
		http.Error(w, "credential resolution failed", http.StatusBadGateway)
		return
	}
	secret.ItemID = request.ItemID
	secret.Field = request.Field
	writeJSON(w, http.StatusOK, secret)
}

func (s *Server) managedBrowserPolicy(browser sqlstore.CenterBrowserRecord) (noderuntime.BrowserPolicy, error) {
	var desired centerDispatchedBrowser
	if len(browser.DesiredConfigCipher) != 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err != nil {
			return noderuntime.BrowserPolicy{}, err
		}
		if err := json.Unmarshal([]byte(plain), &desired); err != nil {
			return noderuntime.BrowserPolicy{}, err
		}
		if desired.PolicyJSON != "" {
			if !json.Valid([]byte(desired.PolicyJSON)) {
				return noderuntime.BrowserPolicy{}, errors.New("invalid browser policy JSON")
			}
			policy := noderuntime.ParseBrowserPolicy(desired.PolicyJSON)
			return policy, noderuntime.ValidateBrowserPolicy(policy)
		}
	}
	var snapshot struct {
		PolicyJSON string `json:"policy_json"`
	}
	if err := json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot); err != nil {
		return noderuntime.BrowserPolicy{}, err
	}
	if snapshot.PolicyJSON != "" && !json.Valid([]byte(snapshot.PolicyJSON)) {
		return noderuntime.BrowserPolicy{}, errors.New("invalid browser policy JSON")
	}
	policy := noderuntime.ParseBrowserPolicy(snapshot.PolicyJSON)
	return policy, noderuntime.ValidateBrowserPolicy(policy)
}

func (s *Server) adminSession(r *http.Request) bool {
	_, _, ok := s.session(r)
	return ok
}

func bearerValue(header string) string {
	value, found := strings.CutPrefix(header, "Bearer ")
	if !found {
		return ""
	}
	return value
}
