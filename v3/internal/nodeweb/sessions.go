package nodeweb

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
)

func (s *Server) centerSessions(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_center/sessions" {
		if r.Method == http.MethodPost {
			s.createEphemeralSession(w, r)
			return
		}
		if r.Method == http.MethodGet {
			sessions := s.sessions.List()
			if sessions == nil {
				sessions = []noderuntime.EphemeralSessionSummary{}
			}
			writeNodeJSON(w, http.StatusOK, struct {
				Sessions []noderuntime.EphemeralSessionSummary `json:"sessions"`
			}{Sessions: sessions})
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/_center/sessions/")
	parts := strings.SplitN(path, "/", 3)
	if parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	sid := parts[0]
	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			summary, ok := s.sessions.Get(sid)
			if !ok {
				http.NotFound(w, r)
				return
			}
			writeNodeJSON(w, http.StatusOK, summary)
			return
		}
		if r.Method == http.MethodDelete {
			if err := s.sessions.Delete(r.Context(), sid); err != nil {
				if errors.Is(err, noderuntime.ErrSessionNotFound) {
					http.NotFound(w, r)
					return
				}
				http.Error(w, "session deletion failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parts[1] == "extend" && len(parts) == 2 {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var request struct {
			ExtendSeconds int `json:"extend_seconds"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&request); err != nil {
			http.Error(w, "invalid extension request", http.StatusBadRequest)
			return
		}
		summary, err := s.sessions.Extend(sid, request.ExtendSeconds)
		if errors.Is(err, noderuntime.ErrSessionNotFound) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, noderuntime.ErrSessionInvalid) {
			http.Error(w, "invalid session extension", http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, "session extension failed", http.StatusInternalServerError)
			return
		}
		writeNodeJSON(w, http.StatusOK, summary)
		return
	}
	if parts[1] == "connect" && len(parts) == 2 {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.sessions.ProxyControlWS(w, r, sid)
		return
	}
	if parts[1] == "view" && len(parts) == 3 {
		summary, ok := s.sessions.Get(sid)
		if !ok || !summary.HasView {
			http.NotFound(w, r)
			return
		}
		r.URL.Path = "/" + parts[2]
		r.URL.RawPath = ""
		s.display.DirectProxyHandler(sid).ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) createEphemeralSession(w http.ResponseWriter, r *http.Request) {
	var request struct {
		SessionID              string                       `json:"session_id"`
		Label                  string                       `json:"label"`
		Engine                 string                       `json:"engine"`
		Protocol               string                       `json:"protocol"`
		DisplayMode            string                       `json:"display_mode"`
		OSPersona              string                       `json:"os_persona"`
		RegionID               string                       `json:"region_id"`
		DisplayID              string                       `json:"display_id"`
		CustomRegion           *fptemplates.RegionTemplate  `json:"region"`
		CustomDisplay          *fptemplates.DisplayTemplate `json:"display"`
		ProxyURL               string                       `json:"proxy_url"`
		ProxySuffixMode        string                       `json:"proxy_suffix_mode"`
		ProxyAccount           string                       `json:"proxy_account"`
		ProxyCAPEM             string                       `json:"proxy_ca_pem"`
		TTLSeconds             int                          `json:"ttl_seconds"`
		DisconnectGraceSeconds int                          `json:"disconnect_grace_seconds"`
		MaxSessions            int                          `json:"max_sessions"`
		MinFreeMemMiB          *int                         `json:"min_free_mem_mib,omitempty"`
		MinFreeDiskMiB         *int                         `json:"min_free_disk_mib,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid session request", http.StatusBadRequest)
		return
	}
	engine, protocol, err := engines.ResolveAutomationTarget(strings.TrimSpace(request.Engine), strings.TrimSpace(request.Protocol))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	region := fptemplates.RegionTemplate{}
	if request.CustomRegion != nil {
		region = *request.CustomRegion
	}
	if request.CustomRegion == nil && request.RegionID != "" {
		var found bool
		region, found = findRegion(request.RegionID)
		if !found {
			http.Error(w, "invalid session region", http.StatusBadRequest)
			return
		}
	}
	if request.CustomRegion == nil && request.RegionID == "" {
		region = fptemplates.BuiltinRegions()[0]
	}
	display := fptemplates.DisplayTemplate{}
	if request.CustomDisplay != nil {
		display = *request.CustomDisplay
	}
	if request.CustomDisplay == nil && request.DisplayID != "" {
		var found bool
		display, found = findDisplay(request.DisplayID)
		if !found {
			http.Error(w, "invalid session display", http.StatusBadRequest)
			return
		}
	}
	if request.CustomDisplay == nil && request.DisplayID == "" {
		display = fptemplates.BuiltinDisplays()[0]
	}
	engineRoot, err := s.resolveRegisteredEngineRoot(engine)
	if err != nil {
		http.Error(w, "engine registration lookup failed", http.StatusInternalServerError)
		return
	}
	defaultsRaw, _ := s.store.GetSetting("browser_defaults_json")
	defaults := noderuntime.ParseBrowserDefaults(defaultsRaw)
	minFreeMemMiB, minFreeDiskMiB := defaults.MinFreeMemMiB, defaults.MinFreeDiskMiB
	if request.MinFreeMemMiB != nil {
		minFreeMemMiB = *request.MinFreeMemMiB
	}
	if request.MinFreeDiskMiB != nil {
		minFreeDiskMiB = *request.MinFreeDiskMiB
	}
	summary, err := s.sessions.Create(r.Context(), noderuntime.CreateSessionSpec{
		SessionID: request.SessionID, Label: request.Label, Engine: engine, EngineDir: engineRoot,
		Protocol: protocol, DisplayMode: request.DisplayMode, OSPersona: request.OSPersona,
		Region: region, Display: display, ProxyURL: request.ProxyURL, ProxySuffixMode: request.ProxySuffixMode,
		ProxyAccount: request.ProxyAccount, ProxyCAPEM: request.ProxyCAPEM, TTLSeconds: request.TTLSeconds,
		DisconnectGraceSeconds: request.DisconnectGraceSeconds, MaxSessions: request.MaxSessions,
		MinFreeMemMiB: minFreeMemMiB, MinFreeDiskMiB: minFreeDiskMiB,
	})
	if errors.Is(err, noderuntime.ErrSessionQuotaExceeded) {
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	if errors.Is(err, noderuntime.ErrSessionInsufficientResources) {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if errors.Is(err, noderuntime.ErrSessionInvalid) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errors.Is(err, noderuntime.ErrSessionStartFailed) {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if err != nil {
		http.Error(w, "session creation failed", http.StatusInternalServerError)
		return
	}
	writeNodeJSON(w, http.StatusCreated, summary)
}

func (s *Server) resolveRegisteredEngineRoot(engine string) (string, error) {
	registered, err := s.store.ListEngines()
	if err != nil {
		return "", err
	}
	sort.Slice(registered, func(i, j int) bool { return registered[i].InstalledAt > registered[j].InstalledAt })
	for _, item := range registered {
		if item.Engine == engine && item.GOOS == runtime.GOOS && item.GOARCH == runtime.GOARCH && item.InstallDir != "" {
			return filepath.Dir(filepath.Clean(item.InstallDir)), nil
		}
	}
	return s.cfg.EngineRoot, nil
}
