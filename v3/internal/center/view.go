package center

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
	"browser-platform/v3/internal/viewwidget"
)

func (s *Server) handleCenterView(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/view/"), "/", 2)
	browserID := parts[0]
	subpath := ""
	if len(parts) == 2 {
		subpath = parts[1]
	}
	sessionID, sessionState, ok := s.session(r)
	if !ok {
		target := "/login"
		if r.Method == http.MethodGet && !isCenterWebSocket(r) && browserID != "" && validIdentity(browserID) && (subpath == "" || subpath == "index.html") {
			target = loginRedirectWithNext(r)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	if browserID == "" || !validIdentity(browserID) {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 {
		target := "/view/" + browserID + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		return
	}
	if strings.HasPrefix(subpath, "_bp/") {
		s.handleCenterViewWidgetAPI(w, r, browserID, strings.TrimPrefix(subpath, "_bp/"))
		return
	}
	if isCenterWebSocket(r) {
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || origins[0] != s.cfg.PanelOrigin {
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
	}
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var snapshot browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snapshot)
	if s.browserDisplayDriver(browser, snapshot) == "direct" {
		if isCenterWebSocket(r) || (subpath != "" && subpath != "index.html") {
			http.NotFound(w, r)
			return
		}
		s.renderDirectBrowserView(w, r, sessionID, sessionState.CSRF, browser, snapshot)
		return
	}
	if r.Method == http.MethodGet && !isCenterWebSocket(r) && (subpath == "" || subpath == "index.html") && r.URL.Query().Get("direct") == "1" {
		isRunning := snapshot.RunState == "running" || (snapshot.RunState == "" && browser.LeaseDeadlineUnix > s.now().Unix())
		if !isRunning {
			http.Redirect(w, r, "/browsers/"+browserID, http.StatusSeeOther)
			return
		}
		if s.renderDirectViewHandoff(w, browser, snapshot) {
			return
		}
	}
	ctx, cancel := context.WithCancel(r.Context())
	viewID, release, err := s.registerCenterView(sessionID, browserID, cancel)
	if err != nil {
		cancel()
		http.Error(w, "view session unavailable", http.StatusInternalServerError)
		return
	}
	defer release(viewID, sessionID, browserID)
	injectRoot := !isCenterWebSocket(r) && (subpath == "" || subpath == "index.html")
	proxy := &httputil.ReverseProxy{
		Transport: s.nodeTunnelClient(browser.OwnerNodeID).Transport,
		Director: func(out *http.Request) {
			out.URL.Scheme = "http"
			out.URL.Host = "bp-node"
			out.URL.Path = "/_center/view/" + browserID + "/" + subpath
			out.URL.RawPath = ""
			out.Host = "bp-node"
			out.Header.Del("Cookie")
			if injectRoot {
				out.Header.Del("Accept-Encoding")
				out.Header.Del("If-None-Match")
				out.Header.Del("If-Modified-Since")
			}
			for _, cookie := range r.Cookies() {
				if cookie.Name != "bp_center_session" {
					out.AddCookie(cookie)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "node display unavailable", http.StatusBadGateway)
		},
	}
	if injectRoot {
		cfg := s.viewWidgetConfig(browser)
		proxy.ModifyResponse = func(resp *http.Response) error {
			resp.Header.Set("Cache-Control", "no-store")
			if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
				return nil
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			if readErr != nil {
				return readErr
			}
			injected := viewwidget.InjectHTML(body, cfg)
			resp.Body = io.NopCloser(bytes.NewReader(injected))
			resp.ContentLength = int64(len(injected))
			resp.Header.Set("Content-Length", strconv.Itoa(len(injected)))
			resp.Header.Del("Content-Encoding")
			return nil
		}
	}
	proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) renderDirectBrowserView(w http.ResponseWriter, r *http.Request, sessionID, csrf string, browser sqlstore.CenterBrowserRecord, snapshot browserSnapshot) {
	flash := s.takeFlash(sessionID)
	ownerNode, _ := s.store.GetNode(browser.OwnerNodeID)
	defaults, _ := s.GetBrowserDefaults()
	row := s.browserSummary(browser, ownerNode, snapshot, defaults)
	nodeSummary := s.nodeSummary(ownerNode, 0)
	collabState := snapshot.CollabState
	var roundStatus noderuntime.RoundStatus
	if s.HasNodeTunnel(browser.OwnerNodeID) {
		if liveCollab, err := s.GetCollabState(r.Context(), browser.ID); err == nil {
			collabState = liveCollab
		}
		if row.SessionMode == "account_round" {
			roundStatus, _ = s.GetBrowserRound(r.Context(), browser.ID)
		}
	}
	view := DirectBrowserControlView{
		CSRF:    csrf,
		Browser: row,
		Node:    nodeSummary,
		Collab:  collabState,
		Round:   roundStatus,
	}
	meta := s.pageMeta(csrf, "browsers", row.Name+" · 本机桌面协同控制", "窗口已在节点本机桌面直接运行；在此切换人机协同状态与轮转轮次，关闭窗口后自动封存胶囊。", "/view/"+browser.ID+"/", flash, nil)
	w.Header().Set("Cache-Control", "no-store")
	if err := RenderDirectBrowserControlPage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) viewWidgetConfig(browser sqlstore.CenterBrowserRecord) viewwidget.InjectConfig {
	var snap browserSnapshot
	_ = json.Unmarshal([]byte(browser.SnapshotJSON), &snap)
	name := snap.Name
	if name == "" {
		name = browser.ID
	}
	sessionMode := snap.SessionMode
	if sessionMode == "" {
		if policy, err := s.managedBrowserPolicy(browser); err == nil {
			sessionMode = policy.SessionMode
		}
	}
	return viewwidget.InjectConfig{
		BrowserID:   browser.ID,
		BrowserName: name,
		SessionMode: sessionMode,
	}
}

func (s *Server) handleCenterViewWidgetAPI(w http.ResponseWriter, r *http.Request, browserID, endpoint string) {
	if viewwidget.ServeJS(w, endpoint) {
		return
	}
	if r.Method == http.MethodPost {
		origins := r.Header.Values("Origin")
		if len(origins) > 0 && (len(origins) != 1 || origins[0] != s.cfg.PanelOrigin) {
			http.Error(w, "origin forbidden", http.StatusForbidden)
			return
		}
	}
	browser, err := s.store.GetBrowser(browserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch endpoint {
	case "collab":
		if r.Method == http.MethodGet {
			state, getErr := s.GetCollabState(r.Context(), browserID)
			if getErr != nil {
				http.Error(w, "collab state unavailable", http.StatusBadGateway)
				return
			}
			writeJSON(w, http.StatusOK, state)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action string `json:"action"`
			Reason string `json:"reason"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil || req.Action == "" {
			http.Error(w, "invalid collab action", http.StatusBadRequest)
			return
		}
		state, applyErr := s.ApplyCollabAction(r.Context(), browserID, req.Action, req.Reason)
		if applyErr != nil {
			http.Error(w, "collab action failed", http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, state)
	case "round":
		if r.Method == http.MethodGet {
			st, getErr := s.GetBrowserRound(r.Context(), browserID)
			if getErr != nil {
				http.Error(w, "round status unavailable", http.StatusBadGateway)
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action     string `json:"action"`
			AccountKey string `json:"account_key"`
			RoundID    string `json:"round_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil {
			http.Error(w, "invalid round request", http.StatusBadRequest)
			return
		}
		if req.Action == "close" {
			st, closeErr := s.CloseBrowserRound(r.Context(), browserID)
			if closeErr != nil {
				http.Error(w, "round close failed", http.StatusConflict)
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		}
		roundID := strings.TrimSpace(req.RoundID)
		if roundID == "" {
			roundID = "r-" + strconv.FormatInt(s.now().Unix(), 10)
		}
		st, openErr := s.OpenBrowserRound(r.Context(), browserID, roundID, strings.TrimSpace(req.AccountKey), "")
		if openErr != nil {
			http.Error(w, "round open failed", http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, st)
	case "scaling", "ime", "clipboard":
		if endpoint == "ime" && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit := int64(1 << 16)
		if endpoint == "clipboard" {
			limit = 16 << 20
		}
		var body io.Reader
		var header http.Header
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, limit))
			body = bytes.NewReader(raw)
			header = jsonHeader()
		}
		resp, reqErr := s.nodeTunnelRequest(r.Context(), browser.OwnerNodeID, r.Method,
			"/_center/browsers/"+url.PathEscape(browserID)+"/"+endpoint, body, header)
		if reqErr != nil {
			http.Error(w, endpoint+" unavailable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, limit))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) registerCenterView(sessionID, browserID string, cancel context.CancelFunc) (string, func(string, string, string), error) {
	viewID, err := randomToken(16)
	if err != nil {
		return "", nil, err
	}
	s.tunnelMu.Lock()
	for _, key := range []string{"session:" + sessionID, "browser:" + browserID} {
		if s.centerViews[key] == nil {
			s.centerViews[key] = make(map[string]context.CancelFunc)
		}
		s.centerViews[key][viewID] = cancel
	}
	s.tunnelMu.Unlock()
	return viewID, s.unregisterCenterView, nil
}

func (s *Server) unregisterCenterView(viewID, sessionID, browserID string) {
	s.tunnelMu.Lock()
	for _, key := range []string{"session:" + sessionID, "browser:" + browserID} {
		delete(s.centerViews[key], viewID)
		if len(s.centerViews[key]) == 0 {
			delete(s.centerViews, key)
		}
	}
	s.tunnelMu.Unlock()
}

func (s *Server) closeCenterViews(key string) {
	s.tunnelMu.Lock()
	views := s.centerViews[key]
	delete(s.centerViews, key)
	s.tunnelMu.Unlock()
	for _, cancel := range views {
		cancel()
	}
}

func isCenterWebSocket(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

var _ = noderuntime.CollabState{}
