package center

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/mcpserver"
	"browser-platform/v3/internal/sqlstore"
)

type centerMcpBrowser struct {
	BrowserID  string `json:"browser_id"`
	OwnerNode  string `json:"owner_node_id"`
	OwnerEpoch uint64 `json:"owner_epoch"`
}

type centerRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type centerToolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type centerToolArguments struct {
	BrowserID  string `json:"browser_id"`
	AccountKey string `json:"account_key"`
	RoundID    string `json:"round_id"`
	ItemID     string `json:"item_id"`
	Field      string `json:"field"`
	Target     string `json:"target"`
	Reason     string `json:"reason"`
}

type tokenScope struct {
	Mode       string   `json:"mode"`
	BrowserID  string   `json:"browser_id"`
	BrowserIDs []string `json:"browser_ids"`
	Browsers   []string `json:"browsers"`
	Tags       []string `json:"tags"`
}

func scopeDeniesManagedBrowsers(scopesJSON string) bool {
	var scope tokenScope
	return json.Unmarshal([]byte(scopesJSON), &scope) == nil && scope.Mode == "none"
}

type nodeCapabilities struct {
	MCPURL   string `json:"mcp_url"`
	MCPToken string `json:"mcp_token"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowedMCPHost(r.Host) || !s.allowedMCPOrigin(r.Header.Values("Origin")) {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}
	authorizations := r.Header.Values("Authorization")
	if len(authorizations) != 1 || !strings.HasPrefix(authorizations[0], "Bearer bpai1.") && !strings.HasPrefix(authorizations[0], "Bearer bpoa1.") {
		setMCPAuthenticateHeader(w, s.cfg.PanelOrigin)
		http.Error(w, "MCP token required", http.StatusUnauthorized)
		return
	}
	token := strings.TrimPrefix(authorizations[0], "Bearer ")
	var claims sqlstore.LocalToken
	var tokenLabel string
	var allowCredentialFill bool
	var err error
	if strings.HasPrefix(token, "bpai1.") {
		claims, err = s.store.ValidateMCPToken(token)
		if err == nil {
			record, recordErr := s.store.GetMCPToken(claims.ID)
			if recordErr == nil {
				tokenLabel = record.Label
				allowCredentialFill = record.AllowCredentialFill
			}
		}
	}
	if strings.HasPrefix(token, "bpoa1.") {
		claims, err = s.validateOAuthAccessToken(token)
		if err == nil {
			grant, grantErr := s.store.GetOAuthGrant(claims.ID)
			if grantErr == nil {
				tokenLabel = grant.ClientName
				allowCredentialFill = grant.AllowCredentialFill
			}
		}
	}
	if err != nil {
		setMCPAuthenticateHeader(w, s.cfg.PanelOrigin)
		http.Error(w, "MCP token rejected", http.StatusUnauthorized)
		return
	}
	if scopeDeniesManagedBrowsers(claims.Scopes) {
		http.Error(w, "token has no managed browser access", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request centerRPCRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&request); err != nil || request.JSONRPC != "2.0" || request.Method == "" {
		s.writeMCPError(w, request.ID, -32600, "invalid JSON-RPC request")
		return
	}
	if request.Method != "initialize" && !s.validMCPSession(r.Header.Get("Mcp-Session-Id"), claims.ID) {
		http.Error(w, "MCP session required", http.StatusBadRequest)
		return
	}
	if request.Method == "tools/call" {
		started := time.Now()
		captured := newMCPResponseCapture(w)
		s.dispatchMCP(captured, r, request, claims.ID, claims.Scopes, allowCredentialFill)
		s.recordMCPAudit(r, request, claims.ID, tokenLabel, captured.body.Bytes(), time.Since(started))
		captured.copyTo(w)
		if strings.HasPrefix(token, "bpai1.") {
			_ = s.store.TouchMCPTokenUsed(claims.ID, s.now().Unix())
		}
		return
	}
	s.dispatchMCP(w, r, request, claims.ID, claims.Scopes, allowCredentialFill)
}

func setMCPAuthenticateHeader(w http.ResponseWriter, panelOrigin string) {
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+panelOrigin+`/.well-known/oauth-protected-resource/mcp"`)
}

type mcpResponseCapture struct {
	writer http.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func newMCPResponseCapture(writer http.ResponseWriter) *mcpResponseCapture {
	return &mcpResponseCapture{writer: writer, header: make(http.Header)}
}

func (c *mcpResponseCapture) Header() http.Header { return c.header }

func (c *mcpResponseCapture) WriteHeader(status int) {
	if c.status != 0 {
		return
	}
	c.status = status
}

func (c *mcpResponseCapture) Write(body []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(body)
}

func (c *mcpResponseCapture) copyTo(writer http.ResponseWriter) {
	for key, values := range c.header {
		for _, value := range values {
			writer.Header().Add(key, value)
		}
	}
	if c.status != 0 {
		writer.WriteHeader(c.status)
	}
	_, _ = writer.Write(c.body.Bytes())
}

func (s *Server) recordMCPAudit(r *http.Request, request centerRPCRequest, tokenID, tokenLabel string, response []byte, duration time.Duration) {
	var call centerToolCall
	_ = json.Unmarshal(request.Params, &call)
	var args centerToolArguments
	_ = json.Unmarshal(call.Arguments, &args)
	argsJSON, _ := json.Marshal(map[string]string{"browser_id": args.BrowserID})
	var result struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(response, &result)
	ok, errorCode, summary := result.Error == nil, "", "tool call succeeded"
	if result.Error != nil {
		errorCode, summary = strconv.Itoa(result.Error.Code), "tool call failed"
	}
	_ = s.store.AppendMCPAudit(sqlstore.MCPAuditRecord{CreatedAt: s.now().Unix(), SessionID: r.Header.Get("Mcp-Session-Id"),
		TokenID: tokenID, TokenLabel: tokenLabel, BrowserID: args.BrowserID, Tool: call.Name,
		ArgsSummary: string(argsJSON), DurationMs: duration.Milliseconds(), RemoteIP: clientIP(r),
		OK: ok, ErrorCode: errorCode, Summary: summary})
}

func (s *Server) dispatchMCP(w http.ResponseWriter, r *http.Request, request centerRPCRequest, tokenID, scopesJSON string, allowCredentialFill bool) {
	switch request.Method {
	case "initialize":
		result := json.RawMessage(`{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"browser-platform-center","version":"3.0"}}`)
		sessionID, err := randomToken(24)
		if err != nil {
			s.writeMCPError(w, request.ID, -32000, "session creation failed")
			return
		}
		s.mu.Lock()
		s.mcpSessions[sessionID] = &centerMcpSession{TokenID: tokenID, Nodes: make(map[string]string)}
		s.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", sessionID)
		s.writeMCPReply(w, request.ID, result)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		definitions := mcpserver.ToolDefinitions()
		definitions = append(definitions,
			json.RawMessage(`{"name":"open_account_round","description":"Open a browser account round","inputSchema":{"type":"object","properties":{"browser_id":{"type":"string"},"account_key":{"type":"string"},"round_id":{"type":"string"}},"required":["browser_id","account_key","round_id"]}}`),
			json.RawMessage(`{"name":"close_account_round","description":"Close the browser account round","inputSchema":{"type":"object","properties":{"browser_id":{"type":"string"}},"required":["browser_id"]}}`),
			json.RawMessage(`{"name":"list_browser_accounts","description":"List non-sensitive browser account metadata","inputSchema":{"type":"object","properties":{"browser_id":{"type":"string"}},"required":["browser_id"]}}`),
			json.RawMessage(`{"name":"fill_credential","description":"Fill a bound credential into the browser","inputSchema":{"type":"object","properties":{"browser_id":{"type":"string"},"item_id":{"type":"string"},"field":{"type":"string","enum":["username","password","totp"]},"target":{"type":"string"},"reason":{"type":"string"}},"required":["browser_id","item_id","field","target","reason"]}}`))
		result, _ := json.Marshal(struct {
			Tools []json.RawMessage `json:"tools"`
		}{Tools: definitions})
		s.writeMCPReply(w, request.ID, result)
	case "tools/call":
		s.callMCPTool(w, r, request, scopesJSON, allowCredentialFill)
	default:
		s.writeMCPError(w, request.ID, -32601, "method not found")
	}
}

func (s *Server) callMCPTool(w http.ResponseWriter, r *http.Request, request centerRPCRequest, scopesJSON string, allowCredentialFill bool) {
	var call centerToolCall
	if err := json.Unmarshal(request.Params, &call); err != nil || call.Name == "" {
		s.writeMCPError(w, request.ID, -32602, "invalid tool parameters")
		return
	}
	var arguments centerToolArguments
	if err := json.Unmarshal(call.Arguments, &arguments); err != nil {
		s.writeMCPError(w, request.ID, -32602, "invalid tool arguments")
		return
	}
	if call.Name == "browser_list" {
		s.listMCPBrowsers(w, request.ID, scopesJSON)
		return
	}
	if arguments.BrowserID == "" {
		s.writeMCPError(w, request.ID, -32003, "token scope does not include browser_id")
		return
	}
	browser, err := s.store.GetBrowser(arguments.BrowserID)
	if err != nil {
		s.writeMCPError(w, request.ID, -32004, "browser not found")
		return
	}
	if !scopeAllowsBrowser(scopesJSON, browser.ID, s.managedBrowserTags(browser)) {
		s.writeMCPError(w, request.ID, -32003, "token scope does not include browser_id")
		return
	}
	if call.Name == "open_account_round" || call.Name == "close_account_round" ||
		call.Name == "list_browser_accounts" || call.Name == "fill_credential" {
		s.callCenterMCPTool(w, r, request.ID, browser, call.Name, arguments, allowCredentialFill)
		return
	}
	node, err := s.store.GetNode(browser.OwnerNodeID)
	if err != nil {
		s.writeMCPError(w, request.ID, -32004, "owner node not found")
		return
	}
	var capabilities nodeCapabilities
	_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities)
	useTunnel := s.HasNodeTunnel(browser.OwnerNodeID)
	useDirect := !useTunnel && validNodeMCPURL(capabilities.MCPURL) && capabilities.MCPToken != ""
	if !useTunnel && !useDirect {
		s.writeMCPError(w, request.ID, -32004, "owner node MCP endpoint unavailable")
		return
	}
	var remoteSession string
	if useDirect {
		remoteSession, err = s.nodeMCPSession(r.Context(), r.Header.Get("Mcp-Session-Id"), browser.OwnerNodeID, capabilities)
		if err != nil {
			s.writeMCPError(w, request.ID, -32004, "owner node MCP initialization failed")
			return
		}
	}
	if useTunnel {
		remoteSession, err = s.nodeTunnelMCPSession(r.Context(), r.Header.Get("Mcp-Session-Id"), browser.OwnerNodeID, capabilities)
		if err != nil {
			s.writeMCPError(w, request.ID, -32004, "owner node MCP initialization failed")
			return
		}
	}
	var response *http.Response
	if useDirect {
		response, err = s.callNodeMCP(r.Context(), capabilities, remoteSession, request)
	}
	if useTunnel {
		response, err = s.callNodeTunnelMCP(r.Context(), browser.OwnerNodeID, capabilities.MCPToken, remoteSession, request)
		if err == nil && response.StatusCode == http.StatusBadRequest {
			response.Body.Close()
			s.clearNodeMCPSession(r.Header.Get("Mcp-Session-Id"), browser.OwnerNodeID)
			remoteSession, err = s.nodeTunnelMCPSession(r.Context(), r.Header.Get("Mcp-Session-Id"), browser.OwnerNodeID, capabilities)
			if err == nil {
				response, err = s.callNodeTunnelMCP(r.Context(), browser.OwnerNodeID, capabilities.MCPToken, remoteSession, request)
			}
		}
	}
	if err != nil {
		s.writeMCPError(w, request.ID, -32004, "owner node MCP call failed")
		return
	}
	defer response.Body.Close()
	w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
	w.Header().Set("Mcp-Session-Id", r.Header.Get("Mcp-Session-Id"))
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

func (s *Server) callCenterMCPTool(w http.ResponseWriter, r *http.Request, id json.RawMessage, browser sqlstore.CenterBrowserRecord,
	name string, arguments centerToolArguments, allowCredentialFill bool) {
	writeText := func(value string, failed bool) {
		result, _ := json.Marshal(struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		}{Content: []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}{{Type: "text", Text: value}}, IsError: failed})
		s.writeMCPReply(w, id, result)
	}
	switch name {
	case "open_account_round":
		if arguments.AccountKey == "" || arguments.RoundID == "" {
			writeText("account_key and round_id are required", true)
			return
		}
		status, err := s.OpenBrowserRound(r.Context(), browser.ID, arguments.RoundID, arguments.AccountKey, "")
		if err != nil {
			writeText("account round could not be opened", true)
			return
		}
		encoded, _ := json.Marshal(status)
		writeText(string(encoded), false)
	case "close_account_round":
		status, err := s.CloseBrowserRound(r.Context(), browser.ID)
		if err != nil {
			writeText("account round could not be closed", true)
			return
		}
		encoded, _ := json.Marshal(status)
		writeText(string(encoded), false)
	case "list_browser_accounts":
		policy, err := s.managedBrowserPolicy(browser)
		if err != nil {
			writeText("browser accounts unavailable", true)
			return
		}
		type accountMetadata struct {
			ID        string    `json:"id"`
			Site      string    `json:"site"`
			Status    string    `json:"status"`
			Source    string    `json:"source"`
			Folder    string    `json:"folder"`
			HasSecret bool      `json:"has_secret"`
			HasTOTP   bool      `json:"has_totp"`
			UpdatedAt time.Time `json:"updated_at"`
		}
		accounts := make([]accountMetadata, 0, len(policy.Accounts))
		for _, account := range policy.Accounts {
			accounts = append(accounts, accountMetadata{ID: account.ID, Site: account.Site, Status: account.Status,
				Source: account.Source, Folder: account.Folder, HasSecret: account.HasSecret,
				HasTOTP: account.HasTOTP, UpdatedAt: account.UpdatedAt})
		}
		encoded, _ := json.Marshal(accounts)
		writeText(string(encoded), false)
	case "fill_credential":
		if !allowCredentialFill {
			writeText("token is not allowed to fill credentials", true)
			return
		}
		if arguments.ItemID == "" || arguments.Target == "" || arguments.Reason == "" ||
			(arguments.Field != "username" && arguments.Field != "password" && arguments.Field != "totp") {
			writeText("invalid credential request", true)
			return
		}
		if s.credBroker == nil {
			writeText("credential broker unavailable", true)
			return
		}
		policy, err := s.managedBrowserPolicy(browser)
		if err != nil {
			writeText("browser policy unavailable", true)
			return
		}
		bound := false
		for _, account := range policy.Accounts {
			if account.Source == "broker" && account.ItemID == arguments.ItemID {
				bound = true
				break
			}
		}
		if !bound && policy.AccountPoolFolder != "" {
			item, itemErr := s.credBroker.Item(r.Context(), arguments.ItemID)
			bound = itemErr == nil && item.Folder == policy.AccountPoolFolder
		}
		if !bound {
			writeText("credential is not bound to this browser", true)
			return
		}
		secret, err := s.credBroker.Resolve(r.Context(), arguments.ItemID, arguments.Field, arguments.Target, arguments.Reason)
		if err != nil {
			writeText("credential resolution failed", true)
			return
		}
		payload, err := json.Marshal(struct {
			Value string `json:"value"`
		}{Value: secret.Value})
		secret.Value = ""
		if err != nil {
			writeText("credential delivery failed", true)
			return
		}
		response, err := s.nodeTunnelRequest(r.Context(), browser.OwnerNodeID, http.MethodPost,
			"/_center/browsers/"+browser.ID+"/type-secret", bytes.NewReader(payload), jsonHeader())
		clear(payload)
		if err != nil {
			writeText("credential delivery failed", true)
			return
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			writeText("credential delivery failed", true)
			return
		}
		writeText("credential filled", false)
	}
}

func (s *Server) clearNodeMCPSession(centerSession, nodeID string) {
	s.mu.Lock()
	if session := s.mcpSessions[centerSession]; session != nil {
		delete(session.Nodes, nodeID)
	}
	s.mu.Unlock()
}

func (s *Server) nodeTunnelMCPSession(ctx context.Context, centerSession, nodeID string, capabilities nodeCapabilities) (string, error) {
	s.mu.Lock()
	session := s.mcpSessions[centerSession]
	if session == nil {
		s.mu.Unlock()
		return "", errors.New("center MCP session missing")
	}
	remoteSession := session.Nodes[nodeID]
	s.mu.Unlock()
	if remoteSession != "" {
		return remoteSession, nil
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"browser-platform-center","version":"3.0"}}}`
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bp-node/_center/mcp", strings.NewReader(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	if capabilities.MCPToken != "" {
		request.Header.Set("Authorization", "Bearer "+capabilities.MCPToken)
	}
	response, err := s.nodeTunnelClient(nodeID).Do(request)
	if err != nil {
		return "", err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", errors.New("node MCP initialization rejected")
	}
	remoteSession = response.Header.Get("Mcp-Session-Id")
	if remoteSession == "" {
		return "", errors.New("node MCP session missing")
	}
	s.mu.Lock()
	if session := s.mcpSessions[centerSession]; session != nil {
		session.Nodes[nodeID] = remoteSession
	}
	s.mu.Unlock()
	return remoteSession, nil
}

func (s *Server) callNodeTunnelMCP(ctx context.Context, nodeID, token, session string, rpc centerRPCRequest) (*http.Response, error) {
	encoded, err := json.Marshal(rpc)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bp-node/_center/mcp", bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Mcp-Session-Id", session)
	return s.nodeTunnelClient(nodeID).Do(request)
}

func (s *Server) listMCPBrowsers(w http.ResponseWriter, id json.RawMessage, scopesJSON string) {
	browsers, err := s.store.ListBrowsers()
	if err != nil {
		s.writeMCPError(w, id, -32000, "browser list unavailable")
		return
	}
	scoped := make([]centerMcpBrowser, 0, len(browsers))
	for _, browser := range browsers {
		if !scopeAllowsBrowser(scopesJSON, browser.ID, s.managedBrowserTags(browser)) {
			continue
		}
		scoped = append(scoped, centerMcpBrowser{BrowserID: browser.ID, OwnerNode: browser.OwnerNodeID, OwnerEpoch: browser.OwnerEpoch})
	}
	encoded, _ := json.Marshal(scoped)
	result, _ := json.Marshal(struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}{Content: []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{{Type: "text", Text: string(encoded)}}})
	s.writeMCPReply(w, id, result)
}

func (s *Server) nodeMCPSession(ctx context.Context, centerSession, nodeID string, capabilities nodeCapabilities) (string, error) {
	s.mu.Lock()
	session := s.mcpSessions[centerSession]
	if session == nil {
		s.mu.Unlock()
		return "", errors.New("center MCP session missing")
	}
	remoteSession := session.Nodes[nodeID]
	s.mu.Unlock()
	if remoteSession != "" {
		return remoteSession, nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, capabilities.MCPURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"browser-platform-center","version":"3.0"}}}`))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+capabilities.MCPToken)
	response, err := s.httpClient.Do(request)
	if err != nil {
		return "", err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", errors.New("node MCP initialization rejected")
	}
	remoteSession = response.Header.Get("Mcp-Session-Id")
	if remoteSession == "" {
		return "", errors.New("node MCP session missing")
	}
	s.mu.Lock()
	if session := s.mcpSessions[centerSession]; session != nil {
		session.Nodes[nodeID] = remoteSession
	}
	s.mu.Unlock()
	return remoteSession, nil
}

func (s *Server) callNodeMCP(ctx context.Context, capabilities nodeCapabilities, session string, rpc centerRPCRequest) (*http.Response, error) {
	encoded, err := json.Marshal(rpc)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, capabilities.MCPURL, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+capabilities.MCPToken)
	request.Header.Set("Mcp-Session-Id", session)
	return s.httpClient.Do(request)
}

func (s *Server) allowedMCPHost(host string) bool {
	parsed, err := url.Parse("//" + host)
	if err != nil || parsed.Host != host || parsed.Hostname() == "" {
		return false
	}
	if strings.EqualFold(host, s.panelAuthority) || strings.EqualFold(host, s.panelHost) {
		return true
	}
	address := net.ParseIP(parsed.Hostname())
	return strings.EqualFold(parsed.Hostname(), "localhost") || address != nil && address.IsLoopback()
}

func (s *Server) validMCPSession(sessionID, tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	session := s.mcpSessions[sessionID]
	return session != nil && session.TokenID == tokenID
}

func validNodeMCPURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Path != "/mcp" || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	address := net.ParseIP(parsed.Hostname())
	return strings.EqualFold(parsed.Hostname(), "localhost") || address != nil && address.IsLoopback()
}

func (s *Server) allowedMCPOrigin(origins []string) bool {
	if len(origins) == 0 {
		return true
	}
	return len(origins) == 1 && origins[0] == s.cfg.PanelOrigin
}

func (s *Server) writeMCPReply(w http.ResponseWriter, id, result json.RawMessage) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
	}{JSONRPC: "2.0", ID: id, Result: result})
}

func (s *Server) writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id, Error: struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{Code: code, Message: message}})
}

func (s *Server) managedBrowserTags(browser sqlstore.CenterBrowserRecord) []string {
	if len(browser.DesiredConfigCipher) != 0 {
		plain, err := s.store.OpenDesiredBrowserConfig(browser.DesiredConfigCipher)
		if err == nil {
			var desired centerDispatchedBrowser
			if json.Unmarshal([]byte(plain), &desired) == nil && len(desired.Tags) != 0 {
				return desired.Tags
			}
		}
	}
	var snap browserSnapshot
	if json.Unmarshal([]byte(browser.SnapshotJSON), &snap) == nil {
		return snap.Tags
	}
	return nil
}

func scopeAllowsBrowser(scopesJSON, browserID string, browserTags []string) bool {
	var list []string
	if json.Unmarshal([]byte(scopesJSON), &list) == nil {
		for _, value := range list {
			if value == "*" || value == browserID {
				return true
			}
		}
		return false
	}
	var scope tokenScope
	if json.Unmarshal([]byte(scopesJSON), &scope) != nil {
		return false
	}
	if scope.Mode == "all" || scope.BrowserID == "*" {
		return true
	}
	if scope.BrowserID == browserID {
		return true
	}
	for _, value := range scope.BrowserIDs {
		if value == "*" || value == browserID {
			return true
		}
	}
	for _, value := range scope.Browsers {
		if value == "*" || value == browserID {
			return true
		}
	}
	if scope.Mode == "tags" || len(scope.Tags) != 0 {
		for _, wanted := range scope.Tags {
			for _, tag := range browserTags {
				if wanted == tag {
					return true
				}
			}
		}
		return false
	}
	return false
}

type MCPAuditCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type MCPAuditSummary struct {
	Total       int             `json:"total"`
	Succeeded   int             `json:"succeeded"`
	Failed      int             `json:"failed"`
	SuccessRate float64         `json:"success_rate"`
	AvgMs       int64           `json:"avg_ms"`
	P95Ms       int64           `json:"p95_ms"`
	MaxMs       int64           `json:"max_ms"`
	TopTools    []MCPAuditCount `json:"top_tools"`
	TopErrors   []MCPAuditCount `json:"top_errors"`
}

func SummarizeMCPAudits(rows []sqlstore.MCPAuditRecord) MCPAuditSummary {
	summary := MCPAuditSummary{Total: len(rows), TopTools: []MCPAuditCount{}, TopErrors: []MCPAuditCount{}}
	if len(rows) == 0 {
		return summary
	}
	tools, errorsByCode := make(map[string]int), make(map[string]int)
	durations := make([]int64, 0, len(rows))
	var totalDuration int64
	for _, row := range rows {
		if row.OK {
			summary.Succeeded++
		}
		if !row.OK {
			summary.Failed++
			errorsByCode[row.ErrorCode]++
		}
		tools[row.Tool]++
		durations = append(durations, row.DurationMs)
		totalDuration += row.DurationMs
		if row.DurationMs > summary.MaxMs {
			summary.MaxMs = row.DurationMs
		}
	}
	summary.SuccessRate = float64(summary.Succeeded) / float64(summary.Total)
	summary.AvgMs = totalDuration / int64(summary.Total)
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95Index := (len(durations)*95 + 99) / 100
	summary.P95Ms = durations[p95Index-1]
	summary.TopTools = topAuditCounts(tools)
	summary.TopErrors = topAuditCounts(errorsByCode)
	return summary
}

func topAuditCounts(counts map[string]int) []MCPAuditCount {
	result := make([]MCPAuditCount, 0, len(counts))
	for name, count := range counts {
		result = append(result, MCPAuditCount{Name: name, Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count == result[j].Count {
			return result[i].Name < result[j].Name
		}
		return result[i].Count > result[j].Count
	})
	if len(result) > 5 {
		return result[:5]
	}
	return result
}
