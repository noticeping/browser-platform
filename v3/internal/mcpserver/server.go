package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/sqlstore"
)

type TargetCapabilities struct {
	VisualInput bool
	Lifecycle   bool
}

type AutomationTarget interface {
	Capabilities() TargetCapabilities
	Screenshot(context.Context) ([]byte, error)
	Click(context.Context, int, int, string) error
	Move(context.Context, int, int) error
	Drag(context.Context, int, int, int, int, string) error
	TypeText(context.Context, string) error
	PressKey(context.Context, string) error
	Scroll(context.Context, int, int, int, int) error
	Navigate(context.Context, string) error
	WaitStable(context.Context) error
	GetClipboard(context.Context) (string, error)
	SetClipboard(context.Context, string) error
}

type TargetResolver interface {
	Target(string) (AutomationTarget, error)
}

type BrowserInfo struct {
	ID      string `json:"browser_id"`
	State   string `json:"state"`
	Running bool   `json:"running"`
}

type InstanceController interface {
	List(context.Context) ([]BrowserInfo, error)
	Start(context.Context, string) error
	Stop(context.Context, string) error
	Status(context.Context, string) (BrowserInfo, error)
	SwitchProxyRound(context.Context, string, string) error
	CollabOwner(context.Context, string) (string, error)
	MarkAIActive(context.Context, string) error
	CollabHandoff(context.Context, string, string) error
	WaitForHuman(context.Context, string, time.Duration) error
	EndOperation(context.Context, string, bool) error
}

type TokenClaims struct {
	ID     string
	Scopes []string
}

type TokenValidator interface {
	ValidateBearer(string) (TokenClaims, error)
}

type AuditEvent struct {
	SessionID string
	TokenID   string
	BrowserID string
	Tool      string
	Succeeded bool
}

type CredentialFiller interface {
	Fill(context.Context, string, string, string, string) error
}

type Config struct {
	PanelOrigin string
	ListenPort  string
	Store       *sqlstore.NodeStore
	Tokens      TokenValidator
	Targets     TargetResolver
	Instances   InstanceController
	Credentials CredentialFiller
	Audit       func(AuditEvent)
	LeaseTTL    time.Duration
}

type Server struct {
	config    Config
	panelHost string
	mu        sync.Mutex
	sessions  map[string]string
	active    map[string]map[uint64]context.CancelFunc
	revoked   map[string]bool
	nextID    uint64
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    serverCapabilities `json:"capabilities"`
	ServerInfo      serverInfo         `json:"serverInfo"`
}

type serverCapabilities struct {
	Tools struct{} `json:"tools"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type toolListResult struct {
	Tools []toolDefinition `json:"tools"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func ToolDefinitions() []json.RawMessage {
	definitions := toolDefinitions()
	result := make([]json.RawMessage, 0, len(definitions))
	for _, definition := range definitions {
		encoded, _ := json.Marshal(definition)
		result = append(result, encoded)
	}
	return result
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolArgs struct {
	BrowserID    string        `json:"browser_id"`
	RoundID      string        `json:"round_id"`
	X            int           `json:"x"`
	Y            int           `json:"y"`
	Button       string        `json:"button"`
	Text         string        `json:"text"`
	Key          string        `json:"key"`
	DeltaX       int           `json:"delta_x"`
	DeltaY       int           `json:"delta_y"`
	URL          string        `json:"url"`
	Value        string        `json:"value"`
	Ticket       string        `json:"ticket"`
	OriginDomain string        `json:"origin_domain"`
	FromX        int           `json:"from_x"`
	FromY        int           `json:"from_y"`
	ToX          int           `json:"to_x"`
	ToY          int           `json:"to_y"`
	RestoreState bool          `json:"restore_state"`
	Reason       string        `json:"reason"`
	Timeout      int           `json:"timeout_seconds"`
	Actions      []batchAction `json:"actions"`
}

type batchAction struct {
	Type    string `json:"type"`
	X       int    `json:"x"`
	Y       int    `json:"y"`
	FromX   int    `json:"from_x"`
	FromY   int    `json:"from_y"`
	ToX     int    `json:"to_x"`
	ToY     int    `json:"to_y"`
	Button  string `json:"button"`
	Text    string `json:"text"`
	Key     string `json:"key"`
	DeltaX  int    `json:"delta_x"`
	DeltaY  int    `json:"delta_y"`
	URL     string `json:"url"`
	DelayMS int    `json:"delay_ms"`
}

type toolContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError"`
}

type textValue struct {
	Value string `json:"value"`
}

func New(config Config) (*Server, error) {
	if config.PanelOrigin == "" || config.Store == nil || config.Tokens == nil || config.Targets == nil || config.Instances == nil {
		return nil, errors.New("MCP server requires origin, store, token validator, targets, and instance controller")
	}
	origin, err := url.Parse(config.PanelOrigin)
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("invalid panel origin")
	}
	if config.LeaseTTL <= 0 {
		config.LeaseTTL = 5 * time.Minute
	}
	return &Server{
		config:    config,
		panelHost: strings.ToLower(origin.Hostname()),
		sessions:  make(map[string]string),
		active:    make(map[string]map[uint64]context.CancelFunc),
		revoked:   make(map[string]bool),
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if !allowedHost(r.Host, s.config.ListenPort, s.panelHost) {
		http.Error(w, "host forbidden", http.StatusForbidden)
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != s.config.PanelOrigin {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}
	authorizations := r.Header.Values("Authorization")
	if len(authorizations) != 1 {
		http.Error(w, "bearer token required", http.StatusUnauthorized)
		return
	}
	token := bearerToken(authorizations[0])
	if token == "" {
		http.Error(w, "bearer token required", http.StatusUnauthorized)
		return
	}
	claims, err := s.config.Tokens.ValidateBearer(token)
	if err != nil || claims.ID == "" {
		http.Error(w, "bearer token rejected", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request rpcRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		s.writeRPC(w, nil, nil, -32700, "invalid JSON-RPC request")
		return
	}
	if request.JSONRPC != "2.0" || request.Method == "" {
		s.writeRPC(w, request.ID, nil, -32600, "invalid JSON-RPC request")
		return
	}
	if request.Method != "initialize" {
		if !s.validSession(r.Header.Get("Mcp-Session-Id"), claims.ID) {
			http.Error(w, "MCP session rejected", http.StatusBadRequest)
			return
		}
	}
	s.dispatch(w, r, request, claims)
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, request rpcRequest, claims TokenClaims) {
	switch request.Method {
	case "initialize":
		sessionID := randomID()
		s.mu.Lock()
		s.sessions[sessionID] = claims.ID
		s.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", sessionID)
		result, _ := json.Marshal(initializeResult{ProtocolVersion: "2025-03-26", ServerInfo: serverInfo{Name: "browser-platform", Version: "3.0"}})
		s.writeRPC(w, request.ID, result, 0, "")
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		result, _ := json.Marshal(toolListResult{Tools: toolDefinitions()})
		s.writeRPC(w, request.ID, result, 0, "")
	case "tools/call":
		s.callTool(w, r, request, claims)
	default:
		s.writeRPC(w, request.ID, nil, -32601, "method not found")
	}
}

func (s *Server) callTool(w http.ResponseWriter, r *http.Request, request rpcRequest, claims TokenClaims) {
	var call toolCallParams
	if err := json.Unmarshal(request.Params, &call); err != nil || call.Name == "" {
		s.writeRPC(w, request.ID, nil, -32602, "invalid tool parameters")
		return
	}
	var args toolArgs
	if err := json.Unmarshal(call.Arguments, &args); err != nil {
		s.writeRPC(w, request.ID, nil, -32602, "invalid tool arguments")
		return
	}
	if call.Name != "browser_list" && args.BrowserID == "" {
		s.writeRPC(w, request.ID, nil, -32602, "browser_id is required")
		return
	}
	if args.BrowserID != "" && !scopeAllows(claims.Scopes, args.BrowserID) {
		s.writeRPC(w, request.ID, nil, -32003, "token scope does not include browser_id")
		return
	}
	sessionID := r.Header.Get("Mcp-Session-Id")
	ctx, cancel, activeID := s.operationContext(r.Context(), claims.ID)
	defer cancel()
	defer s.removeOperation(claims.ID, activeID)
	if ctx.Err() != nil {
		s.writeToolError(w, request.ID, "bearer token revoked")
		return
	}
	leased := requiresLease(call.Name)
	if leased {
		if err := s.config.Store.AcquireAutomationLease(args.BrowserID, sessionID, claims.ID, s.config.LeaseTTL); err != nil {
			s.audit(AuditEvent{SessionID: sessionID, TokenID: claims.ID, BrowserID: args.BrowserID, Tool: call.Name})
			s.writeToolError(w, request.ID, "browser automation lease is held by another session")
			return
		}
		if ctx.Err() != nil {
			_ = s.config.Store.ReleaseAutomationLease(args.BrowserID, sessionID)
			s.writeToolError(w, request.ID, "bearer token revoked")
			return
		}
		defer s.config.Store.ReleaseAutomationLease(args.BrowserID, sessionID)
	}
	result, err := s.execute(ctx, call.Name, args, claims, sessionID)
	s.audit(AuditEvent{SessionID: sessionID, TokenID: claims.ID, BrowserID: args.BrowserID, Tool: call.Name, Succeeded: err == nil})
	if err != nil {
		s.writeToolError(w, request.ID, err.Error())
		return
	}
	encoded, _ := json.Marshal(result)
	s.writeRPC(w, request.ID, encoded, 0, "")
}

func (s *Server) execute(ctx context.Context, name string, args toolArgs, claims TokenClaims, sessionID string) (toolCallResult, error) {
	text := func(value string) toolCallResult {
		return toolCallResult{Content: []toolContent{{Type: "text", Text: value}}}
	}
	if visualTool(name) || name == "proxy_round_switch" || name == "credential_autofill" {
		owner, err := s.config.Instances.CollabOwner(ctx, args.BrowserID)
		if err != nil {
			return toolCallResult{}, errors.New("collaboration state unavailable")
		}
		if owner == "human" {
			return toolCallResult{}, errors.New("visual input is owned by the human")
		}
		if err := s.config.Instances.MarkAIActive(ctx, args.BrowserID); err != nil {
			return toolCallResult{}, err
		}
	}
	switch name {
	case "browser_list":
		browsers, err := s.config.Instances.List(ctx)
		if err != nil {
			return toolCallResult{}, errors.New("browser list failed")
		}
		allowed := make([]BrowserInfo, 0, len(browsers))
		for _, browser := range browsers {
			if scopeAllows(claims.Scopes, browser.ID) {
				allowed = append(allowed, browser)
			}
		}
		encoded, _ := json.Marshal(allowed)
		return text(string(encoded)), nil
	case "browser_start":
		target, err := s.config.Targets.Target(args.BrowserID)
		if err != nil || !target.Capabilities().Lifecycle {
			return toolCallResult{}, errors.New("instance lifecycle is unavailable for this target")
		}
		if err := s.config.Instances.Start(ctx, args.BrowserID); err != nil {
			return toolCallResult{}, errors.New("browser start failed")
		}
		return text("started"), nil
	case "browser_stop":
		target, err := s.config.Targets.Target(args.BrowserID)
		if err != nil || !target.Capabilities().Lifecycle {
			return toolCallResult{}, errors.New("instance lifecycle is unavailable for this target")
		}
		if err := s.config.Instances.Stop(ctx, args.BrowserID); err != nil {
			return toolCallResult{}, errors.New("browser stop failed")
		}
		return text("stopped"), nil
	case "browser_status":
		status, err := s.config.Instances.Status(ctx, args.BrowserID)
		if err != nil {
			return toolCallResult{}, errors.New("browser status failed")
		}
		encoded, _ := json.Marshal(status)
		return text(string(encoded)), nil
	case "proxy_round_switch":
		if err := s.config.Instances.SwitchProxyRound(ctx, args.BrowserID, args.RoundID); err != nil {
			return toolCallResult{}, errors.New("proxy round switch failed")
		}
		return text("proxy round switched"), nil
	case "credential_autofill":
		if s.config.Credentials == nil {
			return toolCallResult{}, errors.New("credential broker unavailable")
		}
		if err := s.config.Credentials.Fill(ctx, args.Ticket, sessionID, args.BrowserID, args.OriginDomain); err != nil {
			return toolCallResult{}, errors.New("credential fill unavailable")
		}
		return text("credentials filled"), nil
	case "request_human_handoff":
		if err := s.config.Instances.CollabHandoff(ctx, args.BrowserID, args.Reason); err != nil {
			return toolCallResult{}, errors.New("human handoff request failed")
		}
		return text("human handoff requested"), nil
	case "wait_for_human":
		if args.Timeout < 1 || args.Timeout > 3600 {
			return toolCallResult{}, errors.New("timeout_seconds must be between 1 and 3600")
		}
		if err := s.config.Instances.WaitForHuman(ctx, args.BrowserID, time.Duration(args.Timeout)*time.Second); err != nil {
			return toolCallResult{}, errors.New("waiting for human handoff completion failed")
		}
		return text("human handed control back to AI"), nil
	case "end_operation":
		if err := s.config.Instances.EndOperation(ctx, args.BrowserID, args.RestoreState); err != nil {
			return toolCallResult{}, errors.New("operation end failed")
		}
		return text("operation ended"), nil
	}
	target, err := s.config.Targets.Target(args.BrowserID)
	if err != nil {
		return toolCallResult{}, errors.New("automation target unavailable")
	}
	if visualTool(name) && !target.Capabilities().VisualInput {
		return toolCallResult{}, errors.New("visual input is unavailable for this target")
	}
	switch name {
	case "screenshot":
		image, err := target.Screenshot(ctx)
		if err != nil {
			return toolCallResult{}, errors.New("screenshot failed")
		}
		return toolCallResult{Content: []toolContent{{Type: "image", Data: base64.StdEncoding.EncodeToString(image), MimeType: "image/png"}}}, nil
	case "click":
		err = target.Click(ctx, args.X, args.Y, args.Button)
	case "double_click":
		err = target.Click(ctx, args.X, args.Y, args.Button)
		if err == nil {
			err = target.Click(ctx, args.X, args.Y, args.Button)
		}
	case "move":
		err = target.Move(ctx, args.X, args.Y)
	case "drag":
		err = target.Drag(ctx, args.FromX, args.FromY, args.ToX, args.ToY, args.Button)
	case "type_text":
		err = target.TypeText(ctx, args.Text)
	case "press_key":
		err = target.PressKey(ctx, args.Key)
	case "scroll":
		err = target.Scroll(ctx, args.X, args.Y, args.DeltaX, args.DeltaY)
	case "navigate":
		err = target.Navigate(ctx, args.URL)
	case "wait_stable":
		err = target.WaitStable(ctx)
	case "clipboard_get":
		value, getErr := target.GetClipboard(ctx)
		if getErr != nil {
			return toolCallResult{}, errors.New("clipboard read failed")
		}
		encoded, _ := json.Marshal(textValue{Value: value})
		return text(string(encoded)), nil
	case "clipboard_set":
		err = target.SetClipboard(ctx, args.Value)
	case "batch_actions":
		if len(args.Actions) == 0 {
			return toolCallResult{}, errors.New("actions are required")
		}
		for _, action := range args.Actions {
			if err := executeBatchAction(ctx, target, action); err != nil {
				return toolCallResult{}, errors.New("batch action failed")
			}
		}
		return text("batch actions completed"), nil
	default:
		return toolCallResult{}, errors.New("tool not found")
	}
	if err != nil {
		return toolCallResult{}, errors.New("automation action failed")
	}
	return text("ok"), nil
}

func executeBatchAction(ctx context.Context, target AutomationTarget, action batchAction) error {
	switch action.Type {
	case "click":
		return target.Click(ctx, action.X, action.Y, action.Button)
	case "double_click":
		if err := target.Click(ctx, action.X, action.Y, action.Button); err != nil {
			return err
		}
		return target.Click(ctx, action.X, action.Y, action.Button)
	case "drag":
		return target.Drag(ctx, action.FromX, action.FromY, action.ToX, action.ToY, action.Button)
	case "move":
		return target.Move(ctx, action.X, action.Y)
	case "type_text":
		return target.TypeText(ctx, action.Text)
	case "press_key":
		return target.PressKey(ctx, action.Key)
	case "scroll":
		return target.Scroll(ctx, action.X, action.Y, action.DeltaX, action.DeltaY)
	case "navigate":
		return target.Navigate(ctx, action.URL)
	case "wait_stable":
		return target.WaitStable(ctx)
	case "clipboard_set":
		return target.SetClipboard(ctx, action.Text)
	case "delay":
		if action.DelayMS < 0 || action.DelayMS > 60000 {
			return errors.New("invalid delay")
		}
		timer := time.NewTimer(time.Duration(action.DelayMS) * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	default:
		return errors.New("unknown batch action")
	}
}

func (s *Server) operationContext(parent context.Context, tokenID string) (context.Context, context.CancelFunc, uint64) {
	ctx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	if s.revoked[tokenID] {
		cancel()
	}
	s.nextID++
	id := s.nextID
	if s.active[tokenID] == nil {
		s.active[tokenID] = make(map[uint64]context.CancelFunc)
	}
	s.active[tokenID][id] = cancel
	s.mu.Unlock()
	return ctx, cancel, id
}

func (s *Server) removeOperation(tokenID string, id uint64) {
	s.mu.Lock()
	delete(s.active[tokenID], id)
	if len(s.active[tokenID]) == 0 {
		delete(s.active, tokenID)
	}
	s.mu.Unlock()
}

func (s *Server) RevokeToken(tokenID string) error {
	s.mu.Lock()
	s.revoked[tokenID] = true
	for _, cancel := range s.active[tokenID] {
		cancel()
	}
	delete(s.active, tokenID)
	for sessionID, boundToken := range s.sessions {
		if boundToken == tokenID {
			delete(s.sessions, sessionID)
		}
	}
	s.mu.Unlock()
	return s.config.Store.ReleaseAutomationLeasesByToken(tokenID)
}

func (s *Server) validSession(sessionID, tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sessionID != "" && s.sessions[sessionID] == tokenID
}

func (s *Server) audit(event AuditEvent) {
	if s.config.Audit != nil {
		s.config.Audit(event)
	}
}

func (s *Server) writeToolError(w http.ResponseWriter, id json.RawMessage, message string) {
	result, _ := json.Marshal(toolCallResult{Content: []toolContent{{Type: "text", Text: message}}, IsError: true})
	s.writeRPC(w, id, result, 0, "")
}

func (s *Server) writeRPC(w http.ResponseWriter, id, result json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	reply := rpcReply{JSONRPC: "2.0", ID: id}
	if code != 0 {
		reply.Error = &rpcError{Code: code, Message: message}
	}
	if result != nil {
		reply.Result = result
	}
	_ = json.NewEncoder(w).Encode(reply)
}

func allowedHost(host, listenPort, panelHost string) bool {
	name := strings.ToLower(strings.TrimSpace(host))
	port := ""
	if name == "[::1]" {
		name = "::1"
	}
	if parsedHost, parsedPort, err := net.SplitHostPort(name); err == nil {
		name, port = parsedHost, parsedPort
	}
	isLoopback := name == "127.0.0.1" || name == "::1" || name == "localhost"
	if !isLoopback && (panelHost == "" || name != panelHost) {
		return false
	}
	if isLoopback && listenPort != "" && port != "" && port != listenPort {
		return false
	}
	return true
}

func bearerToken(header string) string {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

func scopeAllows(scopes []string, browserID string) bool {
	for _, scope := range scopes {
		if scope == "*" || scope == browserID {
			return true
		}
	}
	return false
}

func requiresLease(tool string) bool {
	switch tool {
	case "browser_list", "browser_status", "request_human_handoff", "wait_for_human", "end_operation":
		return false
	}
	return true
}

func randomID() string {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		panic(fmt.Errorf("generate MCP session ID: %w", err))
	}
	return hex.EncodeToString(value)
}

func toolDefinitions() []toolDefinition {
	browser := json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"}}}`)
	return []toolDefinition{
		{Name: "browser_list", Description: "List browsers in the token scope", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "browser_start", Description: "Start a browser instance", InputSchema: browser},
		{Name: "browser_stop", Description: "Stop a browser instance", InputSchema: browser},
		{Name: "browser_status", Description: "Read browser instance status", InputSchema: browser},
		{Name: "proxy_round_switch", Description: "Switch the active proxy round", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"round_id":{"type":"string"}},"required":["browser_id","round_id"]}`)},
		{Name: "screenshot", Description: "Capture the browser display", InputSchema: browser},
		{Name: "click", Description: "Click a display coordinate", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"x":{"type":"integer"},"y":{"type":"integer"},"button":{"type":"string"}},"required":["browser_id","x","y"]}`)},
		{Name: "double_click", Description: "Double-click a display coordinate", InputSchema: browser},
		{Name: "move", Description: "Move the pointer", InputSchema: browser},
		{Name: "type_text", Description: "Type text into the focused field", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"text":{"type":"string"}},"required":["browser_id","text"]}`)},
		{Name: "press_key", Description: "Press a key", InputSchema: browser},
		{Name: "scroll", Description: "Scroll the display", InputSchema: browser},
		{Name: "navigate", Description: "Navigate to a URL", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"url":{"type":"string"}},"required":["browser_id","url"]}`)},
		{Name: "wait_stable", Description: "Wait for the page to become stable", InputSchema: browser},
		{Name: "clipboard_get", Description: "Read the browser clipboard", InputSchema: browser},
		{Name: "clipboard_set", Description: "Set the browser clipboard", InputSchema: browser},
		{Name: "credential_autofill", Description: "Fill credentials using a short-lived origin-bound ticket", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"ticket":{"type":"string"},"origin_domain":{"type":"string"}},"required":["browser_id","ticket","origin_domain"]}`)},
		{Name: "drag", Description: "Drag between display coordinates", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"from_x":{"type":"integer"},"from_y":{"type":"integer"},"to_x":{"type":"integer"},"to_y":{"type":"integer"},"button":{"type":"string"}},"required":["browser_id","from_x","from_y","to_x","to_y"]}`)},
		{Name: "batch_actions", Description: "Run ordered display actions", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"actions":{"type":"array","items":{"type":"object","properties":{"type":{"type":"string"},"x":{"type":"integer"},"y":{"type":"integer"},"from_x":{"type":"integer"},"from_y":{"type":"integer"},"to_x":{"type":"integer"},"to_y":{"type":"integer"},"button":{"type":"string"},"text":{"type":"string"},"key":{"type":"string"},"delta_x":{"type":"integer"},"delta_y":{"type":"integer"},"url":{"type":"string"},"delay_ms":{"type":"integer"}},"required":["type"]}}},"required":["browser_id","actions"]}`)},
		{Name: "request_human_handoff", Description: "Request human control of the browser", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"reason":{"type":"string"}},"required":["browser_id","reason"]}`)},
		{Name: "wait_for_human", Description: "Wait for a human to take control", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"timeout_seconds":{"type":"integer"}},"required":["browser_id","timeout_seconds"]}`)},
		{Name: "end_operation", Description: "End the active browser operation", InputSchema: json.RawMessage(`{"type":"object","properties":{"browser_id":{"type":"string"},"restore_state":{"type":"boolean"}},"required":["browser_id","restore_state"]}`)},
	}
}

func visualTool(name string) bool {
	switch name {
	case "screenshot", "click", "double_click", "move", "drag", "type_text", "press_key", "scroll", "navigate", "wait_stable", "clipboard_get", "clipboard_set", "batch_actions":
		return true
	}
	return false
}
