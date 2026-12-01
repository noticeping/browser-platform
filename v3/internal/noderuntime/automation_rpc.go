package noderuntime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"browser-platform/v3/internal/mcpserver"
)

type automationRequest struct {
	Action string `json:"action"`
	X      int    `json:"x"`
	Y      int    `json:"y"`
	FromX  int    `json:"from_x"`
	FromY  int    `json:"from_y"`
	ToX    int    `json:"to_x"`
	ToY    int    `json:"to_y"`
	DeltaX int    `json:"delta_x"`
	DeltaY int    `json:"delta_y"`
	Button string `json:"button"`
	Text   string `json:"text"`
	Key    string `json:"key"`
	URL    string `json:"url"`
	Value  string `json:"value"`
}

type AutomationServer struct {
	socketPath      string
	probeSocketPath string
	target          mcpserver.AutomationTarget
	server          *http.Server
	mu              sync.Mutex
	bridges         map[string]*probeBridge
	closed          bool
	closeOnce       sync.Once
	closeErr        error
}

type probeBridge struct {
	listener    net.Listener
	unixPath    string
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	timer       *time.Timer
	closed      bool
}

func NewAutomationServer(socketPath string, target mcpserver.AutomationTarget, probeSocketPath string) (*AutomationServer, error) {
	_ = os.Remove(socketPath)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		listener.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}
	automation := &AutomationServer{
		socketPath: socketPath, probeSocketPath: probeSocketPath, target: target,
		bridges: make(map[string]*probeBridge),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/action", automation.handleAction)
	mux.HandleFunc("/probe-bridge", automation.handleProbeBridge)
	automation.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = automation.server.Serve(listener) }()
	return automation, nil
}

func (s *AutomationServer) handleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request automationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		http.Error(w, "invalid automation request", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	switch request.Action {
	case "screenshot":
		image, err := s.target.Screenshot(ctx)
		if err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(image)
		return
	case "get_clipboard":
		value, err := s.target.GetClipboard(ctx)
		if err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Value string `json:"value"`
		}{Value: value})
		return
	case "click":
		if err := s.target.Click(ctx, request.X, request.Y, request.Button); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "move":
		if err := s.target.Move(ctx, request.X, request.Y); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "drag":
		if err := s.target.Drag(ctx, request.FromX, request.FromY, request.ToX, request.ToY, request.Button); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "type_text":
		if err := s.target.TypeText(ctx, request.Text); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "press_key":
		if err := s.target.PressKey(ctx, request.Key); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "scroll":
		if err := s.target.Scroll(ctx, request.X, request.Y, request.DeltaX, request.DeltaY); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "navigate":
		if err := s.target.Navigate(ctx, request.URL); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "wait_stable":
		if err := s.target.WaitStable(ctx); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	case "set_clipboard":
		if err := s.target.SetClipboard(ctx, request.Value); err != nil {
			http.Error(w, "automation action failed", http.StatusBadGateway)
			return
		}
	default:
		http.Error(w, "invalid automation action", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *AutomationServer) handleProbeBridge(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if s.probeSocketPath == "" {
			http.Error(w, "probe bridge unavailable", http.StatusServiceUnavailable)
			return
		}
		bridge, id, err := s.openProbeBridge()
		if err != nil {
			http.Error(w, "probe bridge unavailable", http.StatusBadGateway)
			return
		}
		go bridge.serve()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			ID   string `json:"id"`
			Addr string `json:"addr"`
		}{ID: id, Addr: bridge.listener.Addr().String()})
		return
	}
	if r.Method == http.MethodDelete {
		s.closeProbeBridge(r.URL.Query().Get("id"))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *AutomationServer) openProbeBridge() (*probeBridge, string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		listener.Close()
		return nil, "", err
	}
	id := hex.EncodeToString(idBytes[:])
	bridge := &probeBridge{listener: listener, unixPath: s.probeSocketPath, connections: make(map[net.Conn]struct{})}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		listener.Close()
		return nil, "", errors.New("automation server is closed")
	}
	bridge.timer = time.AfterFunc(30*time.Second, func() { s.closeProbeBridge(id) })
	s.bridges[id] = bridge
	s.mu.Unlock()
	return bridge, id, nil
}

func (s *AutomationServer) closeProbeBridge(id string) {
	s.mu.Lock()
	bridge := s.bridges[id]
	delete(s.bridges, id)
	s.mu.Unlock()
	if bridge != nil {
		bridge.close()
	}
}

func (b *probeBridge) serve() {
	for {
		connection, err := b.listener.Accept()
		if err != nil {
			return
		}
		if !b.track(connection) {
			continue
		}
		go b.forward(connection)
	}
}

func (b *probeBridge) forward(connection net.Conn) {
	defer b.untrack(connection)
	defer connection.Close()
	unixConnection, err := net.Dial("unix", b.unixPath)
	if err != nil {
		return
	}
	if !b.track(unixConnection) {
		unixConnection.Close()
		return
	}
	defer b.untrack(unixConnection)
	defer unixConnection.Close()
	var copies sync.WaitGroup
	copies.Add(2)
	go func() {
		defer copies.Done()
		_, _ = io.Copy(unixConnection, connection)
		if halfClose, ok := unixConnection.(interface{ CloseWrite() error }); ok {
			_ = halfClose.CloseWrite()
		}
	}()
	go func() {
		defer copies.Done()
		_, _ = io.Copy(connection, unixConnection)
		if halfClose, ok := connection.(interface{ CloseWrite() error }); ok {
			_ = halfClose.CloseWrite()
		}
	}()
	copies.Wait()
}

func (b *probeBridge) track(connection net.Conn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		connection.Close()
		return false
	}
	b.connections[connection] = struct{}{}
	return true
}

func (b *probeBridge) untrack(connection net.Conn) {
	b.mu.Lock()
	delete(b.connections, connection)
	b.mu.Unlock()
}

func (b *probeBridge) close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	_ = b.listener.Close()
	if b.timer != nil {
		b.timer.Stop()
	}
	connections := make([]net.Conn, 0, len(b.connections))
	for connection := range b.connections {
		connections = append(connections, connection)
	}
	b.mu.Unlock()
	for _, connection := range connections {
		_ = connection.Close()
	}
}

func (s *AutomationServer) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		bridges := make([]*probeBridge, 0, len(s.bridges))
		for id, bridge := range s.bridges {
			delete(s.bridges, id)
			bridges = append(bridges, bridge)
		}
		s.mu.Unlock()
		for _, bridge := range bridges {
			bridge.close()
		}
		if err := s.server.Close(); err != nil {
			s.closeErr = err
		}
		if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.closeErr = errors.Join(s.closeErr, err)
		}
	})
	return s.closeErr
}

type SocketTarget struct {
	socketPath string
	client     *http.Client
}

func NewSocketTarget(socketPath string) *SocketTarget {
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
	}
	return &SocketTarget{socketPath: socketPath, client: &http.Client{Transport: transport}}
}

func (t *SocketTarget) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{VisualInput: t.socketPath != "", Lifecycle: true}
}

func (t *SocketTarget) Screenshot(ctx context.Context) ([]byte, error) {
	response, err := t.action(ctx, automationRequest{Action: "screenshot"})
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	return io.ReadAll(response.Body)
}

func (t *SocketTarget) Click(ctx context.Context, x, y int, button string) error {
	return t.noContent(ctx, automationRequest{Action: "click", X: x, Y: y, Button: button})
}

func (t *SocketTarget) Move(ctx context.Context, x, y int) error {
	return t.noContent(ctx, automationRequest{Action: "move", X: x, Y: y})
}

func (t *SocketTarget) Drag(ctx context.Context, fromX, fromY, toX, toY int, button string) error {
	return t.noContent(ctx, automationRequest{Action: "drag", FromX: fromX, FromY: fromY, ToX: toX, ToY: toY, Button: button})
}

func (t *SocketTarget) TypeText(ctx context.Context, text string) error {
	return t.noContent(ctx, automationRequest{Action: "type_text", Text: text})
}

func (t *SocketTarget) PressKey(ctx context.Context, key string) error {
	return t.noContent(ctx, automationRequest{Action: "press_key", Key: key})
}

func (t *SocketTarget) Scroll(ctx context.Context, x, y, deltaX, deltaY int) error {
	return t.noContent(ctx, automationRequest{Action: "scroll", X: x, Y: y, DeltaX: deltaX, DeltaY: deltaY})
}

func (t *SocketTarget) Navigate(ctx context.Context, rawURL string) error {
	return t.noContent(ctx, automationRequest{Action: "navigate", URL: rawURL})
}

func (t *SocketTarget) WaitStable(ctx context.Context) error {
	return t.noContent(ctx, automationRequest{Action: "wait_stable"})
}

func (t *SocketTarget) GetClipboard(ctx context.Context) (string, error) {
	response, err := t.action(ctx, automationRequest{Action: "get_clipboard"})
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var clipboard struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(response.Body).Decode(&clipboard); err != nil {
		return "", err
	}
	return clipboard.Value, nil
}

func (t *SocketTarget) SetClipboard(ctx context.Context, value string) error {
	return t.noContent(ctx, automationRequest{Action: "set_clipboard", Value: value})
}

func (t *SocketTarget) action(ctx context.Context, action automationRequest) (*http.Response, error) {
	encoded, err := json.Marshal(action)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bp-automation/action", bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := t.client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		defer response.Body.Close()
		message, _ := io.ReadAll(response.Body)
		return nil, fmt.Errorf("automation RPC returned %s: %s", response.Status, string(message))
	}
	return response, nil
}

func (t *SocketTarget) noContent(ctx context.Context, action automationRequest) error {
	response, err := t.action(ctx, action)
	if err != nil {
		return err
	}
	response.Body.Close()
	return nil
}

func (t *SocketTarget) OpenProbeBridge(ctx context.Context) (string, func(), error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bp-automation/probe-bridge", nil)
	if err != nil {
		return "", nil, err
	}
	response, err := t.client.Do(request)
	if err != nil {
		return "", nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(response.Body)
		return "", nil, fmt.Errorf("probe bridge RPC returned %s: %s", response.Status, string(message))
	}
	var bridge struct {
		ID   string `json:"id"`
		Addr string `json:"addr"`
	}
	if err := json.NewDecoder(response.Body).Decode(&bridge); err != nil {
		return "", nil, err
	}
	var closeOnce sync.Once
	closeBridge := func() {
		closeOnce.Do(func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			bridgeURL := "http://bp-automation/probe-bridge?id=" + url.QueryEscape(bridge.ID)
			deleteRequest, err := http.NewRequestWithContext(closeCtx, http.MethodDelete, bridgeURL, nil)
			if err != nil {
				return
			}
			deleteResponse, err := t.client.Do(deleteRequest)
			if err != nil {
				return
			}
			deleteResponse.Body.Close()
		})
	}
	return bridge.Addr, closeBridge, nil
}
