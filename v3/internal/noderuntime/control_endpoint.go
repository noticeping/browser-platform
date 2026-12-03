package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"browser-platform/v3/internal/engines"
)

const ControlSocketName = "control.sock"

type ControlEndpoint struct {
	Host string
	Port int
	Path string
}

func IsSupportedControlProtocol(protocol string) bool {
	return engines.IsSupportedControlProtocol(protocol)
}

func ParseDevToolsActivePort(raw []byte) (ControlEndpoint, error) {
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 2 || lines[0] == "" {
		return ControlEndpoint{}, errors.New("DevToolsActivePort must contain a port and WebSocket path")
	}
	port, err := strconv.Atoi(lines[0])
	if err != nil || port < 1 || port > 65535 {
		return ControlEndpoint{}, fmt.Errorf("invalid DevToolsActivePort port %q", lines[0])
	}
	path := lines[1]
	if path == "" {
		return ControlEndpoint{}, errors.New("DevToolsActivePort WebSocket path is empty")
	}
	const prefix = "/devtools/browser/"
	if !strings.HasPrefix(path, prefix) || len(path) == len(prefix) {
		return ControlEndpoint{}, errors.New("DevToolsActivePort path must be a browser WebSocket path")
	}
	if strings.Contains(path, "..") {
		return ControlEndpoint{}, errors.New("DevToolsActivePort path contains path traversal")
	}
	for _, char := range []byte(path) {
		if char == ' ' || char == '\t' || char == '\r' || char == '\n' || char < 0x20 || char == 0x7f {
			return ControlEndpoint{}, errors.New("DevToolsActivePort path contains whitespace or a control character")
		}
	}
	if len(lines) > 2 && strings.Join(lines[2:], "") != "" {
		return ControlEndpoint{}, errors.New("DevToolsActivePort contains extra data")
	}
	return ControlEndpoint{Host: "127.0.0.1", Port: port, Path: path}, nil
}

func ParseWebDriverBiDiServer(raw []byte) (ControlEndpoint, error) {
	var server struct {
		Host string `json:"ws_host"`
		Port int    `json:"ws_port"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&server); err != nil {
		return ControlEndpoint{}, fmt.Errorf("invalid WebDriverBiDiServer.json: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return ControlEndpoint{}, errors.New("WebDriverBiDiServer.json contains extra data")
	}
	if server.Host != "127.0.0.1" && server.Host != "localhost" {
		return ControlEndpoint{}, fmt.Errorf("invalid WebDriverBiDiServer.json ws_host %q", server.Host)
	}
	if server.Port < 1 || server.Port > 65535 {
		return ControlEndpoint{}, fmt.Errorf("invalid WebDriverBiDiServer.json ws_port %d", server.Port)
	}
	return ControlEndpoint{Host: server.Host, Port: server.Port, Path: "/session"}, nil
}

func ParseControlEndpoint(protocol string, raw []byte) (ControlEndpoint, error) {
	switch protocol {
	case "cdp":
		return ParseDevToolsActivePort(raw)
	case "bidi":
		return ParseWebDriverBiDiServer(raw)
	default:
		return ControlEndpoint{}, fmt.Errorf("unsupported control protocol %q", protocol)
	}
}

func (e ControlEndpoint) HostHeader() string {
	host := e.Host
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(e.Port))
}

func (e ControlEndpoint) DialLoopback(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.Port)))
	if err == nil || e.Host != "localhost" {
		return connection, err
	}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort("::1", strconv.Itoa(e.Port)))
}

func (e ControlEndpoint) RewriteUpgrade(outbound *http.Request) {
	hostHeader := e.HostHeader()
	outbound.URL.Scheme = "http"
	outbound.URL.Host = hostHeader
	outbound.URL.Path = e.Path
	outbound.URL.RawPath = ""
	outbound.URL.RawQuery = ""
	outbound.URL.Fragment = ""
	outbound.URL.Opaque = ""
	outbound.RequestURI = ""
	outbound.Host = hostHeader
	for _, header := range []string{
		"Origin", "Cookie", "Authorization", "X-Forwarded-For", "X-Forwarded-Host",
		"X-Forwarded-Proto", "X-Real-IP",
	} {
		outbound.Header.Del(header)
	}
}
