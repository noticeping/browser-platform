package noderuntime

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const ControlSocketName = "control.sock"

type ControlEndpoint struct {
	Port int
	Path string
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
	return ControlEndpoint{Port: port, Path: path}, nil
}
