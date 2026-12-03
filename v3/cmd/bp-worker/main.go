package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"browser-platform/v3/internal/noderuntime"
)

func main() {
	config, err := parseWorkerConfig(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if err := runWorker(config, signals); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type workerConfig struct {
	EnginePath          string
	BrowserArgs         []string
	DisplayLaunch       string
	DisplayArgs         []string
	Display             string
	DisplaySocket       string
	AutomationSocket    string
	EngineRoot          string
	ProfileDir          string
	OSPersona           string
	DisplayDriver       string
	ControlProtocol     string
	ControlEndpointFile string
	ControlSocket       string
}

func parseWorkerConfig(arguments []string, lookup func(string) string) (workerConfig, error) {
	if len(arguments) == 0 {
		return workerConfig{}, errors.New("engine relative path is required")
	}
	displayArgs := []string{}
	if encoded := lookup("BP_DISPLAY_ARGS"); encoded != "" {
		if err := json.Unmarshal([]byte(encoded), &displayArgs); err != nil {
			return workerConfig{}, err
		}
	}
	displaySocket := defaultValue(lookup("DISPLAY_SOCKET"), "/run/bp-display/view.sock")
	automationSocket := defaultValue(lookup("BP_AUTOMATION_SOCKET"), filepath.Join(filepath.Dir(displaySocket), "automation.sock"))
	controlSocket := defaultValue(lookup("BP_CONTROL_SOCKET"), filepath.Join(filepath.Dir(displaySocket), noderuntime.ControlSocketName))
	config := workerConfig{
		EnginePath:  filepath.Join(defaultValue(lookup("BP_ENGINE_ROOT"), "/engines"), filepath.Clean(arguments[0])),
		BrowserArgs: append([]string(nil), arguments[1:]...), DisplayLaunch: lookup("BP_DISPLAY_LAUNCHER"),
		DisplayArgs: displayArgs, Display: defaultValue(lookup("DISPLAY"), ":99"),
		DisplaySocket: displaySocket, AutomationSocket: automationSocket,
		EngineRoot: defaultValue(lookup("BP_ENGINE_ROOT"), "/engines"),
		ProfileDir: defaultValue(lookup("BP_PROFILE_DIR"), "/profile"), OSPersona: lookup("BP_OS_PERSONA"),
		DisplayDriver: lookup("BP_DISPLAY_DRIVER"), ControlProtocol: lookup("BP_CONTROL_PROTOCOL"),
		ControlEndpointFile: lookup("BP_CONTROL_ENDPOINT_FILE"), ControlSocket: controlSocket,
	}
	if config.ControlProtocol != "" && !noderuntime.IsSupportedControlProtocol(config.ControlProtocol) {
		return workerConfig{}, fmt.Errorf("unsupported control protocol %q", config.ControlProtocol)
	}
	if config.ControlProtocol != "" && config.ControlEndpointFile == "" {
		return workerConfig{}, errors.New("BP_CONTROL_ENDPOINT_FILE is required for control protocol")
	}
	if config.DisplayDriver != "headless" && config.DisplayLaunch == "" {
		return workerConfig{}, errors.New("BP_DISPLAY_LAUNCHER is required")
	}
	return config, nil
}

func defaultValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func runWorker(config workerConfig, signals <-chan os.Signal) error {
	displayDir := filepath.Dir(config.DisplaySocket)
	if config.AutomationSocket == "" {
		config.AutomationSocket = filepath.Join(displayDir, "automation.sock")
	}
	if config.ControlSocket == "" {
		config.ControlSocket = filepath.Join(displayDir, noderuntime.ControlSocketName)
	}
	if err := os.MkdirAll(filepath.Dir(config.ControlSocket), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(displayDir, 0o700); err != nil {
		return err
	}
	workerEnv := processEnvironment()
	if config.DisplayDriver == "headless" {
		delete(workerEnv, "DISPLAY")
	}
	if config.DisplayDriver != "headless" {
		workerEnv["DISPLAY"] = config.Display
	}
	workerEnv["DISPLAY_SOCKET"] = config.DisplaySocket
	workerEnv["BP_AUTOMATION_SOCKET"] = config.AutomationSocket
	workerEnv["SELKIES_VIEW_SOCKET"] = config.DisplaySocket
	workerEnv["PULSE_SERVER"] = "unix:" + filepath.Join(displayDir, "pulse.sock")
	workerEnv["BP_PROFILE_DIR"] = config.ProfileDir
	workerEnv["BP_ENGINE_ROOT"] = config.EngineRoot
	workerEnv["BP_OS_PERSONA"] = config.OSPersona
	var displayCommand *exec.Cmd
	var displayDone chan error
	if config.DisplayDriver != "headless" {
		displayCommand = exec.Command(config.DisplayLaunch, config.DisplayArgs...)
		displayCommand.Env = environmentSlice(workerEnv)
		displayCommand.Stdout = os.Stderr
		displayCommand.Stderr = os.Stderr
		if err := displayCommand.Start(); err != nil {
			return err
		}
		displayDone = make(chan error, 1)
		go func() { displayDone <- displayCommand.Wait() }()
		if err := waitForDisplaySocket(config.DisplaySocket, displayCommand, displayDone); err != nil {
			return err
		}
		automationServer, err := noderuntime.NewAutomationServer(config.AutomationSocket, noderuntime.NewX11Target(config.Display), filepath.Join(displayDir, "fp5-probe.sock"))
		if err != nil {
			stopProcess(displayCommand, displayDone)
			return err
		}
		defer automationServer.Close()
	}
	if workerEnv["FONTCONFIG_FILE"] == "" {
		if err := noderuntime.ConfigureBundledFontconfig(config.EnginePath, displayDir, config.OSPersona, workerEnv); err != nil {
			if displayCommand != nil {
				stopProcess(displayCommand, displayDone)
			}
			return err
		}
	}
	browserCommand := exec.Command(config.EnginePath, config.BrowserArgs...)
	browserCommand.Dir = config.ProfileDir
	browserCommand.Env = environmentSlice(workerEnv)
	browserCommand.Stdout = os.Stderr
	browserCommand.Stderr = os.Stderr
	if err := browserCommand.Start(); err != nil {
		if displayCommand != nil {
			stopProcess(displayCommand, displayDone)
		}
		return err
	}
	browserDone := make(chan error, 1)
	go func() { browserDone <- browserCommand.Wait() }()
	bridgeContext, cancelBridge := context.WithCancel(context.Background())
	defer cancelBridge()
	type bridgeResult struct {
		stop func()
		err  error
	}
	var bridgeResults chan bridgeResult
	var bridgeDone func()
	if config.ControlProtocol != "" {
		bridgeResults = make(chan bridgeResult, 1)
		go func() {
			stop, err := startControlBridge(bridgeContext, config.ControlProtocol, config.ProfileDir, config.ControlEndpointFile, config.ControlSocket)
			bridgeResults <- bridgeResult{stop: stop, err: err}
		}()
	}
	stopBridge := func() {
		cancelBridge()
		if bridgeDone != nil {
			bridgeDone()
			bridgeDone = nil
		}
		if bridgeResults != nil {
			result := <-bridgeResults
			bridgeResults = nil
			if result.stop != nil {
				result.stop()
			}
		}
	}
	for {
		select {
		case browserErr := <-browserDone:
			stopBridge()
			if displayCommand != nil {
				stopProcess(displayCommand, displayDone)
			}
			return browserErr
		case displayErr := <-displayDone:
			stopProcessWithSignal(browserCommand, browserDone, syscall.SIGTERM, 5*time.Second)
			stopBridge()
			if displayErr == nil {
				return errors.New("display driver exited")
			}
			return fmt.Errorf("display driver exited: %w", displayErr)
		case sig := <-signals:
			browserErr := stopProcessWithSignal(browserCommand, browserDone, sig, 8*time.Second)
			stopBridge()
			if displayCommand != nil {
				stopProcess(displayCommand, displayDone)
			}
			return browserErr
		case result := <-bridgeResults:
			bridgeResults = nil
			if result.err != nil {
				stopProcessWithSignal(browserCommand, browserDone, syscall.SIGTERM, 5*time.Second)
				if displayCommand != nil {
					stopProcess(displayCommand, displayDone)
				}
				cancelBridge()
				return result.err
			}
			bridgeDone = result.stop
		}
	}
}

func startControlBridge(ctx context.Context, protocol, profileDir, endpointFile, socketPath string) (func(), error) {
	activePortPath := filepath.Join(profileDir, endpointFile)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	var endpoint noderuntime.ControlEndpoint
	var lastErr error
	for {
		data, err := os.ReadFile(activePortPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			lastErr = err
		}
		if err == nil {
			endpoint, err = noderuntime.ParseControlEndpoint(protocol, data)
			if err == nil {
				break
			}
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, lastErr
		case <-ticker.C:
		}
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		listener.Close()
		os.Remove(socketPath)
		return nil, err
	}
	done := make(chan struct{})
	stopOnCancel := context.AfterFunc(ctx, func() { listener.Close() })
	go func() {
		defer close(done)
		defer os.Remove(socketPath)
		var connections sync.WaitGroup
		for {
			client, err := listener.Accept()
			if err != nil {
				break
			}
			connections.Add(1)
			go func(client net.Conn) {
				defer connections.Done()
				bridgeControlConnection(ctx, client, endpoint)
			}(client)
		}
		connections.Wait()
	}()
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			stopOnCancel()
			listener.Close()
			<-done
		})
	}, nil
}

func bridgeControlConnection(dialCtx context.Context, client net.Conn, endpoint noderuntime.ControlEndpoint) {
	defer client.Close()
	server, err := endpoint.DialLoopback(dialCtx)
	if err != nil {
		return
	}
	defer server.Close()
	stopOnCancel := context.AfterFunc(dialCtx, func() {
		client.Close()
		server.Close()
	})
	defer stopOnCancel()
	copyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(server, client)
		if tcpConn, ok := server.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
		close(copyDone)
	}()
	_, _ = io.Copy(client, server)
	if unixConn, ok := client.(*net.UnixConn); ok {
		_ = unixConn.CloseWrite()
	}
	<-copyDone
}

func waitForDisplaySocket(path string, command *exec.Cmd, done <-chan error) error {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			if err == nil {
				return errors.New("display driver exited before its socket appeared")
			}
			return fmt.Errorf("display driver exited before its socket appeared: %w", err)
		case <-timer.C:
			stopProcess(command, done)
			return fmt.Errorf("display socket did not appear: %s", path)
		case <-ticker.C:
			if _, err := os.Stat(path); err == nil {
				return nil
			}
		}
	}
}

func stopProcess(command *exec.Cmd, done <-chan error) {
	_ = stopProcessWithSignal(command, done, syscall.SIGTERM, 3*time.Second)
}

func stopProcessWithSignal(command *exec.Cmd, done <-chan error, sig os.Signal, timeout time.Duration) error {
	if command == nil || command.Process == nil {
		return nil
	}
	_ = command.Process.Signal(sig)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		_ = command.Process.Kill()
		return <-done
	}
}

func processEnvironment() map[string]string {
	values := make(map[string]string)
	for _, value := range os.Environ() {
		key, content, found := strings.Cut(value, "=")
		if found {
			values[key] = content
		}
	}
	return values
}

func environmentSlice(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]string, 0, len(keys))
	for _, key := range keys {
		result = append(result, key+"="+values[key])
	}
	return result
}
