package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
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
	EnginePath       string
	BrowserArgs      []string
	DisplayLaunch    string
	DisplayArgs      []string
	Display          string
	DisplaySocket    string
	AutomationSocket string
	EngineRoot       string
	ProfileDir       string
	OSPersona        string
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
	config := workerConfig{
		EnginePath:  filepath.Join(defaultValue(lookup("BP_ENGINE_ROOT"), "/engines"), filepath.Clean(arguments[0])),
		BrowserArgs: append([]string(nil), arguments[1:]...), DisplayLaunch: lookup("BP_DISPLAY_LAUNCHER"),
		DisplayArgs: displayArgs, Display: defaultValue(lookup("DISPLAY"), ":99"),
		DisplaySocket: displaySocket, AutomationSocket: automationSocket,
		EngineRoot: defaultValue(lookup("BP_ENGINE_ROOT"), "/engines"),
		ProfileDir: defaultValue(lookup("BP_PROFILE_DIR"), "/profile"), OSPersona: lookup("BP_OS_PERSONA"),
	}
	if config.DisplayLaunch == "" {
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
	if err := os.MkdirAll(displayDir, 0o700); err != nil {
		return err
	}
	workerEnv := processEnvironment()
	workerEnv["DISPLAY"] = config.Display
	workerEnv["DISPLAY_SOCKET"] = config.DisplaySocket
	workerEnv["BP_AUTOMATION_SOCKET"] = config.AutomationSocket
	workerEnv["SELKIES_VIEW_SOCKET"] = config.DisplaySocket
	workerEnv["PULSE_SERVER"] = "unix:" + filepath.Join(displayDir, "pulse.sock")
	workerEnv["BP_PROFILE_DIR"] = config.ProfileDir
	workerEnv["BP_ENGINE_ROOT"] = config.EngineRoot
	workerEnv["BP_OS_PERSONA"] = config.OSPersona
	displayCommand := exec.Command(config.DisplayLaunch, config.DisplayArgs...)
	displayCommand.Env = environmentSlice(workerEnv)
	displayCommand.Stdout = os.Stderr
	displayCommand.Stderr = os.Stderr
	if err := displayCommand.Start(); err != nil {
		return err
	}
	displayDone := make(chan error, 1)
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
	if workerEnv["FONTCONFIG_FILE"] == "" {
		if err := noderuntime.ConfigureBundledFontconfig(config.EnginePath, displayDir, config.OSPersona, workerEnv); err != nil {
			stopProcess(displayCommand, displayDone)
			return err
		}
	}
	browserCommand := exec.Command(config.EnginePath, config.BrowserArgs...)
	browserCommand.Dir = config.ProfileDir
	browserCommand.Env = environmentSlice(workerEnv)
	browserCommand.Stdout = os.Stderr
	browserCommand.Stderr = os.Stderr
	if err := browserCommand.Start(); err != nil {
		stopProcess(displayCommand, displayDone)
		return err
	}
	browserDone := make(chan error, 1)
	go func() { browserDone <- browserCommand.Wait() }()
	select {
	case browserErr := <-browserDone:
		stopProcess(displayCommand, displayDone)
		return browserErr
	case displayErr := <-displayDone:
		stopProcessWithSignal(browserCommand, browserDone, syscall.SIGTERM, 5*time.Second)
		if displayErr == nil {
			return errors.New("display driver exited")
		}
		return fmt.Errorf("display driver exited: %w", displayErr)
	case sig := <-signals:
		browserErr := stopProcessWithSignal(browserCommand, browserDone, sig, 8*time.Second)
		stopProcess(displayCommand, displayDone)
		return browserErr
	}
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
