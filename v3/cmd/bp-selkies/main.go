package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type displayConfig struct {
	width  int
	height int
	fixed  bool
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func parseMaxResolution(args []string, getenv func(string) string) (int, int) {
	raw := ""
	for _, arg := range args {
		if value, ok := strings.CutPrefix(arg, "--max-resolution="); ok {
			raw = strings.TrimSpace(value)
		}
	}
	if raw == "" {
		raw = strings.TrimSpace(getenv("MAX_RES"))
	}
	wRaw, hRaw, ok := strings.Cut(raw, "x")
	if !ok {
		return 5120, 2880
	}
	w, wErr := strconv.Atoi(wRaw)
	h, hErr := strconv.Atoi(hRaw)
	if wErr != nil || hErr != nil || w < 1920 || w > 7680 || h < 1080 || h > 4320 {
		return 5120, 2880
	}
	return w, h
}

func parseDisplayMode(args []string, getenv func(string) string) displayConfig {
	maxW, maxH := parseMaxResolution(args, getenv)
	width, height := 1920, 1080
	widthSet, heightSet := false, false
	widthValid, heightValid := true, true
	for _, arg := range args {
		if raw, ok := strings.CutPrefix(arg, "--width="); ok {
			widthSet = true
			parsed, err := strconv.Atoi(raw)
			widthValid = err == nil && parsed >= 640 && parsed <= 5120
			if widthValid {
				width = parsed
			}
		}
		if raw, ok := strings.CutPrefix(arg, "--height="); ok {
			heightSet = true
			parsed, err := strconv.Atoi(raw)
			heightValid = err == nil && parsed >= 480 && parsed <= 2880
			if heightValid {
				height = parsed
			}
		}
	}
	if !widthSet {
		if raw := strings.TrimSpace(getenv("SELKIES_MANUAL_WIDTH")); raw != "" {
			widthSet = true
			parsed, err := strconv.Atoi(raw)
			widthValid = err == nil && parsed >= 640 && parsed <= 5120
			if widthValid {
				width = parsed
			}
		}
	}
	if !heightSet {
		if raw := strings.TrimSpace(getenv("SELKIES_MANUAL_HEIGHT")); raw != "" {
			heightSet = true
			parsed, err := strconv.Atoi(raw)
			heightValid = err == nil && parsed >= 480 && parsed <= 2880
			if heightValid {
				height = parsed
			}
		}
	}
	if (widthSet && !widthValid) || (heightSet && !heightValid) || (!widthSet && !heightSet) {
		return displayConfig{width: maxW, height: maxH}
	}
	return displayConfig{width: width, height: height, fixed: true}
}

func resolveSelkiesBin(getenv func(string) string, lookPath func(string) (string, error), stat func(string) (os.FileInfo, error)) (string, error) {
	if path := strings.TrimSpace(getenv("BP_SELKIES_BIN")); path != "" {
		return path, nil
	}
	if path, err := lookPath("selkies"); err == nil {
		return path, nil
	}
	for _, path := range []string{"/opt/selkies/bin/selkies", "/lsiopy/bin/selkies"} {
		info, err := stat(path)
		if err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", errors.New("selkies executable was not found")
}

func buildSelkiesArgs(viewSock string, cfg displayConfig) []string {
	args := []string{
		"--unix-socket=" + viewSock,
		"--mode=websockets",
		"--enable-dual-mode=false",
		"--enable-basic-auth=false",
		"--allowed-origins=*",
		"--ui-title=Selkies",
		"--ui-sidebar-show-apps=false",
		"--ui-sidebar-show-sharing=false",
		"--ui-sidebar-show-gamepads=false",
	}
	if cfg.fixed {
		return append(args, "--enable-resize=false", "--manual-resolution=true",
			"--manual-width="+strconv.Itoa(cfg.width), "--manual-height="+strconv.Itoa(cfg.height))
	}
	return append(args, "--enable-resize=true")
}

func buildSelkiesEnv(base []string, display, homeDir, pulseSock string) []string {
	blocked := map[string]bool{
		"DISPLAY": true, "HOME": true, "XDG_CONFIG_HOME": true, "PULSE_SERVER": true,
		"SELKIES_MASTER_TOKEN": true, "SELKIES_BASIC_AUTH_PASSWORD": true, "PASSWORD": true,
		"PASSWD": true, "SELKIES_ADDR": true, "SELKIES_PORT": true, "SELKIES_PUBLIC": true,
		"SELKIES_UNIX_SOCKET": true,
	}
	env := make([]string, 0, len(base)+4)
	for _, item := range base {
		key, _, ok := strings.Cut(item, "=")
		if !ok || !blocked[key] {
			env = append(env, item)
		}
	}
	env = append(env, "DISPLAY="+display, "HOME="+homeDir, "XDG_CONFIG_HOME="+filepath.Join(homeDir, ".config"))
	if pulseSock != "" {
		env = append(env, "PULSE_SERVER=unix:"+pulseSock)
	}
	return env
}

func run() error {
	display := os.Getenv("DISPLAY")
	if display == "" {
		display = ":99"
	}
	viewSock := os.Getenv("DISPLAY_SOCKET")
	if viewSock == "" {
		viewSock = os.Getenv("SELKIES_VIEW_SOCKET")
	}
	if viewSock == "" {
		return errors.New("DISPLAY_SOCKET is required")
	}
	viewSock, err := filepath.Abs(viewSock)
	if err != nil {
		return err
	}
	cfg := parseDisplayMode(os.Args[1:], os.Getenv)
	bin, err := resolveSelkiesBin(os.Getenv, exec.LookPath, os.Stat)
	if err != nil {
		return err
	}
	runDir := filepath.Dir(viewSock)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return err
	}
	if err := os.Remove(viewSock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	rcPath := filepath.Join(runDir, "openbox-rc.xml")
	if err := os.WriteFile(rcPath, []byte(selkiesOpenboxRC), 0o600); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	xvfbArgs := []string{display, "-screen", "0", fmt.Sprintf("%dx%dx24", cfg.width, cfg.height), "-dpi", "96",
		"+extension", "COMPOSITE", "+extension", "DAMAGE", "+extension", "GLX", "+extension", "RANDR",
		"+extension", "RENDER", "+extension", "MIT-SHM", "+extension", "XFIXES", "+extension", "XTEST",
		"+iglx", "+render", "-nolisten", "tcp", "-ac", "-shmem"}
	xvfb, xvfbDone, err := startProcess("Xvfb", xvfbArgs, os.Environ())
	if err != nil {
		return err
	}
	processes := processSet{xvfb: xvfb, xvfbDone: xvfbDone, viewSock: viewSock}
	defer processes.stop()
	displayNumber := strings.SplitN(strings.TrimPrefix(display, ":"), ".", 2)[0]
	if err := waitForXDisplay(ctx.Done(), displayNumber, 5*time.Second, xvfbDone); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	wm, wmDone, err := startProcess("openbox", []string{"--config-file", rcPath}, withEnv(os.Environ(), "DISPLAY", display))
	if err == nil {
		processes.wm, processes.wmDone = wm, wmDone
	}
	if xsettingsBin, lookErr := exec.LookPath("xsettingsd"); lookErr == nil {
		xsettingsPath := filepath.Join(runDir, ".xsettingsd")
		if os.WriteFile(xsettingsPath, []byte(defaultXsettingsConfig), 0o600) == nil {
			xsettingsEnv := withEnv(withEnv(os.Environ(), "DISPLAY", display), "HOME", runDir)
			xsettings, xsettingsDone, startErr := startProcess(xsettingsBin, []string{"-c", xsettingsPath}, xsettingsEnv)
			if startErr == nil {
				processes.xsettings, processes.xsettingsDone = xsettings, xsettingsDone
			}
		}
	}
	pulseSock := ""
	if pulseBin, lookErr := exec.LookPath("pulseaudio"); lookErr == nil {
		candidatePulseSock := strings.TrimPrefix(os.Getenv("PULSE_SERVER"), "unix:")
		if candidatePulseSock == "" {
			candidatePulseSock = filepath.Join(runDir, "pulse.sock")
		}
		_ = os.Remove(candidatePulseSock)
		pulseHome := filepath.Join(runDir, "pulse-home")
		pulseRun := filepath.Join(runDir, "pulse-run")
		if os.MkdirAll(pulseHome, 0o700) == nil && os.Chmod(pulseHome, 0o700) == nil && os.MkdirAll(pulseRun, 0o700) == nil && os.Chmod(pulseRun, 0o700) == nil {
			pulseArgs := []string{"--daemonize=no", "--exit-idle-time=-1", "--disallow-exit", "-n",
				"--load=module-native-protocol-unix socket=" + candidatePulseSock + " auth-anonymous=1",
				"--load=module-null-sink sink_name=output sink_properties=device.description=output",
				"--load=module-null-sink sink_name=input sink_properties=device.description=input"}
			pulseEnv := withEnv(os.Environ(), "HOME", pulseHome)
			pulseEnv = withEnv(pulseEnv, "XDG_RUNTIME_DIR", pulseRun)
			pulse, pulseDone, startErr := startProcess(pulseBin, pulseArgs, pulseEnv)
			if startErr == nil {
				pulseSock = candidatePulseSock
				processes.pulse, processes.pulseDone, processes.pulseSock = pulse, pulseDone, pulseSock
				waitOptionalPath(ctx.Done(), pulseSock, 1500*time.Millisecond, pulseDone)
			}
		}
	}

	if ctx.Err() != nil {
		return nil
	}
	selkies, selkiesDone, err := startProcess(bin, buildSelkiesArgs(viewSock, cfg), buildSelkiesEnv(os.Environ(), display, runDir, pulseSock))
	if err != nil {
		return err
	}
	processes.selkies, processes.selkiesDone = selkies, selkiesDone
	if err := waitForPath(ctx.Done(), viewSock, 12*time.Second, "selkies", selkiesDone, "Xvfb", xvfbDone); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if err := os.Chmod(viewSock, 0o600); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-selkiesDone:
		return processExitError("selkies", err)
	case err := <-xvfbDone:
		return processExitError("Xvfb", err)
	}
}

func xDisplayReady(displayNumber string) bool {
	xSock := filepath.Join("/tmp", ".X11-unix", "X"+displayNumber)
	if _, err := os.Stat(xSock); err == nil {
		return true
	}
	if runtime.GOOS != "linux" {
		return false
	}
	procNetUnix, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return false
	}
	abstractSocket := "@/tmp/.X11-unix/X" + displayNumber
	for _, line := range strings.Split(string(procNetUnix), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[7] == abstractSocket {
			return true
		}
	}
	return false
}

func waitForXDisplay(ctxDone <-chan struct{}, displayNumber string, timeout time.Duration, xvfbDone <-chan error) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		if xDisplayReady(displayNumber) {
			return nil
		}
		select {
		case <-ctxDone:
			return errors.New("startup interrupted")
		case err := <-xvfbDone:
			return processExitError("Xvfb", err)
		case <-timer.C:
			return fmt.Errorf("timed out waiting for X display :%s", displayNumber)
		case <-ticker.C:
		}
	}
}

const selkiesOpenboxRC = `<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <applications>
    <application class="*">
      <decor>no</decor>
      <maximized>yes</maximized>
    </application>
  </applications>
</openbox_config>`

const defaultXsettingsConfig = "Xft/Antialias 1\nXft/Hinting 1\nXft/HintStyle \"hintfull\"\nXft/RGBA \"rgb\"\nXft/DPI 98304\n"

type processSet struct {
	selkies       *exec.Cmd
	selkiesDone   chan error
	pulse         *exec.Cmd
	pulseDone     chan error
	xsettings     *exec.Cmd
	xsettingsDone chan error
	wm            *exec.Cmd
	wmDone        chan error
	xvfb          *exec.Cmd
	xvfbDone      chan error
	viewSock      string
	pulseSock     string
}

func (p *processSet) stop() {
	stopProcess(p.selkies, p.selkiesDone)
	stopProcess(p.pulse, p.pulseDone)
	stopProcess(p.xsettings, p.xsettingsDone)
	stopProcess(p.wm, p.wmDone)
	stopProcess(p.xvfb, p.xvfbDone)
	_ = os.Remove(p.viewSock)
	if p.pulseSock != "" {
		_ = os.Remove(p.pulseSock)
	}
}

func startProcess(name string, args, env []string) (*exec.Cmd, chan error, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	return cmd, done, nil
}

func waitForPath(ctxDone <-chan struct{}, path string, timeout time.Duration, firstName string, firstDone <-chan error, secondName string, secondDone <-chan error) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		select {
		case <-ctxDone:
			return errors.New("startup interrupted")
		case err := <-firstDone:
			return processExitError(firstName, err)
		case err := <-secondDone:
			return processExitError(secondName, err)
		case <-timer.C:
			return fmt.Errorf("timed out waiting for %s", path)
		case <-ticker.C:
		}
	}
}

func waitOptionalPath(ctxDone <-chan struct{}, path string, timeout time.Duration, processDone <-chan error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case <-ctxDone:
			return
		case <-processDone:
			return
		case <-timer.C:
			return
		case <-ticker.C:
		}
	}
}

func processExitError(name string, err error) error {
	if err == nil {
		return fmt.Errorf("%s exited unexpectedly", name)
	}
	return fmt.Errorf("%s exited unexpectedly: %w", name, err)
}

func stopProcess(cmd *exec.Cmd, done <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func withEnv(base []string, key, value string) []string {
	env := make([]string, 0, len(base)+1)
	for _, item := range base {
		name, _, ok := strings.Cut(item, "=")
		if !ok || name != key {
			env = append(env, item)
		}
	}
	return append(env, key+"="+value)
}
