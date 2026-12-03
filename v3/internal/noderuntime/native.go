package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/osutil"
)

type CommandConfig struct {
	Executable string
	Args       []string
	Env        map[string]string
}

type NativeBackendConfig struct {
	EngineRoot       string
	SelkiesCommand   CommandConfig
	XvncCommand      CommandConfig
	DirectEnabled    bool
	GracefulStopHook func(ctx context.Context, browserID string) bool
	WMDelete         func(context.Context, string) error
}

type NativeBackend struct{ config NativeBackendConfig }

var displayMu sync.Mutex
var nextDisplay = 100

func allocDisplayNumber() string {
	if runtime.GOOS == "windows" {
		return ":99"
	}
	occupied := make(map[int]bool)
	if runtime.GOOS == "linux" {
		if procNetUnix, err := os.ReadFile("/proc/net/unix"); err == nil {
			occupied = occupiedAbstractX11Displays(string(procNetUnix))
		}
	}
	displayMu.Lock()
	defer displayMu.Unlock()
	for attempts := 0; attempts < 500; attempts++ {
		number := nextDisplay
		nextDisplay++
		if nextDisplay > 599 {
			nextDisplay = 100
		}
		if occupied[number] {
			continue
		}
		lockPath := filepath.Join("/tmp", fmt.Sprintf(".X%d-lock", number))
		if _, err := os.Stat(lockPath); err == nil || !errors.Is(err, os.ErrNotExist) {
			continue
		}
		socketPath := filepath.Join("/tmp", ".X11-unix", fmt.Sprintf("X%d", number))
		if _, err := os.Stat(socketPath); err == nil || !errors.Is(err, os.ErrNotExist) {
			continue
		}
		return fmt.Sprintf(":%d", number)
	}
	return ":99"
}

func occupiedAbstractX11Displays(procNetUnix string) map[int]bool {
	occupied := make(map[int]bool)
	const socketPrefix = "@/tmp/.X11-unix/X"
	for _, line := range strings.Split(procNetUnix, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		numberText, ok := strings.CutPrefix(fields[7], socketPrefix)
		if !ok {
			continue
		}
		number, err := strconv.Atoi(numberText)
		if err != nil {
			continue
		}
		occupied[number] = true
	}
	return occupied
}

func NewNativeBackend(config NativeBackendConfig) (*NativeBackend, error) {
	if config.EngineRoot == "" {
		return nil, errors.New("native backend requires an engine root")
	}
	return &NativeBackend{config: config}, nil
}

func (*NativeBackend) Name() string { return "native" }

func (b *NativeBackend) AvailableDisplayDrivers() []string {
	drivers := make([]string, 0, 3)
	if b.config.DirectEnabled {
		drivers = append(drivers, "direct")
	}
	if b.config.XvncCommand.Executable != "" {
		drivers = append(drivers, "xvnc")
	}
	if b.config.SelkiesCommand.Executable != "" {
		drivers = append(drivers, "selkies")
	}
	return drivers
}

func (*NativeBackend) IsolationTier() int { return 2 }

func (*NativeBackend) Reattach(context.Context) ([]InstanceHandle, error) { return nil, nil }

func (b *NativeBackend) Start(ctx context.Context, spec BackendStartSpec) (InstanceHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	engineRoot := spec.EngineRoot
	if engineRoot == "" {
		engineRoot = b.config.EngineRoot
	}
	enginePath := filepath.Join(engineRoot, filepath.FromSlash(spec.Launch.ExecutableRel))
	launchEnv := mergeEnv(processEnv(), spec.Display.Env, spec.Launch.Env)
	if spec.DisplayDriver == "headless" || spec.DisplayDriver == "direct" {
		if err := osutil.EnsurePrivateDir(spec.RuntimeDir); err != nil {
			return nil, err
		}
		directDisplay := spec.Display.Env["DISPLAY"]
		delete(launchEnv, "DISPLAY")
		if spec.DisplayDriver == "direct" && directDisplay != "" {
			launchEnv["DISPLAY"] = directDisplay
		}
	}
	displayEnv := make(map[string]string)
	var displayCommand *exec.Cmd
	var displayWait chan error
	var displayLog *osutil.RotatingFileWriter
	stopDisplay := func() {
		if displayCommand == nil || displayCommand.Process == nil {
			return
		}
		if spec.Ephemeral {
			_ = terminateProcessGroup(processGroupID(displayCommand), time.Second)
			return
		}
		_ = gracefulStopProcess(displayCommand.Process.Pid)
	}
	if spec.DisplayDriver != "headless" && spec.DisplayDriver != "direct" {
		commandConfig := b.config.XvncCommand
		if spec.DisplayDriver == "selkies" {
			commandConfig = b.config.SelkiesCommand
		}
		if spec.DisplayDriver != "xvnc" && spec.DisplayDriver != "selkies" {
			return nil, fmt.Errorf("display driver %s is not configured on this node", spec.DisplayDriver)
		}
		if commandConfig.Executable == "" {
			return nil, fmt.Errorf("display driver %s is not configured on this node", spec.DisplayDriver)
		}
		displayCommand = exec.Command(commandConfig.Executable, append(append([]string(nil), commandConfig.Args...), spec.Display.Args...)...)
		displayEnv = mergeEnv(processEnv(), commandConfig.Env, spec.Display.Env)
		displayEnv["DISPLAY_SOCKET"] = spec.Display.SocketPath
		if spec.Display.Env["DISPLAY"] == "" {
			display := allocDisplayNumber()
			displayEnv["DISPLAY"] = display
			launchEnv["DISPLAY"] = display
		}
		displayCommand.Env = envSlice(displayEnv)
		if spec.Display.SocketPath != "" {
			displayDir := filepath.Dir(spec.Display.SocketPath)
			if err := os.MkdirAll(displayDir, 0o700); err != nil {
				return nil, err
			}
			logFile, err := osutil.NewRotatingFileWriter(filepath.Join(displayDir, "display.log"), 2<<20)
			if err != nil {
				return nil, err
			}
			displayLog = logFile
			displayCommand.Stderr = displayLog
		}
		if spec.Ephemeral {
			configureEphemeralProcessGroup(displayCommand)
		}
		if err := displayCommand.Start(); err != nil {
			if displayLog != nil {
				displayLog.Close()
			}
			return nil, err
		}
		displayWait = make(chan error, 1)
		go func() {
			waitErr := displayCommand.Wait()
			if displayLog != nil {
				_ = displayLog.Close()
			}
			displayWait <- waitErr
		}()
		if os.Getenv("BP_WAIT_DISPLAY_SOCKET") == "1" && spec.Display.SocketPath != "" {
			timer := time.NewTimer(15 * time.Second)
			defer timer.Stop()
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			ready := false
			for !ready {
				select {
				case err := <-displayWait:
					if err == nil {
						return nil, withDisplayLogTail(errors.New("display exited before its socket appeared"), spec.Display.SocketPath)
					}
					return nil, withDisplayLogTail(fmt.Errorf("display exited before its socket appeared: %w", err), spec.Display.SocketPath)
				case <-ctx.Done():
					stopDisplay()
					return nil, ctx.Err()
				case <-timer.C:
					stopDisplay()
					return nil, withDisplayLogTail(fmt.Errorf("display socket did not appear: %s", spec.Display.SocketPath), spec.Display.SocketPath)
				case <-ticker.C:
					if _, err := os.Stat(spec.Display.SocketPath); err == nil {
						ready = true
					}
				}
			}
		}
	}
	handle := &nativeHandle{spec: spec, displayEnv: displayEnv["DISPLAY"], displayCmd: displayCommand, displayWait: displayWait,
		done: make(chan struct{}), events: make(chan ExitEvent, 1), wmDelete: b.config.WMDelete}
	launchEnv["BP_PROFILE_DIR"] = spec.ProfileDir
	launchEnv["BP_CONTROL_DIR"] = spec.ControlDir
	launchEnv["DISPLAY_SOCKET"] = spec.Display.SocketPath
	if runtime.GOOS == "linux" && launchEnv["FONTCONFIG_FILE"] == "" {
		if err := ConfigureBundledFontconfig(enginePath, spec.RuntimeDir, spec.OSPersona, launchEnv); err != nil {
			stopDisplay()
			return nil, err
		}
	}
	browserLog, err := osutil.NewRotatingFileWriter(filepath.Join(spec.RuntimeDir, "browser.log"), 2<<20)
	if err != nil {
		stopDisplay()
		return nil, err
	}
	browserCommand := exec.Command(enginePath, spec.Launch.Args...)
	browserCommand.Dir = spec.ProfileDir
	browserCommand.Env = envSlice(launchEnv)
	browserCommand.Stderr = browserLog
	managedProcess := spec.Ephemeral || spec.DisplayDriver == "direct"
	if managedProcess {
		browserCommand.WaitDelay = 500 * time.Millisecond
	}
	configureManagedProcess(browserCommand, managedProcess)
	if err := browserCommand.Start(); err != nil {
		_ = browserLog.Close()
		stopDisplay()
		return nil, err
	}
	jobHandle, createTime, err := attachManagedProcess(browserCommand, managedProcess)
	if err != nil {
		_ = browserCommand.Wait()
		_ = browserLog.Close()
		stopDisplay()
		return nil, err
	}
	handle.browserCmd = browserCommand
	handle.browserLog = browserLog
	handle.jobHandle = jobHandle
	handle.managedProcess = managedProcess
	handle.gracefulStopHook = b.config.GracefulStopHook
	if spec.Ephemeral {
		if err := WriteEphemeralProcRecord(spec.RuntimeDir, EphemeralProcRecord{
			PGID: processGroupID(browserCommand), PID: browserCommand.Process.Pid,
			DisplayPGID: processGroupID(displayCommand), CreateTime: createTime, CreatedAt: time.Now().Unix(),
		}); err != nil {
			_ = killManagedProcess(jobHandle, browserCommand, managedProcess)
			_ = browserCommand.Wait()
			_ = drainManagedProcess(jobHandle, browserCommand, managedProcess, true)
			_ = browserLog.Close()
			if displayWait != nil {
				_ = killProcessGroup(processGroupID(displayCommand))
				<-displayWait
			}
			return nil, err
		}
	}
	handle.procWG.Add(1)
	go handle.waitBrowser()
	if displayWait != nil {
		handle.procWG.Add(1)
		go handle.waitDisplay()
	}
	go handle.finishAfterProcesses()
	return handle, nil
}

func withDisplayLogTail(err error, socketPath string) error {
	file, openErr := os.Open(filepath.Join(filepath.Dir(socketPath), "display.log"))
	if openErr != nil {
		return err
	}
	defer file.Close()
	info, statErr := file.Stat()
	if statErr != nil {
		return err
	}
	start := max(info.Size()-2048, 0)
	if _, seekErr := file.Seek(start, io.SeekStart); seekErr != nil {
		return err
	}
	tail, readErr := io.ReadAll(io.LimitReader(file, 2048))
	if readErr != nil {
		return err
	}
	detail := osutil.SanitizeErrorDetail(string(tail), 160)
	if detail == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, detail)
}

var systemCJKFontDirs = []string{
	"/usr/share/fonts/opentype/noto",
	"/usr/share/fonts/truetype/noto",
}

func appendSystemCJKFonts(config string) string {
	idx := strings.LastIndex(config, "</fontconfig>")
	if idx < 0 {
		return config
	}
	dirs := append([]string(nil), systemCJKFontDirs...)
	if sysroot := strings.TrimSpace(os.Getenv("BP_SYSROOT")); sysroot != "" {
		dirs = append(dirs,
			filepath.Join(sysroot, "usr", "share", "fonts", "opentype", "noto"),
			filepath.Join(sysroot, "usr", "share", "fonts", "truetype", "noto"),
		)
	}
	var extra strings.Builder
	seen := make(map[string]bool)
	for _, dir := range dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		tag := "<dir>" + dir + "</dir>"
		if strings.Contains(config, tag) {
			continue
		}
		extra.WriteString(tag)
	}
	if extra.Len() == 0 {
		return config
	}
	return config[:idx] + extra.String() + config[idx:]
}

func ConfigureBundledFontconfig(enginePath, runtimeDir, osPersona string, launchEnv map[string]string) error {
	engineDir := filepath.Dir(enginePath)
	chromixTemplate := filepath.Join(engineDir, "fonts", "fonts.conf.template")
	if _, err := os.Stat(chromixTemplate); err == nil {
		config, err := os.ReadFile(chromixTemplate)
		if err != nil {
			return err
		}
		fontCache := filepath.Join(runtimeDir, "fontcache")
		if err := os.MkdirAll(fontCache, 0o700); err != nil {
			return err
		}
		rendered := strings.ReplaceAll(strings.ReplaceAll(string(config), "@FONTS_DIR@", filepath.Join(engineDir, "fonts")), "@CACHE_DIR@", fontCache)
		config = []byte(appendSystemCJKFonts(rendered))
		configPath := filepath.Join(runtimeDir, "fontconfig.conf")
		if err := os.WriteFile(configPath, config, 0o600); err != nil {
			return err
		}
		launchEnv["FONTCONFIG_FILE"] = configPath
		return nil
	}

	osDir, osKey := "linux", "lin"
	if osPersona == "macos" {
		osDir, osKey = "macos", "mac"
	}
	if osPersona == "windows" {
		osDir, osKey = "windows", "win"
	}
	camoufoxConfig := filepath.Join(engineDir, "fontconfig", osDir, "fonts.conf")
	if _, err := os.Stat(camoufoxConfig); err != nil {
		return nil
	}
	config, err := os.ReadFile(camoufoxConfig)
	if err != nil {
		return err
	}
	var groups struct {
		ReadBy map[string][]string `json:"readBy"`
	}
	groupConfig, err := os.ReadFile(filepath.Join(engineDir, "fonts", "groups.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(groupConfig, &groups); err != nil {
		return err
	}
	fontRoot := filepath.Join(engineDir, "fonts")
	var fontDirs []string
	for _, group := range groups.ReadBy[osKey] {
		groupDir := filepath.Join(fontRoot, group)
		if info, err := os.Stat(groupDir); err == nil && info.IsDir() {
			fontDirs = append(fontDirs, groupDir)
		}
	}
	if len(fontDirs) == 0 {
		fontDirs = append(fontDirs, fontRoot)
	}
	var dirs strings.Builder
	for _, fontDir := range fontDirs {
		fmt.Fprintf(&dirs, "<dir>%s</dir>", fontDir)
	}
	rendered := strings.ReplaceAll(string(config), `<dir prefix="cwd">fonts</dir>`, dirs.String())
	config = []byte(appendSystemCJKFonts(rendered))
	configPath := filepath.Join(runtimeDir, "fontconfig.conf")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		return err
	}
	launchEnv["FONTCONFIG_FILE"] = configPath
	return nil
}

type nativeHandle struct {
	spec             BackendStartSpec
	displayEnv       string
	browserCmd       *exec.Cmd
	displayCmd       *exec.Cmd
	browserLog       *osutil.RotatingFileWriter
	displayWait      chan error
	done             chan struct{}
	events           chan ExitEvent
	stopOnce         sync.Once
	mu               sync.Mutex
	memMu            sync.Mutex
	memMiB           uint64
	memUpdated       time.Time
	browserErr       error
	displayErr       error
	wmDelete         func(context.Context, string) error
	gracefulStopHook func(context.Context, string) bool
	gracefulHookUsed bool
	jobHandle        uintptr
	managedProcess   bool
	procWG           sync.WaitGroup
	finishOnce       sync.Once
}

var measureProcessTreeMemoryMiB = osutil.ProcessTreeMemoryMiB

func (h *nativeHandle) ID() string { return h.spec.BrowserID }

func (h *nativeHandle) ProcessPID() int {
	if h.browserCmd == nil || h.browserCmd.Process == nil {
		return 0
	}
	return h.browserCmd.Process.Pid
}

func (h *nativeHandle) ProcessMemMiB() uint64 {
	select {
	case <-h.done:
		return 0
	default:
	}

	h.memMu.Lock()
	defer h.memMu.Unlock()
	select {
	case <-h.done:
		return 0
	default:
	}
	if !h.memUpdated.IsZero() && time.Since(h.memUpdated) < 3*time.Second {
		return h.memMiB
	}

	pids := make([]int, 0, 2)
	if h.browserCmd != nil && h.browserCmd.Process != nil && h.browserCmd.Process.Pid > 0 {
		pids = append(pids, h.browserCmd.Process.Pid)
	}
	if h.displayCmd != nil && h.displayCmd.Process != nil && h.displayCmd.Process.Pid > 0 {
		pids = append(pids, h.displayCmd.Process.Pid)
	}
	if len(pids) == 0 {
		return 0
	}
	h.memMiB = measureProcessTreeMemoryMiB(pids...)
	h.memUpdated = time.Now()
	return h.memMiB
}

func (h *nativeHandle) DisplaySocketPath() string { return h.spec.Display.SocketPath }

func (h *nativeHandle) DisplayEnv() string { return h.displayEnv }

func (h *nativeHandle) AutomationSocketPath() string {
	return filepath.Join(h.spec.RuntimeDir, "automation.sock")
}

func (h *nativeHandle) WaitExit() <-chan ExitEvent { return h.events }

func (h *nativeHandle) RequestGracefulStop(ctx context.Context) error {
	select {
	case <-h.done:
		return nil
	default:
	}
	h.stopOnce.Do(func() {
		if h.gracefulStopHook != nil && h.gracefulStopHook(ctx, h.spec.BrowserID) {
			h.mu.Lock()
			h.gracefulHookUsed = true
			h.mu.Unlock()
			return
		}
		if h.spec.Launch.GracefulStop == "x11_wm_delete" && h.wmDelete != nil {
			if err := h.wmDelete(ctx, h.spec.BrowserID); err != nil {
				h.mu.Lock()
				h.browserErr = err
				h.mu.Unlock()
			}
			return
		}
		if h.browserCmd.Process != nil {
			if err := gracefulStopProcess(h.browserCmd.Process.Pid); err != nil {
				h.mu.Lock()
				h.browserErr = err
				h.mu.Unlock()
			}
		}
	})
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		h.mu.Lock()
		hookUsed := h.gracefulHookUsed
		h.mu.Unlock()
		if hookUsed && h.browserCmd.Process != nil {
			if err := gracefulStopProcess(h.browserCmd.Process.Pid); err != nil {
				h.mu.Lock()
				h.browserErr = errors.Join(h.browserErr, err)
				h.mu.Unlock()
			}
		}
		return fmt.Errorf("%w: %v", ErrStopOccupied, ctx.Err())
	}
}

func (h *nativeHandle) Kill() error {
	if h.managedProcess {
		return errors.Join(
			killManagedProcess(h.jobHandle, h.browserCmd, true),
			killProcessGroup(processGroupID(h.displayCmd)),
		)
	}
	var killErr error
	if h.browserCmd != nil && h.browserCmd.Process != nil {
		if err := h.browserCmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			killErr = errors.Join(killErr, err)
		}
	}
	if h.displayCmd != nil && h.displayCmd.Process != nil {
		if err := h.displayCmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			killErr = errors.Join(killErr, err)
		}
	}
	return killErr
}

func (h *nativeHandle) waitBrowser() {
	err := h.browserCmd.Wait()
	if drainErr := drainManagedProcess(h.jobHandle, h.browserCmd, h.managedProcess, h.spec.Ephemeral); drainErr != nil {
		err = errors.Join(err, drainErr)
	}
	_ = h.browserLog.Close()
	h.mu.Lock()
	if h.browserErr != nil {
		err = errors.Join(h.browserErr, err)
	}
	h.browserErr = err
	h.mu.Unlock()
	if h.displayCmd != nil && h.displayCmd.Process != nil {
		_ = gracefulStopProcess(h.displayCmd.Process.Pid)
	}
	h.procWG.Done()
}

func (h *nativeHandle) waitDisplay() {
	err := <-h.displayWait
	h.mu.Lock()
	h.displayErr = err
	browser := h.browserCmd
	h.mu.Unlock()
	if browser != nil && browser.Process != nil {
		_ = gracefulStopProcess(browser.Process.Pid)
	}
	h.procWG.Done()
}

func (h *nativeHandle) finishAfterProcesses() {
	h.procWG.Wait()
	h.finish()
}

func (h *nativeHandle) finish() {
	h.finishOnce.Do(func() {
		h.mu.Lock()
		err := h.browserErr
		if err == nil {
			err = h.displayErr
		}
		h.mu.Unlock()
		h.events <- ExitEvent{BrowserID: h.spec.BrowserID, Err: err, ExitedAt: time.Now()}
		close(h.events)
		close(h.done)
	})
}
