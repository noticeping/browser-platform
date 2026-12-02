package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/osutil"
)

const BrowserIDLabel = "io.bp.v3.browser_id"

type Mount struct {
	Source   string
	Target   string
	ReadOnly bool
}

type ContainerSpec struct {
	Name            string
	Image           string
	User            string
	Command         []string
	Env             map[string]string
	Labels          map[string]string
	Network         string
	NetworkAlias    string
	ExtraNetworks   []string
	Mounts          []Mount
	Privileged      bool
	CapDrop         []string
	NoNewPrivileges bool
	ShmSizeBytes    int64
}

type ContainerInfo struct {
	ID     string
	Name   string
	Labels map[string]string
	Env    map[string]string
}

type ContainerEngine interface {
	CreateNetwork(context.Context, string, bool) error
	RemoveNetwork(context.Context, string) error
	Run(context.Context, ContainerSpec) (string, error)
	Signal(context.Context, string, string) error
	Wait(context.Context, string) error
	Remove(context.Context, string) error
	List(context.Context, string, string) ([]ContainerInfo, error)
}

type containerMemoryReader interface {
	MemoryMiB(context.Context, string) (uint64, error)
}

type containerLogReader interface {
	TailLogs(context.Context, string, int) (string, error)
}

type DockerBackendConfig struct {
	GuardRelayImage  string
	WorkerImages     map[string]string
	ContainerEngine  ContainerEngine
	ContainerDataDir string
	HostDataDir      string
}

type DockerBackend struct{ config DockerBackendConfig }

func NewDockerBackend(config DockerBackendConfig) (*DockerBackend, error) {
	if config.GuardRelayImage == "" || config.ContainerEngine == nil || len(config.WorkerImages) == 0 {
		return nil, errors.New("Docker backend requires a guard image, worker images, and container engine")
	}
	return &DockerBackend{config: config}, nil
}

func (*DockerBackend) Name() string { return "docker" }

func (*DockerBackend) IsolationTier() int { return 1 }

func (b *DockerBackend) AvailableDisplayDrivers() []string {
	drivers := make([]string, 0, 2)
	if b.config.WorkerImages["xvnc"] != "" {
		drivers = append(drivers, "xvnc")
	}
	if b.config.WorkerImages["selkies"] != "" {
		drivers = append(drivers, "selkies")
	}
	return drivers
}

type imageEnsurer interface {
	EnsureImage(context.Context, string) error
}

type imagePuller interface {
	PullImage(context.Context, string) error
}

func (b *DockerBackend) configuredImages() []string {
	images := make([]string, 0, 3)
	for _, image := range []string{b.config.GuardRelayImage, b.config.WorkerImages["xvnc"], b.config.WorkerImages["selkies"]} {
		if image != "" && !slices.Contains(images, image) {
			images = append(images, image)
		}
	}
	return images
}

func (b *DockerBackend) PrepullImages(ctx context.Context) {
	ensurer, ok := b.config.ContainerEngine.(imageEnsurer)
	if !ok {
		return
	}
	for _, image := range b.configuredImages() {
		if ctx.Err() != nil {
			return
		}
		_ = ensurer.EnsureImage(ctx, image)
	}
}

func (b *DockerBackend) PullConfiguredImages(ctx context.Context) ([]string, error) {
	puller, ok := b.config.ContainerEngine.(imagePuller)
	if !ok {
		return nil, errors.New("container engine does not support pulling images")
	}
	images := b.configuredImages()
	for _, image := range images {
		if err := puller.PullImage(ctx, image); err != nil {
			return nil, err
		}
	}
	return images, nil
}

func (b *DockerBackend) Start(ctx context.Context, spec BackendStartSpec) (InstanceHandle, error) {
	workerImage := b.config.WorkerImages[spec.DisplayDriver]
	if workerImage == "" {
		return nil, fmt.Errorf("display driver %s is not configured on this node", spec.DisplayDriver)
	}
	instanceName := "bp-v3-" + spec.BrowserID
	network := instanceName + "-net"
	if err := b.config.ContainerEngine.CreateNetwork(ctx, network, true); err != nil {
		return nil, err
	}
	removeNetwork := func() { _ = b.config.ContainerEngine.RemoveNetwork(context.Background(), network) }
	labels := map[string]string{BrowserIDLabel: spec.BrowserID}
	controlMount := Mount{Source: b.hostPath(spec.ControlDir), Target: "/run/bp-control"}
	relayEnv := map[string]string{"BP_RELAY_LISTEN": "0.0.0.0:1080"}
	if !spec.LeaseDeadline.IsZero() {
		relayEnv["BP_STRICT_LEASE_DEADLINE"] = spec.LeaseDeadline.Format(time.RFC3339Nano)
	}
	relayID, err := b.config.ContainerEngine.Run(ctx, ContainerSpec{
		Name: instanceName + "-relay", Image: b.config.GuardRelayImage, User: containerUser(),
		Command: []string{"--listen", "0.0.0.0:1080", "--control-dir", "/run/bp-control"},
		Env:     relayEnv, Labels: labels, Network: "bridge", ExtraNetworks: []string{network},
		NetworkAlias: "profile-relay", Mounts: []Mount{controlMount},
	})
	if err != nil {
		removeNetwork()
		return nil, err
	}
	workerEnv := mergeEnv(spec.Display.Env, spec.Launch.Env)
	displayArgs, err := json.Marshal(spec.Display.Args)
	if err != nil {
		_ = b.config.ContainerEngine.Remove(context.Background(), relayID)
		removeNetwork()
		return nil, err
	}
	workerEnv["HOME"] = "/profile"
	workerEnv["BP_PROFILE_DIR"] = "/profile"
	workerEnv["BP_ENGINE_ROOT"] = "/engines"
	workerEnv["BP_OS_PERSONA"] = spec.OSPersona
	workerEnv["DISPLAY"] = ":99"
	workerEnv["DISPLAY_SOCKET"] = "/run/bp-display/view.sock"
	workerEnv["BP_AUTOMATION_SOCKET"] = "/run/bp-display/automation.sock"
	workerEnv["SELKIES_VIEW_SOCKET"] = "/run/bp-display/view.sock"
	workerEnv["PULSE_SERVER"] = "unix:/run/bp-display/pulse.sock"
	workerEnv["BP_DISPLAY_ARGS"] = string(displayArgs)
	engineRoot := b.hostPath(spec.EngineRoot)
	workerSpec := ContainerSpec{
		Name: instanceName, Image: workerImage, User: containerUser(),
		Command: append([]string{spec.Launch.ExecutableRel}, spec.Launch.Args...),
		Env:     workerEnv, Labels: labels, Network: network,
		Mounts: []Mount{
			{Source: b.hostPath(spec.ProfileDir), Target: "/profile"},
			{Source: b.hostPath(filepath.Dir(spec.Display.SocketPath)), Target: "/run/bp-display"},
			{Source: engineRoot, Target: "/engines", ReadOnly: true},
		},
		Privileged: false, CapDrop: []string{"NET_ADMIN", "NET_RAW"}, NoNewPrivileges: true,
		ShmSizeBytes: 512 << 20,
	}
	workerID, err := b.config.ContainerEngine.Run(ctx, workerSpec)
	if err != nil {
		_ = b.config.ContainerEngine.Remove(context.Background(), relayID)
		removeNetwork()
		return nil, err
	}
	if os.Getenv("BP_WAIT_DISPLAY_SOCKET") == "1" && spec.Display.SocketPath != "" {
		timer := time.NewTimer(15 * time.Second)
		ticker := time.NewTicker(50 * time.Millisecond)
		ready := false
		for !ready {
			select {
			case <-ctx.Done():
				ready = true
				_ = b.config.ContainerEngine.Remove(context.Background(), workerID)
				_ = b.config.ContainerEngine.Remove(context.Background(), relayID)
				removeNetwork()
				timer.Stop()
				ticker.Stop()
				return nil, ctx.Err()
			case <-timer.C:
				ready = true
				logDetail := ""
				if logReader, ok := b.config.ContainerEngine.(containerLogReader); ok {
					logCtx, cancelLogs := context.WithTimeout(context.Background(), 2*time.Second)
					logDetail, _ = logReader.TailLogs(logCtx, workerID, 15)
					if strings.TrimSpace(logDetail) == "" {
						logDetail, _ = logReader.TailLogs(logCtx, relayID, 15)
					}
					cancelLogs()
					logDetail = osutil.SanitizeErrorDetail(logDetail, 180)
				}
				_ = b.config.ContainerEngine.Remove(context.Background(), workerID)
				_ = b.config.ContainerEngine.Remove(context.Background(), relayID)
				removeNetwork()
				ticker.Stop()
				message := fmt.Sprintf("display socket did not appear: %s", spec.Display.SocketPath)
				if logDetail != "" {
					message += ": " + logDetail
				}
				return nil, errors.New(message)
			case <-ticker.C:
				if _, err := os.Stat(spec.Display.SocketPath); err == nil {
					ready = true
				}
			}
		}
		timer.Stop()
		ticker.Stop()
	}
	handle := newDockerHandle(spec, b.config.ContainerEngine, workerID, relayID, network)
	go handle.wait()
	return handle, nil
}

func containerUser() string {
	uid, gid := os.Getuid(), os.Getgid()
	if uid <= 0 || gid < 0 {
		return ""
	}
	return fmt.Sprintf("%d:%d", uid, gid)
}

func (b *DockerBackend) hostPath(path string) string {
	if b.config.ContainerDataDir == "" || b.config.HostDataDir == "" {
		return path
	}
	relative, err := filepath.Rel(b.config.ContainerDataDir, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return path
	}
	return filepath.Join(b.config.HostDataDir, relative)
}

func (b *DockerBackend) Reattach(ctx context.Context) ([]InstanceHandle, error) {
	containers, err := b.config.ContainerEngine.List(ctx, "label", BrowserIDLabel)
	if err != nil {
		return nil, err
	}
	var workers []ContainerInfo
	relays := make(map[string]string)
	for _, container := range containers {
		browserID := container.Labels[BrowserIDLabel]
		if browserID == "" || container.ID == "" {
			continue
		}
		prefix := "bp-v3-" + browserID
		if container.Name == prefix {
			workers = append(workers, container)
		}
		if container.Name == prefix+"-relay" {
			relays[browserID] = container.ID
		}
	}
	handles := make([]InstanceHandle, 0, len(workers))
	for _, worker := range workers {
		browserID := worker.Labels[BrowserIDLabel]
		prefix := "bp-v3-" + browserID
		spec := BackendStartSpec{BrowserID: browserID}
		if b.config.ContainerDataDir != "" {
			runtimeDir := filepath.Join(b.config.ContainerDataDir, "runtime", browserID)
			spec.RuntimeDir = runtimeDir
			spec.Display = DisplayPlan{SocketPath: filepath.Join(runtimeDir, "display", "view.sock")}
		}
		handle := newDockerHandle(spec, b.config.ContainerEngine, worker.ID, relays[browserID], prefix+"-net")
		go handle.wait()
		handles = append(handles, handle)
	}
	return handles, nil
}

type dockerHandle struct {
	spec       BackendStartSpec
	engine     ContainerEngine
	workerID   string
	relayID    string
	network    string
	display    string
	automation string
	done       chan struct{}
	events     chan ExitEvent
	stopOnce   sync.Once
	cutOnce    sync.Once
	memMu      sync.Mutex
	memMiB     uint64
	memUpdated time.Time
}

func newDockerHandle(spec BackendStartSpec, engine ContainerEngine, workerID, relayID, network string) *dockerHandle {
	automationSocket := ""
	if spec.Display.SocketPath != "" {
		automationSocket = filepath.Join(filepath.Dir(spec.Display.SocketPath), "automation.sock")
	}
	if spec.Display.SocketPath == "" && spec.RuntimeDir != "" {
		automationSocket = filepath.Join(spec.RuntimeDir, "display", "automation.sock")
	}
	return &dockerHandle{spec: spec, engine: engine, workerID: workerID, relayID: relayID, network: network,
		display: spec.Display.SocketPath, automation: automationSocket, done: make(chan struct{}), events: make(chan ExitEvent, 1)}
}

func (h *dockerHandle) ID() string { return h.spec.BrowserID }

func (h *dockerHandle) ProcessMemMiB() uint64 {
	h.memMu.Lock()
	defer h.memMu.Unlock()
	if time.Since(h.memUpdated) < 3*time.Second {
		return h.memMiB
	}
	reader, ok := h.engine.(containerMemoryReader)
	if !ok || h.workerID == "" {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	memMiB, err := reader.MemoryMiB(ctx, h.workerID)
	if err != nil {
		return 0
	}
	h.memMiB = memMiB
	h.memUpdated = time.Now()
	return h.memMiB
}

func (h *dockerHandle) DisplaySocketPath() string { return h.display }

func (*dockerHandle) DisplayEnv() string { return "" }

func (h *dockerHandle) AutomationSocketPath() string { return h.automation }

func (h *dockerHandle) WaitExit() <-chan ExitEvent { return h.events }

func (h *dockerHandle) CutDataPlane(ctx context.Context) error {
	var err error
	h.cutOnce.Do(func() {
		if h.relayID != "" {
			err = h.engine.Signal(ctx, h.relayID, "SIGTERM")
		}
	})
	return err
}

func (h *dockerHandle) RequestGracefulStop(ctx context.Context) error {
	if err := h.engine.Signal(ctx, h.workerID, "SIGTERM"); err != nil {
		return err
	}
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", ErrStopOccupied, ctx.Err())
	}
}

func (h *dockerHandle) wait() {
	err := h.engine.Wait(context.Background(), h.workerID)
	_ = h.CutDataPlane(context.Background())
	if h.relayID != "" {
		_ = h.engine.Wait(context.Background(), h.relayID)
		_ = h.engine.Remove(context.Background(), h.relayID)
	}
	_ = h.engine.Remove(context.Background(), h.workerID)
	if h.network != "" {
		_ = h.engine.RemoveNetwork(context.Background(), h.network)
	}
	h.events <- ExitEvent{BrowserID: h.spec.BrowserID, Err: err, ExitedAt: time.Now()}
	close(h.events)
	close(h.done)
}
