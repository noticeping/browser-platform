package noderuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/buildinfo"
	"browser-platform/v3/internal/osutil"
)

const BrowserIDLabel = "io.bp.v3.browser_id"

const EphemeralSessionLabel = "io.bp.v3.ephemeral_session"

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

type dockerImageSyncState struct {
	syncingCount int
	lastErr      string
}

type DockerBackend struct {
	config   DockerBackendConfig
	syncMu   sync.Mutex
	syncs    map[string]*dockerImageSyncState
	onSyncFn func()
}

func NewDockerBackend(config DockerBackendConfig) (*DockerBackend, error) {
	if config.GuardRelayImage == "" || config.ContainerEngine == nil || len(config.WorkerImages) == 0 {
		return nil, errors.New("Docker backend requires a guard image, worker images, and container engine")
	}
	return &DockerBackend{config: config, syncs: make(map[string]*dockerImageSyncState)}, nil
}

func (b *DockerBackend) SetImageSyncNotifier(fn func()) {
	b.syncMu.Lock()
	b.onSyncFn = fn
	b.syncMu.Unlock()
}

func (b *DockerBackend) notifyImageSync() {
	b.syncMu.Lock()
	fn := b.onSyncFn
	b.syncMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (b *DockerBackend) markImagesSyncing(images []string) {
	if len(images) == 0 {
		return
	}
	b.syncMu.Lock()
	for _, image := range images {
		state := b.syncs[image]
		if state == nil {
			state = &dockerImageSyncState{}
			b.syncs[image] = state
		}
		state.syncingCount++
		state.lastErr = ""
	}
	b.syncMu.Unlock()
	b.notifyImageSync()
}

func (b *DockerBackend) finishImageSync(image string, pullErr error, clearError bool) {
	b.syncMu.Lock()
	state := b.syncs[image]
	if state == nil {
		state = &dockerImageSyncState{}
		b.syncs[image] = state
	}
	if state.syncingCount > 0 {
		state.syncingCount--
	}
	if pullErr != nil {
		msg := strings.TrimSpace(pullErr.Error())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		state.lastErr = msg
	}
	if pullErr == nil && clearError {
		state.lastErr = ""
	}
	b.syncMu.Unlock()
	b.notifyImageSync()
}

func (b *DockerBackend) imageSyncSnapshot(image string) (bool, string) {
	b.syncMu.Lock()
	defer b.syncMu.Unlock()
	state := b.syncs[image]
	if state == nil {
		return false, ""
	}
	return state.syncingCount > 0, state.lastErr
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

type DockerImageInfo struct {
	Role      string `json:"role"`
	Image     string `json:"image"`
	Present   bool   `json:"present"`
	Version   string `json:"version,omitempty"`
	Revision  string `json:"revision,omitempty"`
	Syncing   bool   `json:"syncing,omitempty"`
	SyncError string `json:"sync_error,omitempty"`
}

type imageEnsurer interface {
	EnsureImage(context.Context, string) error
}

type imageInspector interface {
	InspectImage(context.Context, string) (bool, map[string]string, error)
}

type imagePuller interface {
	PullImage(context.Context, string) error
}

type configuredImageRole struct {
	role  string
	image string
}

func (b *DockerBackend) configuredImageRoles() []configuredImageRole {
	entries := []configuredImageRole{
		{role: "relay", image: b.config.GuardRelayImage},
		{role: "worker-xvnc", image: b.config.WorkerImages["xvnc"]},
		{role: "worker-selkies", image: b.config.WorkerImages["selkies"]},
	}
	configured := make([]configuredImageRole, 0, len(entries))
	for _, entry := range entries {
		if entry.image != "" {
			configured = append(configured, entry)
		}
	}
	return configured
}

func (b *DockerBackend) configuredImages() []string {
	roles := b.configuredImageRoles()
	images := make([]string, 0, len(roles))
	for _, entry := range roles {
		if !slices.Contains(images, entry.image) {
			images = append(images, entry.image)
		}
	}
	return images
}

func (b *DockerBackend) InspectConfiguredImages(ctx context.Context) []DockerImageInfo {
	inspector, ok := b.config.ContainerEngine.(imageInspector)
	if !ok {
		return nil
	}
	roles := b.configuredImageRoles()
	cache := make(map[string]DockerImageInfo, len(roles))
	results := make([]DockerImageInfo, 0, len(roles))
	for _, entry := range roles {
		if cached, found := cache[entry.image]; found {
			cached.Role = entry.role
			results = append(results, cached)
			continue
		}
		info := DockerImageInfo{Role: entry.role, Image: entry.image}
		present, labels, err := inspector.InspectImage(ctx, entry.image)
		if err == nil && present {
			info.Present = true
			info.Version = strings.TrimSpace(labels["org.opencontainers.image.version"])
			revision := strings.TrimSpace(labels["org.opencontainers.image.revision"])
			if len(revision) > 8 {
				revision = revision[:8]
			}
			info.Revision = revision
		}
		info.Syncing, info.SyncError = b.imageSyncSnapshot(entry.image)
		cache[entry.image] = info
		results = append(results, info)
	}
	return results
}

func isRemoteImageRef(image string) bool {
	slash := strings.IndexByte(image, '/')
	if slash <= 0 {
		return false
	}
	return strings.ContainsAny(image[:slash], ".:")
}

func (b *DockerBackend) PrepullImages(ctx context.Context, nodeVersion string) bool {
	inspector, canInspect := b.config.ContainerEngine.(imageInspector)
	puller, canPull := b.config.ContainerEngine.(imagePuller)
	ensurer, canEnsure := b.config.ContainerEngine.(imageEnsurer)
	configured := b.configuredImages()
	if !canInspect {
		pulledAny := false
		for _, image := range configured {
			if ctx.Err() != nil {
				return pulledAny
			}
			if canEnsure && ensurer.EnsureImage(ctx, image) == nil {
				pulledAny = true
			}
		}
		return pulledAny
	}
	type prepullTarget struct {
		image   string
		present bool
		local   string
	}
	targets := make([]prepullTarget, 0, len(configured))
	targetNames := make([]string, 0, len(configured))
	nodeIsRelease := buildinfo.IsRelease(nodeVersion)
	for _, image := range configured {
		if ctx.Err() != nil {
			return false
		}
		present, labels, err := inspector.InspectImage(ctx, image)
		if err != nil {
			continue
		}
		if !present {
			if canPull || canEnsure {
				targets = append(targets, prepullTarget{image: image, present: false})
				targetNames = append(targetNames, image)
			}
			continue
		}
		imageVersion := strings.TrimSpace(labels["org.opencontainers.image.version"])
		if canPull && nodeIsRelease && isRemoteImageRef(image) &&
			imageVersion != "" && buildinfo.IsOutdated(imageVersion, nodeVersion) {
			targets = append(targets, prepullTarget{image: image, present: true, local: imageVersion})
			targetNames = append(targetNames, image)
		}
	}
	if len(targets) == 0 {
		return false
	}
	b.markImagesSyncing(targetNames)
	completed := 0
	defer func() {
		for index := completed; index < len(targets); index++ {
			b.finishImageSync(targets[index].image, nil, false)
		}
	}()
	pulledAny := false
	for _, target := range targets {
		if ctx.Err() != nil {
			return pulledAny
		}
		var pullErr error
		if canPull {
			pullErr = puller.PullImage(ctx, target.image)
		}
		if !canPull && canEnsure {
			pullErr = ensurer.EnsureImage(ctx, target.image)
		}
		completed++
		if pullErr != nil {
			if target.present {
				log.Printf("node: docker base image refresh failed image=%s local=%s want=%s err=%v", target.image, target.local, nodeVersion, pullErr)
			}
			if !target.present {
				log.Printf("node: docker base image pull failed image=%s err=%v", target.image, pullErr)
			}
			b.finishImageSync(target.image, pullErr, false)
			continue
		}
		pulledAny = true
		b.finishImageSync(target.image, nil, true)
	}
	return pulledAny
}

func (b *DockerBackend) PullConfiguredImages(ctx context.Context) ([]string, error) {
	puller, ok := b.config.ContainerEngine.(imagePuller)
	if !ok {
		return nil, errors.New("container engine does not support pulling images")
	}
	images := b.configuredImages()
	b.markImagesSyncing(images)
	completed := 0
	defer func() {
		for index := completed; index < len(images); index++ {
			b.finishImageSync(images[index], nil, false)
		}
	}()
	for _, image := range images {
		err := puller.PullImage(ctx, image)
		completed++
		if err != nil {
			b.finishImageSync(image, err, false)
			return nil, err
		}
		b.finishImageSync(image, nil, true)
	}
	return images, nil
}

func (b *DockerBackend) Start(ctx context.Context, spec BackendStartSpec) (InstanceHandle, error) {
	workerImage := b.config.WorkerImages[spec.DisplayDriver]
	if spec.DisplayDriver == "headless" {
		workerImage = b.config.WorkerImages["xvnc"]
		if workerImage == "" {
			workerImage = b.config.WorkerImages["selkies"]
		}
	}
	if workerImage == "" {
		return nil, fmt.Errorf("display driver %s is not configured on this node", spec.DisplayDriver)
	}
	displaySocket := "/run/bp-display/view.sock"
	if spec.Display.SocketPath != "" {
		relativeSocket, err := filepath.Rel(spec.RuntimeDir, spec.Display.SocketPath)
		if err != nil || relativeSocket == ".." || strings.HasPrefix(relativeSocket, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("display socket %q is outside runtime directory", spec.Display.SocketPath)
		}
		displaySocket = path.Join("/run/bp-display", filepath.ToSlash(relativeSocket))
	}
	instanceName := "bp-v3-" + spec.BrowserID
	labels := map[string]string{BrowserIDLabel: spec.BrowserID}
	if spec.Ephemeral {
		instanceName = "bp-v3-ephem-" + spec.BrowserID
		labels = map[string]string{EphemeralSessionLabel: spec.BrowserID}
	}
	network := instanceName + "-net"
	if err := b.config.ContainerEngine.CreateNetwork(ctx, network, true); err != nil {
		return nil, err
	}
	removeNetwork := func() { _ = b.config.ContainerEngine.RemoveNetwork(context.Background(), network) }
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
	workerEnv["BP_DISPLAY_ARGS"] = string(displayArgs)
	workerEnv["DISPLAY_SOCKET"] = displaySocket
	workerEnv["BP_AUTOMATION_SOCKET"] = path.Join(path.Dir(displaySocket), "automation.sock")
	workerEnv["SELKIES_VIEW_SOCKET"] = displaySocket
	workerEnv["PULSE_SERVER"] = "unix:" + path.Join(path.Dir(displaySocket), "pulse.sock")
	if spec.DisplayDriver == "headless" {
		workerEnv["BP_DISPLAY_DRIVER"] = "headless"
	}
	if spec.Launch.ControlProtocol != "" {
		workerEnv["BP_CONTROL_PROTOCOL"] = spec.Launch.ControlProtocol
		workerEnv["BP_CONTROL_SOCKET"] = path.Join("/run/bp-display", ControlSocketName)
	}
	if spec.Launch.ControlEndpointFile != "" {
		workerEnv["BP_CONTROL_ENDPOINT_FILE"] = spec.Launch.ControlEndpointFile
	}
	engineRoot := b.hostPath(spec.EngineRoot)
	workerSpec := ContainerSpec{
		Name: instanceName, Image: workerImage, User: containerUser(),
		Command: append([]string{spec.Launch.ExecutableRel}, spec.Launch.Args...),
		Env:     workerEnv, Labels: labels, Network: network,
		Mounts: []Mount{
			{Source: b.hostPath(spec.ProfileDir), Target: "/profile"},
			{Source: b.hostPath(spec.RuntimeDir), Target: "/run/bp-display"},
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

func (b *DockerBackend) CleanupEphemeral(ctx context.Context) error {
	containers, err := b.config.ContainerEngine.List(ctx, EphemeralSessionLabel, "")
	if err != nil {
		return err
	}
	var cleanupErr error
	networks := make(map[string]bool)
	for _, container := range containers {
		if err := b.config.ContainerEngine.Remove(ctx, container.ID); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove ephemeral container %s: %w", container.ID, err))
		}
		if sessionID := container.Labels[EphemeralSessionLabel]; sessionID != "" {
			networks["bp-v3-ephem-"+sessionID+"-net"] = true
		}
	}
	for network := range networks {
		if err := b.config.ContainerEngine.RemoveNetwork(ctx, network); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove ephemeral network %s: %w", network, err))
		}
	}
	return cleanupErr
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
