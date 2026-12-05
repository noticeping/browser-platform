package noderuntime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const dockerAPIPrefix = "/v1.41"

type DockerEngine struct {
	client       *http.Client
	pullMu       sync.Mutex
	pullInFlight map[string]*imagePullCall
}

type imagePullCall struct {
	done chan struct{}
	err  error
}

func NewDockerEngine(socketPath string) *DockerEngine {
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}
	return &DockerEngine{client: &http.Client{Transport: transport}, pullInFlight: make(map[string]*imagePullCall)}
}

func (e *DockerEngine) InspectImage(ctx context.Context, image string) (bool, map[string]string, error) {
	response, err := e.request(ctx, http.MethodGet, dockerAPIPrefix+"/images/"+url.PathEscape(image)+"/json", nil)
	if response != nil && response.StatusCode == http.StatusNotFound {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	defer response.Body.Close()
	var payload struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&payload); err != nil {
		return true, nil, err
	}
	return true, payload.Config.Labels, nil
}

func (e *DockerEngine) EnsureImage(ctx context.Context, image string) error {
	response, err := e.request(ctx, http.MethodGet, dockerAPIPrefix+"/images/"+url.PathEscape(image)+"/json", nil)
	if err == nil {
		response.Body.Close()
		return nil
	}
	if response != nil && response.StatusCode == http.StatusNotFound {
		return e.pullImage(ctx, image)
	}
	return err
}

func (e *DockerEngine) PullImage(ctx context.Context, image string) error {
	return e.pullImage(ctx, image)
}

func (e *DockerEngine) pullImage(ctx context.Context, image string) error {
	e.pullMu.Lock()
	call, ok := e.pullInFlight[image]
	if ok {
		e.pullMu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	call = &imagePullCall{done: make(chan struct{})}
	e.pullInFlight[image] = call
	e.pullMu.Unlock()
	go func() {
		defer func() {
			e.pullMu.Lock()
			delete(e.pullInFlight, image)
			close(call.done)
			e.pullMu.Unlock()
		}()
		pullCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		call.err = e.pullImageDirect(pullCtx, image)
	}()
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *DockerEngine) pullImageDirect(ctx context.Context, image string) error {
	query := url.Values{"fromImage": []string{image}}
	response, err := e.request(ctx, http.MethodPost, dockerAPIPrefix+"/images/create?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	decoder := json.NewDecoder(response.Body)
	for {
		var frame struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := decoder.Decode(&frame); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if frame.ErrorDetail.Message != "" {
			return errors.New(frame.ErrorDetail.Message)
		}
		if frame.Error != "" {
			return errors.New(frame.Error)
		}
	}
}

func (e *DockerEngine) CreateNetwork(ctx context.Context, name string, internal bool) error {
	response, err := e.request(ctx, http.MethodPost, dockerAPIPrefix+"/networks/create", struct {
		Name           string `json:"Name"`
		Driver         string `json:"Driver"`
		Internal       bool   `json:"Internal"`
		CheckDuplicate bool   `json:"CheckDuplicate"`
	}{Name: name, Driver: "bridge", Internal: internal, CheckDuplicate: true})
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return nil
}

func (e *DockerEngine) RemoveNetwork(ctx context.Context, name string) error {
	response, err := e.request(ctx, http.MethodDelete, dockerAPIPrefix+"/networks/"+url.PathEscape(name), nil)
	if response != nil {
		defer response.Body.Close()
	}
	if response != nil && response.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}

func (e *DockerEngine) Run(ctx context.Context, spec ContainerSpec) (string, error) {
	config := dockerContainerConfig{
		Image: spec.Image, User: spec.User, Cmd: spec.Command, Env: dockerEnv(spec.Env), Labels: spec.Labels,
		HostConfig: dockerHostConfig{
			Binds: dockerBinds(spec.Mounts), NetworkMode: spec.Network, Privileged: spec.Privileged,
			CapDrop: spec.CapDrop, ShmSize: spec.ShmSizeBytes,
		},
	}
	if spec.NoNewPrivileges {
		config.HostConfig.SecurityOpt = []string{"no-new-privileges:true"}
	}
	if len(spec.ExtraNetworks) == 0 && spec.Network != "" && spec.NetworkAlias != "" {
		config.NetworkingConfig.EndpointsConfig = map[string]dockerEndpointConfig{
			spec.Network: {Aliases: []string{spec.NetworkAlias}},
		}
	}
	query := url.Values{"name": []string{spec.Name}}
	response, err := e.request(ctx, http.MethodPost, dockerAPIPrefix+"/containers/create?"+query.Encode(), config)
	if err != nil && response != nil && response.StatusCode == http.StatusNotFound {
		if pullErr := e.pullImage(ctx, spec.Image); pullErr != nil {
			return "", pullErr
		}
		response, err = e.request(ctx, http.MethodPost, dockerAPIPrefix+"/containers/create?"+query.Encode(), config)
	}
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"Id"`
	}
	err = json.NewDecoder(response.Body).Decode(&created)
	response.Body.Close()
	if err != nil {
		return "", err
	}
	for _, network := range spec.ExtraNetworks {
		if err := e.connectNetwork(ctx, network, created.ID, spec.NetworkAlias); err != nil {
			_ = e.Remove(context.Background(), created.ID)
			return "", err
		}
	}
	response, err = e.request(ctx, http.MethodPost, dockerAPIPrefix+"/containers/"+url.PathEscape(created.ID)+"/start", nil)
	if response != nil {
		response.Body.Close()
	}
	if err != nil {
		_ = e.Remove(context.Background(), created.ID)
		return "", err
	}
	return created.ID, nil
}

func (e *DockerEngine) connectNetwork(ctx context.Context, network, containerID, alias string) error {
	endpoint := dockerEndpointConfig{}
	if alias != "" {
		endpoint.Aliases = []string{alias}
	}
	response, err := e.request(ctx, http.MethodPost, dockerAPIPrefix+"/networks/"+url.PathEscape(network)+"/connect", struct {
		Container      string               `json:"Container"`
		EndpointConfig dockerEndpointConfig `json:"EndpointConfig"`
	}{Container: containerID, EndpointConfig: endpoint})
	if response != nil {
		response.Body.Close()
	}
	return err
}

func (e *DockerEngine) Signal(ctx context.Context, id, sig string) error {
	query := url.Values{"signal": []string{sig}}
	response, err := e.request(ctx, http.MethodPost, dockerAPIPrefix+"/containers/"+url.PathEscape(id)+"/kill?"+query.Encode(), nil)
	if response != nil {
		defer response.Body.Close()
	}
	if response != nil && (response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusConflict) {
		return nil
	}
	return err
}

func (e *DockerEngine) Wait(ctx context.Context, id string) error {
	response, err := e.request(ctx, http.MethodPost, dockerAPIPrefix+"/containers/"+url.PathEscape(id)+"/wait", nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var result struct {
		StatusCode int `json:"StatusCode"`
		Error      struct {
			Message string `json:"Message"`
		} `json:"Error"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return err
	}
	if result.Error.Message != "" {
		return errors.New(result.Error.Message)
	}
	if result.StatusCode != 0 {
		return fmt.Errorf("container exited with status %d", result.StatusCode)
	}
	return nil
}

func (e *DockerEngine) Remove(ctx context.Context, id string) error {
	query := url.Values{"force": []string{"true"}, "v": []string{"true"}}
	response, err := e.request(ctx, http.MethodDelete, dockerAPIPrefix+"/containers/"+url.PathEscape(id)+"?"+query.Encode(), nil)
	if response != nil {
		defer response.Body.Close()
	}
	if response != nil && response.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}

func (e *DockerEngine) List(ctx context.Context, key, value string) ([]ContainerInfo, error) {
	filters := make(map[string][]string)
	if key == "label" {
		filters["label"] = []string{value}
	}
	if key != "" && key != "label" {
		label := key
		if value != "" {
			label += "=" + value
		}
		filters["label"] = []string{label}
	}
	encodedFilters, err := json.Marshal(filters)
	if err != nil {
		return nil, err
	}
	query := url.Values{"all": []string{"false"}, "filters": []string{string(encodedFilters)}}
	response, err := e.request(ctx, http.MethodGet, dockerAPIPrefix+"/containers/json?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var containers []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(response.Body).Decode(&containers); err != nil {
		return nil, err
	}
	result := make([]ContainerInfo, 0, len(containers))
	for _, container := range containers {
		name := ""
		if len(container.Names) > 0 {
			name = strings.TrimPrefix(container.Names[0], "/")
		}
		result = append(result, ContainerInfo{ID: container.ID, Name: name, Labels: container.Labels})
	}
	return result, nil
}

func (e *DockerEngine) TailLogs(ctx context.Context, id string, tailLines int) (string, error) {
	query := url.Values{"stdout": []string{"1"}, "stderr": []string{"1"}, "tail": []string{fmt.Sprint(tailLines)}}
	path := dockerAPIPrefix + "/containers/" + url.PathEscape(id) + "/logs?" + query.Encode()
	response, err := e.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	stream, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return "", err
	}
	return dockerLogText(stream), nil
}

func dockerLogText(stream []byte) string {
	if len(stream) < 8 || stream[0] > 3 || stream[1] != 0 || stream[2] != 0 || stream[3] != 0 {
		return string(stream)
	}
	var text bytes.Buffer
	for len(stream) >= 8 && stream[0] <= 3 && stream[1] == 0 && stream[2] == 0 && stream[3] == 0 {
		frameLength := uint64(binary.BigEndian.Uint32(stream[4:8]))
		payloadLength := min(frameLength, uint64(len(stream)-8))
		text.Write(stream[8 : 8+int(payloadLength)])
		if payloadLength < frameLength {
			break
		}
		stream = stream[8+int(frameLength):]
	}
	return text.String()
}

func (e *DockerEngine) MemoryMiB(ctx context.Context, id string) (uint64, error) {
	query := url.Values{"stream": []string{"false"}, "one-shot": []string{"true"}}
	path := dockerAPIPrefix + "/containers/" + url.PathEscape(id) + "/stats?" + query.Encode()
	response, err := e.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	var stats struct {
		MemoryStats struct {
			Usage uint64 `json:"usage"`
			Stats struct {
				InactiveFile      uint64 `json:"inactive_file"`
				TotalInactiveFile uint64 `json:"total_inactive_file"`
				Cache             uint64 `json:"cache"`
			} `json:"stats"`
		} `json:"memory_stats"`
	}
	if err := json.NewDecoder(response.Body).Decode(&stats); err != nil {
		return 0, err
	}

	usage := stats.MemoryStats.Usage
	reclaimable := stats.MemoryStats.Stats.InactiveFile
	if reclaimable == 0 {
		reclaimable = stats.MemoryStats.Stats.TotalInactiveFile
	}
	if reclaimable == 0 {
		reclaimable = stats.MemoryStats.Stats.Cache
	}
	if reclaimable < usage {
		usage -= reclaimable
	}
	if usage == 0 {
		return 0, nil
	}
	return (usage + (1 << 20) - 1) >> 20, nil
}

func (e *DockerEngine) request(ctx context.Context, method, path string, payload interface{}) (*http.Response, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, body)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := e.client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 300 {
		return response, nil
	}
	defer response.Body.Close()
	var dockerErr struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(response.Body).Decode(&dockerErr); err == nil && dockerErr.Message != "" {
		return response, fmt.Errorf("Docker Engine returned HTTP %d: %s", response.StatusCode, dockerErr.Message)
	}
	return response, fmt.Errorf("Docker Engine returned HTTP %d", response.StatusCode)
}

type dockerContainerConfig struct {
	Image            string                 `json:"Image"`
	User             string                 `json:"User,omitempty"`
	Cmd              []string               `json:"Cmd"`
	Env              []string               `json:"Env"`
	Labels           map[string]string      `json:"Labels"`
	HostConfig       dockerHostConfig       `json:"HostConfig"`
	NetworkingConfig dockerNetworkingConfig `json:"NetworkingConfig,omitempty"`
}

type dockerHostConfig struct {
	Binds       []string `json:"Binds"`
	NetworkMode string   `json:"NetworkMode"`
	Privileged  bool     `json:"Privileged"`
	CapDrop     []string `json:"CapDrop"`
	SecurityOpt []string `json:"SecurityOpt,omitempty"`
	ShmSize     int64    `json:"ShmSize"`
}

type dockerNetworkingConfig struct {
	EndpointsConfig map[string]dockerEndpointConfig `json:"EndpointsConfig,omitempty"`
}

type dockerEndpointConfig struct {
	Aliases []string `json:"Aliases,omitempty"`
}

func dockerEnv(values map[string]string) []string {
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

func dockerBinds(mounts []Mount) []string {
	result := make([]string, 0, len(mounts))
	for _, mount := range mounts {
		bind := mount.Source + ":" + mount.Target
		if mount.ReadOnly {
			bind += ":ro"
		}
		result = append(result, bind)
	}
	return result
}
