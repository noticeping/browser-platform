package noderuntime

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"browser-platform/v3/internal/engines"
)

type dockerRequestRecord struct {
	Method string
	Path   string
	Query  url.Values
	Body   []byte
}

func TestDockerEngineTailLogs(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload []byte
		want    string
	}{
		{name: "multiplexed frames", payload: append(dockerLogFrame(1, "stdout line\n"), dockerLogFrame(2, "stderr line\n")...), want: "stdout line\nstderr line\n"},
		{name: "plain text", payload: []byte("plain worker output\n"), want: "plain worker output\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "docker.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != dockerAPIPrefix+"/containers/worker-id/logs" ||
					r.URL.Query().Get("stdout") != "1" || r.URL.Query().Get("stderr") != "1" || r.URL.Query().Get("tail") != "15" {
					t.Errorf("logs request = %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
				}
				_, _ = w.Write(test.payload)
			})}
			go server.Serve(listener)
			t.Cleanup(func() {
				server.Close()
				listener.Close()
			})
			got, err := NewDockerEngine(socketPath).TailLogs(context.Background(), "worker-id", 15)
			if err != nil || got != test.want {
				t.Fatalf("TailLogs() = %q, %v, want %q", got, err, test.want)
			}
		})
	}
}

func TestDockerBackendTimeoutIncludesContainerLogs(t *testing.T) {
	t.Setenv("BP_WAIT_DISPLAY_SOCKET", "1")
	socketPath := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/networks/create":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"network-id"}`)
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/containers/create":
			id := "worker-id"
			if strings.HasSuffix(r.URL.Query().Get("name"), "-relay") {
				id = "relay-id"
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"`+id+`"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/logs"):
			if !strings.Contains(r.URL.Path, "worker-id") {
				_, _ = w.Write([]byte("relay startup output"))
				return
			}
			_, _ = w.Write(dockerLogFrame(2, "worker display failed password=private-value\n"))
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"message":"unexpected request"}`, http.StatusNotFound)
		}
	})}
	go server.Serve(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
	})
	backend, err := NewDockerBackend(DockerBackendConfig{
		GuardRelayImage: "relay:test", WorkerImages: map[string]string{"xvnc": "worker:test"}, ContainerEngine: NewDockerEngine(socketPath),
	})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	_, err = backend.Start(context.Background(), BackendStartSpec{
		BrowserID: "browser-timeout", RuntimeDir: filepath.Join(root, "runtime", "browser-timeout"),
		ProfileDir: filepath.Join(root, "profiles", "browser-timeout"), EngineRoot: filepath.Join(root, "engines"), DisplayDriver: "xvnc",
		Display: DisplayPlan{SocketPath: filepath.Join(root, "runtime", "browser-timeout", "display", "view.sock"), Env: map[string]string{}},
		Launch:  engines.LaunchSpec{ExecutableRel: "browser"},
	})
	if err == nil || !strings.Contains(err.Error(), "display socket did not appear") ||
		!strings.Contains(err.Error(), "worker display failed password=***") || strings.Contains(err.Error(), "private-value") {
		t.Fatalf("Docker display timeout error = %v", err)
	}
}

func dockerLogFrame(stream byte, payload string) []byte {
	frame := make([]byte, 8+len(payload))
	frame[0] = stream
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame
}

func TestDockerEngineUnixSocketMethods(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var records []dockerRequestRecord
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		records = append(records, dockerRequestRecord{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Body: body})
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/networks/create":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"Id":"network-id"}`)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/networks/"):
			http.Error(w, `{"message":"network missing"}`, http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/containers/create":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"Id":"`+r.URL.Query().Get("name")+`-id"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			if strings.Contains(r.URL.Path, "fail-net") {
				http.Error(w, `{"message":"connect failed"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			if strings.Contains(r.URL.Path, "start-failure-id") {
				http.Error(w, `{"message":"start failed"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/kill"):
			if strings.Contains(r.URL.Path, "conflict") {
				w.WriteHeader(http.StatusConflict)
				return
			}
			http.Error(w, `{"message":"container missing"}`, http.StatusNotFound)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wait"):
			switch {
			case strings.Contains(r.URL.Path, "wait-error"):
				io.WriteString(w, `{"StatusCode":0,"Error":{"Message":"wait detail"}}`)
			case strings.Contains(r.URL.Path, "wait-status"):
				io.WriteString(w, `{"StatusCode":17,"Error":{"Message":""}}`)
			case strings.Contains(r.URL.Path, "blocking"):
				<-r.Context().Done()
			default:
				io.WriteString(w, `{"StatusCode":0,"Error":{"Message":""}}`)
			}
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/containers/"):
			http.Error(w, `{"message":"container missing"}`, http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == dockerAPIPrefix+"/containers/json":
			io.WriteString(w, `[{"Id":"listed-id","Names":["/browser-one"],"Labels":{"io.bp.v3.browser_id":"browser-one"}}]`)
		default:
			http.Error(w, `{"message":"unexpected request"}`, http.StatusNotFound)
		}
	})}
	go server.Serve(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
	})
	engine := NewDockerEngine(socketPath)
	ctx := context.Background()
	if err := engine.CreateNetwork(ctx, "private-net", true); err != nil {
		t.Fatal(err)
	}
	if err := engine.RemoveNetwork(ctx, "missing-net"); err != nil {
		t.Fatalf("remove missing network = %v", err)
	}
	id, err := engine.Run(ctx, ContainerSpec{
		Name: "worker", Image: "worker-image", Command: []string{"chrome", "--headless"},
		Env:    map[string]string{"DISPLAY": ":99", "BP_PROFILE_DIR": "/profile"},
		Labels: map[string]string{BrowserIDLabel: "browser-one"}, Network: "bridge",
		ExtraNetworks: []string{"private-net"}, NetworkAlias: "profile-relay",
		Mounts:  []Mount{{Source: "/host/profile", Target: "/profile"}, {Source: "/host/engines", Target: "/engines", ReadOnly: true}},
		CapDrop: []string{"NET_ADMIN", "NET_RAW"}, NoNewPrivileges: true, ShmSizeBytes: 512 << 20,
	})
	if err != nil || id != "worker-id" {
		t.Fatalf("run container = %q, %v", id, err)
	}
	if _, err := engine.Run(ctx, ContainerSpec{Name: "alias-worker", Image: "worker", Network: "private-net", NetworkAlias: "local-relay"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Signal(ctx, "missing", "SIGTERM"); err != nil {
		t.Fatalf("signal missing container = %v", err)
	}
	if err := engine.Signal(ctx, "conflict", "SIGINT"); err != nil {
		t.Fatalf("signal conflict container = %v", err)
	}
	if err := engine.Wait(ctx, "worker-id"); err != nil {
		t.Fatalf("wait successful container = %v", err)
	}
	if err := engine.Wait(ctx, "wait-error"); err == nil || err.Error() != "wait detail" {
		t.Fatalf("wait API error = %v", err)
	}
	if err := engine.Wait(ctx, "wait-status"); err == nil || err.Error() != "container exited with status 17" {
		t.Fatalf("wait exit status error = %v", err)
	}
	if err := engine.Remove(ctx, "missing"); err != nil {
		t.Fatalf("remove missing container = %v", err)
	}
	containers, err := engine.List(ctx, "label", BrowserIDLabel+"=browser-one")
	if err != nil || len(containers) != 1 || containers[0].Name != "browser-one" || containers[0].ID != "listed-id" {
		t.Fatalf("container list = %#v, %v", containers, err)
	}
	if _, err := engine.List(ctx, EphemeralSessionLabel, ""); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	var ephemeralFilter map[string][]string
	for _, record := range records {
		if record.Method != http.MethodGet || record.Path != dockerAPIPrefix+"/containers/json" {
			continue
		}
		if err := json.Unmarshal([]byte(record.Query.Get("filters")), &ephemeralFilter); err != nil {
			mu.Unlock()
			t.Fatal(err)
		}
	}
	mu.Unlock()
	if len(ephemeralFilter["label"]) != 1 || ephemeralFilter["label"][0] != EphemeralSessionLabel {
		t.Fatalf("ephemeral label filter = %#v", ephemeralFilter)
	}
	if _, err := engine.Run(ctx, ContainerSpec{Name: "start-failure", Image: "worker", Network: "private-net"}); err == nil || !strings.Contains(err.Error(), "start failed") {
		t.Fatalf("start failure = %v", err)
	}
	if _, err := engine.Run(ctx, ContainerSpec{Name: "connect-failure", Image: "worker", ExtraNetworks: []string{"fail-net"}}); err == nil || !strings.Contains(err.Error(), "connect failed") {
		t.Fatalf("connect failure = %v", err)
	}
	waitCtx, cancel := context.WithCancel(ctx)
	waitDone := make(chan error, 1)
	go func() { waitDone <- engine.Wait(waitCtx, "blocking") }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-waitDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	find := func(method, path string) dockerRequestRecord {
		t.Helper()
		for _, record := range records {
			if record.Method == method && record.Path == path {
				return record
			}
		}
		t.Fatalf("request %s %s not recorded", method, path)
		return dockerRequestRecord{}
	}
	var networkPayload struct {
		Name           string `json:"Name"`
		Driver         string `json:"Driver"`
		Internal       bool   `json:"Internal"`
		CheckDuplicate bool   `json:"CheckDuplicate"`
	}
	if err := json.Unmarshal(find(http.MethodPost, dockerAPIPrefix+"/networks/create").Body, &networkPayload); err != nil {
		t.Fatal(err)
	}
	if networkPayload.Name != "private-net" || networkPayload.Driver != "bridge" || !networkPayload.Internal || !networkPayload.CheckDuplicate {
		t.Fatalf("network create payload = %#v", networkPayload)
	}
	create := find(http.MethodPost, dockerAPIPrefix+"/containers/create")
	if create.Query.Get("name") != "worker" {
		t.Fatalf("container create query = %v", create.Query)
	}
	var containerPayload struct {
		Image  string            `json:"Image"`
		Cmd    []string          `json:"Cmd"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
		Host   struct {
			Binds       []string `json:"Binds"`
			NetworkMode string   `json:"NetworkMode"`
			Privileged  bool     `json:"Privileged"`
			CapDrop     []string `json:"CapDrop"`
			SecurityOpt []string `json:"SecurityOpt"`
			ShmSize     int64    `json:"ShmSize"`
		} `json:"HostConfig"`
		Networking struct {
			Endpoints map[string]struct {
				Aliases []string `json:"Aliases"`
			} `json:"EndpointsConfig"`
		} `json:"NetworkingConfig"`
	}
	if err := json.Unmarshal(create.Body, &containerPayload); err != nil {
		t.Fatal(err)
	}
	if containerPayload.Image != "worker-image" || !reflect.DeepEqual(containerPayload.Cmd, []string{"chrome", "--headless"}) ||
		!containsTestString(containerPayload.Env, "BP_PROFILE_DIR=/profile") || containerPayload.Labels[BrowserIDLabel] != "browser-one" ||
		containerPayload.Host.Privileged || containerPayload.Host.NetworkMode != "bridge" ||
		!reflect.DeepEqual(containerPayload.Host.Binds, []string{"/host/profile:/profile", "/host/engines:/engines:ro"}) ||
		!reflect.DeepEqual(containerPayload.Host.CapDrop, []string{"NET_ADMIN", "NET_RAW"}) ||
		!reflect.DeepEqual(containerPayload.Host.SecurityOpt, []string{"no-new-privileges:true"}) || containerPayload.Host.ShmSize != 512<<20 ||
		len(containerPayload.Networking.Endpoints) != 0 {
		t.Fatalf("container create payload = %#v", containerPayload)
	}
	var aliasCreate dockerRequestRecord
	for _, record := range records {
		if record.Method == http.MethodPost && record.Path == dockerAPIPrefix+"/containers/create" && record.Query.Get("name") == "alias-worker" {
			aliasCreate = record
		}
	}
	var aliasPayload struct {
		Networking struct {
			Endpoints map[string]struct {
				Aliases []string `json:"Aliases"`
			} `json:"EndpointsConfig"`
		} `json:"NetworkingConfig"`
	}
	if err := json.Unmarshal(aliasCreate.Body, &aliasPayload); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(aliasPayload.Networking.Endpoints["private-net"].Aliases, []string{"local-relay"}) {
		t.Fatalf("container endpoint aliases = %#v", aliasPayload.Networking.Endpoints)
	}
	connect := find(http.MethodPost, dockerAPIPrefix+"/networks/private-net/connect")
	var connectPayload struct {
		Container string `json:"Container"`
		Endpoint  struct {
			Aliases []string `json:"Aliases"`
		} `json:"EndpointConfig"`
	}
	if err := json.Unmarshal(connect.Body, &connectPayload); err != nil {
		t.Fatal(err)
	}
	if connectPayload.Container != "worker-id" || !reflect.DeepEqual(connectPayload.Endpoint.Aliases, []string{"profile-relay"}) {
		t.Fatalf("network connect payload = %#v", connectPayload)
	}
	list := find(http.MethodGet, dockerAPIPrefix+"/containers/json")
	if list.Query.Get("all") != "false" {
		t.Fatalf("list all query = %v", list.Query)
	}
	var filters map[string][]string
	if err := json.Unmarshal([]byte(list.Query.Get("filters")), &filters); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(filters["label"], []string{BrowserIDLabel + "=browser-one"}) {
		t.Fatalf("list filters = %#v", filters)
	}
	signals := map[string]bool{}
	for _, record := range records {
		if record.Method == http.MethodPost && strings.HasSuffix(record.Path, "/kill") {
			signals[record.Query.Get("signal")] = true
		}
	}
	if !signals["SIGTERM"] || !signals["SIGINT"] {
		t.Fatalf("container signals = %#v", signals)
	}
	remove := find(http.MethodDelete, dockerAPIPrefix+"/containers/missing")
	if remove.Query.Get("force") != "true" || remove.Query.Get("v") != "true" {
		t.Fatalf("remove query = %v", remove.Query)
	}
	for _, createdName := range []string{"start-failure", "connect-failure"} {
		cleanup := find(http.MethodDelete, dockerAPIPrefix+"/containers/"+createdName+"-id")
		if cleanup.Query.Get("force") != "true" {
			t.Fatalf("failed run cleanup query = %v", cleanup.Query)
		}
	}
}

func TestDockerEngineMemoryMiB(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload string
		want    uint64
	}{
		{
			name:    "cgroup v2 inactive file and round up",
			payload: `{"memory_stats":{"usage":2097153,"stats":{"inactive_file":1048576,"total_inactive_file":0,"cache":0}}}`,
			want:    2,
		},
		{
			name:    "cgroup v1 total inactive file",
			payload: `{"memory_stats":{"usage":6291456,"stats":{"inactive_file":0,"total_inactive_file":2097152,"cache":1048576}}}`,
			want:    4,
		},
		{
			name:    "cgroup v1 cache fallback",
			payload: `{"memory_stats":{"usage":5242880,"stats":{"inactive_file":0,"total_inactive_file":0,"cache":3145728}}}`,
			want:    2,
		},
		{
			name:    "cache is not subtracted when it reaches usage",
			payload: `{"memory_stats":{"usage":2097152,"stats":{"inactive_file":0,"total_inactive_file":0,"cache":3145728}}}`,
			want:    2,
		},
		{
			name:    "zero usage",
			payload: `{"memory_stats":{"usage":0,"stats":{"inactive_file":0,"total_inactive_file":0,"cache":0}}}`,
			want:    0,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketDir, err := os.MkdirTemp("", "bpd-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
			socketPath := filepath.Join(socketDir, "docker.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.EscapedPath() != dockerAPIPrefix+"/containers/worker%2Fid/stats" {
					t.Errorf("memory stats request = %s %s", r.Method, r.URL.EscapedPath())
				}
				if r.URL.Query().Get("stream") != "false" || r.URL.Query().Get("one-shot") != "true" {
					t.Errorf("memory stats query = %v", r.URL.Query())
				}
				io.WriteString(w, test.payload)
			})}
			go server.Serve(listener)
			t.Cleanup(func() {
				server.Close()
				listener.Close()
			})

			engine := NewDockerEngine(socketPath)
			got, err := engine.MemoryMiB(context.Background(), "worker/id")
			if err != nil || got != test.want {
				t.Fatalf("MemoryMiB() = %d, %v, want %d", got, err, test.want)
			}
		})
	}
}

func TestNewDockerEngineDefaultSocket(t *testing.T) {
	if engine := NewDockerEngine(""); engine == nil || engine.client == nil {
		t.Fatal("default Docker engine was not initialized")
	}
}

func TestDockerEngineRunPullsMissingImageOn404(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	createCount := 0
	pullCount := 0
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/containers/create":
			mu.Lock()
			createCount++
			attempt := createCount
			mu.Unlock()
			if attempt == 1 {
				http.Error(w, `{"message":"No such image"}`, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"Id":"container-id"}`)
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/images/create":
			mu.Lock()
			pullCount++
			mu.Unlock()
			if r.URL.Query().Get("fromImage") != "team/worker:tag" {
				t.Errorf("pull image query = %q", r.URL.Query().Get("fromImage"))
			}
			io.WriteString(w, `{"status":"Pulling fs layer"}`+"\n"+`{"status":"Downloaded"}`+"\n")
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/containers/container-id/start":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"message":"unexpected request"}`, http.StatusNotFound)
		}
	})}
	go server.Serve(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
	})

	engine := NewDockerEngine(socketPath)
	id, err := engine.Run(context.Background(), ContainerSpec{Name: "worker", Image: "team/worker:tag"})
	if err != nil || id != "container-id" {
		t.Fatalf("run container = %q, %v", id, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if createCount != 2 || pullCount != 1 {
		t.Fatalf("container creates = %d, image pulls = %d", createCount, pullCount)
	}
}

func TestDockerEngineEnsureImageAndPullStreamError(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	checks := make(chan string, 8)
	pullStarted := make(chan struct{}, 2)
	releasePull := make(chan struct{}, 1)
	var mu sync.Mutex
	pulls := make(map[string]int)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, dockerAPIPrefix+"/images/"):
			escapedImage := strings.TrimSuffix(strings.TrimPrefix(r.URL.EscapedPath(), dockerAPIPrefix+"/images/"), "/json")
			image, err := url.PathUnescape(escapedImage)
			if err != nil {
				t.Errorf("unescape image path %q: %v", escapedImage, err)
			}
			checks <- image
			if image == "team/warm:tag" {
				w.WriteHeader(http.StatusOK)
				io.WriteString(w, `{}`)
				return
			}
			http.Error(w, `{"message":"No such image"}`, http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == dockerAPIPrefix+"/images/create":
			image := r.URL.Query().Get("fromImage")
			mu.Lock()
			pulls[image]++
			mu.Unlock()
			if image == "missing:tag" {
				pullStarted <- struct{}{}
				<-releasePull
				io.WriteString(w, `{"status":"Downloaded"}`+"\n")
				return
			}
			io.WriteString(w, `{"status":"Pulling"}`+"\n"+`{"errorDetail":{"message":"manifest unknown"}}`+"\n")
		default:
			http.Error(w, `{"message":"unexpected request"}`, http.StatusNotFound)
		}
	})}
	go server.Serve(listener)
	t.Cleanup(func() {
		select {
		case releasePull <- struct{}{}:
		default:
		}
		server.Close()
		listener.Close()
	})
	engine := NewDockerEngine(socketPath)
	ctx := context.Background()
	if err := engine.EnsureImage(ctx, "team/warm:tag"); err != nil {
		t.Fatalf("ensure warm image = %v", err)
	}
	select {
	case image := <-checks:
		if image != "team/warm:tag" {
			t.Fatalf("escaped image lookup = %q", image)
		}
	default:
		t.Fatal("warm image lookup was not sent")
	}
	mu.Lock()
	warmPulls := pulls["team/warm:tag"]
	mu.Unlock()
	if warmPulls != 0 {
		t.Fatalf("warm image pull count = %d", warmPulls)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- engine.EnsureImage(ctx, "missing:tag") }()
	select {
	case image := <-checks:
		if image != "missing:tag" {
			t.Fatalf("first cold-image lookup = %q", image)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first missing-image lookup was not sent")
	}
	select {
	case <-pullStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("image pull did not start")
	}
	secondDone := make(chan error, 1)
	go func() { secondDone <- engine.EnsureImage(ctx, "missing:tag") }()
	select {
	case image := <-checks:
		if image != "missing:tag" {
			t.Fatalf("second cold-image lookup = %q", image)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second missing-image lookup was not sent")
	}
	time.Sleep(50 * time.Millisecond)
	releasePull <- struct{}{}
	if err := <-firstDone; err != nil {
		t.Fatalf("first concurrent image ensure = %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second concurrent image ensure = %v", err)
	}
	mu.Lock()
	missingPulls := pulls["missing:tag"]
	mu.Unlock()
	if missingPulls != 1 {
		t.Fatalf("concurrent image pull count = %d", missingPulls)
	}

	if err := engine.EnsureImage(ctx, "error:tag"); err == nil || err.Error() != "manifest unknown" {
		t.Fatalf("streamed pull error = %v", err)
	}
}

type configuredImagePuller struct {
	ContainerEngine
	images  []string
	failOn  string
	failure error
}

func (p *configuredImagePuller) PullImage(_ context.Context, image string) error {
	p.images = append(p.images, image)
	if image == p.failOn {
		return p.failure
	}
	return nil
}

func TestDockerBackendPullConfiguredImages(t *testing.T) {
	puller := &configuredImagePuller{}
	backend, err := NewDockerBackend(DockerBackendConfig{
		GuardRelayImage: "team/relay:latest", WorkerImages: map[string]string{
			"xvnc": "team/browser:latest", "selkies": "team/relay:latest",
		}, ContainerEngine: puller,
	})
	if err != nil {
		t.Fatal(err)
	}
	pulled, err := backend.PullConfiguredImages(context.Background())
	want := []string{"team/relay:latest", "team/browser:latest"}
	if err != nil || !reflect.DeepEqual(pulled, want) || !reflect.DeepEqual(puller.images, want) {
		t.Fatalf("pulled = %#v, calls = %#v, err = %v", pulled, puller.images, err)
	}

	pullErr := errors.New("registry unavailable")
	puller.images = nil
	puller.failOn, puller.failure = "team/browser:latest", pullErr
	pulled, err = backend.PullConfiguredImages(context.Background())
	if !errors.Is(err, pullErr) || pulled != nil || !reflect.DeepEqual(puller.images, want) {
		t.Fatalf("failed pull = %#v, calls = %#v, err = %v", pulled, puller.images, err)
	}
}

func containsTestString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
