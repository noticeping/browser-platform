package selfupdate

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrUpgradeInProgress = errors.New("upgrade already in progress")

const maxUpgradeBytes = 128 << 20

type UpgradeRequest struct {
	Version  string `json:"version,omitempty"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256,omitempty"`
	ProxyURL string `json:"proxy_url,omitempty"`
}

type UpgradeStatus struct {
	Active          bool   `json:"active"`
	Stage           string `json:"stage"`
	TargetVersion   string `json:"target_version,omitempty"`
	URL             string `json:"url,omitempty"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	Percent         int    `json:"percent"`
	SHA256Verified  bool   `json:"sha256_verified"`
	Error           string `json:"error,omitempty"`
	StartedAt       int64  `json:"started_at,omitempty"`
	UpdatedAt       int64  `json:"updated_at,omitempty"`
}

type UpdaterConfig struct {
	Component     string
	Backend       string
	Executable    string
	Containerized *bool
	RestartDelay  time.Duration
	OnRestart     func(exePath string)
}

type Updater struct {
	cfg     UpdaterConfig
	mu      sync.Mutex
	status  UpgradeStatus
	running bool
}

type stagedFile struct {
	name string
	path string
}

type installedFile struct {
	name       string
	backupPath string
	backedUp   bool
	installed  bool
}

func NewUpdater(cfg UpdaterConfig) *Updater {
	if cfg.RestartDelay <= 0 {
		cfg.RestartDelay = 800 * time.Millisecond
	}
	executable := cfg.Executable
	if executable == "" {
		executable, _ = os.Executable()
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	if executable != "" {
		backups, _ := filepath.Glob(filepath.Join(filepath.Dir(executable), ".bp-backup-*.tmp"))
		for _, backup := range backups {
			_ = os.Remove(backup)
		}
	}
	return &Updater{cfg: cfg}
}

func (u *Updater) Capabilities() Capabilities {
	exePath := u.cfg.Executable
	if exePath == "" {
		exePath, _ = os.Executable()
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	containerized := detectContainerized()
	if u.cfg.Containerized != nil {
		containerized = *u.cfg.Containerized
	}
	return DetectAt(u.cfg.Component, u.cfg.Backend, exePath, runtime.GOOS, runtime.GOARCH, containerized)
}

func (u *Updater) Status() UpgradeStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

func (u *Updater) Start(req UpgradeRequest) (UpgradeStatus, error) {
	caps := u.Capabilities()
	if !caps.Supported {
		return UpgradeStatus{}, errors.New(caps.Reason)
	}
	if err := validateRequest(req); err != nil {
		return UpgradeStatus{}, err
	}
	now := time.Now().Unix()
	u.mu.Lock()
	if u.running {
		u.mu.Unlock()
		return UpgradeStatus{}, ErrUpgradeInProgress
	}
	u.running = true
	u.status = UpgradeStatus{Active: true, Stage: "downloading", TargetVersion: req.Version, URL: req.URL,
		StartedAt: now, UpdatedAt: now}
	status := u.status
	u.mu.Unlock()
	go u.run(req, caps)
	return status, nil
}

func (u *Updater) run(req UpgradeRequest, caps Capabilities) {
	archivePath, actualHash, err := u.download(req, caps.BinDir)
	if err != nil {
		u.finish(err)
		return
	}
	defer os.Remove(archivePath)
	if req.SHA256 != "" {
		u.setStage("verifying")
		if !strings.EqualFold(actualHash, req.SHA256) {
			u.finish(errors.New("SHA-256 mismatch"))
			return
		}
		u.mu.Lock()
		u.status.SHA256Verified = true
		u.status.UpdatedAt = time.Now().Unix()
		u.mu.Unlock()
	}
	u.setStage("installing")
	staged, err := stageArchive(archivePath, caps.BinDir, u.cfg.Component, caps.GOOS)
	if err != nil {
		u.finish(err)
		return
	}
	defer func() {
		for _, file := range staged {
			os.Remove(file.path)
		}
	}()
	if err := installFiles(caps.BinDir, staged); err != nil {
		u.finish(err)
		return
	}
	u.mu.Lock()
	u.status.Stage = "restarting"
	u.status.Percent = 100
	u.status.Active = false
	u.status.UpdatedAt = time.Now().Unix()
	u.mu.Unlock()
	time.Sleep(u.cfg.RestartDelay)
	if u.cfg.OnRestart != nil {
		u.cfg.OnRestart(caps.Executable)
	}
	u.mu.Lock()
	u.running = false
	u.mu.Unlock()
}

func (u *Updater) download(req UpgradeRequest, binDir string) (string, string, error) {
	client := &http.Client{Timeout: 10 * time.Minute, Transport: upgradeTransport(req.ProxyURL)}
	response, err := client.Get(req.URL)
	if err != nil {
		return "", "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", "", fmt.Errorf("upgrade download returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maxUpgradeBytes {
		return "", "", errors.New("upgrade archive exceeds 128 MiB")
	}
	archive, err := os.CreateTemp(binDir, ".bp-upgrade-archive-*.tmp")
	if err != nil {
		return "", "", err
	}
	archivePath := archive.Name()
	cleanup := func() {
		archive.Close()
		os.Remove(archivePath)
	}
	hasher := sha256.New()
	buffer := make([]byte, 32<<10)
	totalBytes := response.ContentLength
	if totalBytes < 0 {
		totalBytes = 0
	}
	var downloaded int64
	for {
		count, readErr := response.Body.Read(buffer)
		if count > 0 {
			downloaded += int64(count)
			if downloaded > maxUpgradeBytes {
				cleanup()
				return "", "", errors.New("upgrade archive exceeds 128 MiB")
			}
			if _, err := archive.Write(buffer[:count]); err != nil {
				cleanup()
				return "", "", err
			}
			_, _ = hasher.Write(buffer[:count])
			u.mu.Lock()
			u.status.DownloadedBytes = downloaded
			u.status.TotalBytes = totalBytes
			if totalBytes > 0 {
				u.status.Percent = int(downloaded * 100 / totalBytes)
				if u.status.Percent > 99 {
					u.status.Percent = 99
				}
			}
			u.status.UpdatedAt = time.Now().Unix()
			u.mu.Unlock()
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			cleanup()
			return "", "", readErr
		}
	}
	if err := archive.Sync(); err != nil {
		cleanup()
		return "", "", err
	}
	if err := archive.Close(); err != nil {
		os.Remove(archivePath)
		return "", "", err
	}
	return archivePath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func stageArchive(archivePath, binDir, component, goos string) ([]stagedFile, error) {
	if goos != "linux" && goos != "darwin" && goos != "windows" {
		return nil, fmt.Errorf("unsupported update platform %q", goos)
	}
	mainBinary := "bp-center"
	if component == "node" {
		mainBinary = "bp-node"
	}
	if goos == "windows" {
		mainBinary += ".exe"
	}
	allowed := map[string]bool{mainBinary: true}
	if goos == "linux" && component == "node" {
		allowed["bp-display"] = true
		allowed["bp-selkies"] = true
		allowed["install-node.sh"] = true
	}
	archive, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer archive.Close()
	compressed, err := gzip.NewReader(archive)
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	staged := make([]stagedFile, 0, len(allowed))
	seen := make(map[string]bool, len(allowed))
	cleanup := func() {
		for _, file := range staged {
			os.Remove(file.path)
		}
	}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			cleanup()
			return nil, err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			cleanup()
			return nil, fmt.Errorf("unsupported archive entry type for %q", header.Name)
		}
		if strings.ContainsAny(header.Name, `/\\`) || header.Name == ".." || !allowed[header.Name] {
			cleanup()
			return nil, fmt.Errorf("unsupported archive path %q", header.Name)
		}
		if header.Size < 0 || header.Size > maxUpgradeBytes {
			cleanup()
			return nil, fmt.Errorf("archive entry %q exceeds 128 MiB", header.Name)
		}
		if seen[header.Name] {
			cleanup()
			return nil, fmt.Errorf("duplicate archive entry %q", header.Name)
		}
		seen[header.Name] = true
		file, err := os.CreateTemp(binDir, ".bp-upgrade-"+header.Name+"-*.tmp")
		if err != nil {
			cleanup()
			return nil, err
		}
		stagedFile := stagedFile{name: header.Name, path: file.Name()}
		staged = append(staged, stagedFile)
		if goos != "windows" {
			if err := file.Chmod(0o755); err != nil {
				file.Close()
				cleanup()
				return nil, err
			}
		}
		if _, err := io.CopyN(file, reader, header.Size); err != nil {
			file.Close()
			cleanup()
			return nil, err
		}
		if err := file.Sync(); err != nil {
			file.Close()
			cleanup()
			return nil, err
		}
		if err := file.Close(); err != nil {
			cleanup()
			return nil, err
		}
		if header.Name != "install-node.sh" {
			binary, err := os.Open(stagedFile.path)
			if err != nil {
				cleanup()
				return nil, err
			}
			var signature [4]byte
			signatureLength := 4
			if goos == "windows" {
				signatureLength = 2
			}
			_, readErr := io.ReadFull(binary, signature[:signatureLength])
			closeErr := binary.Close()
			if readErr != nil {
				cleanup()
				return nil, readErr
			}
			if closeErr != nil {
				cleanup()
				return nil, closeErr
			}
			validSignature := false
			if goos == "linux" {
				validSignature = signature == [4]byte{0x7f, 'E', 'L', 'F'}
			}
			if goos == "darwin" {
				validSignature = signature == [4]byte{0xcf, 0xfa, 0xed, 0xfe} ||
					signature == [4]byte{0xfe, 0xed, 0xfa, 0xcf} || signature == [4]byte{0xca, 0xfe, 0xba, 0xbe}
			}
			if goos == "windows" {
				validSignature = signature[0] == 'M' && signature[1] == 'Z'
			}
			if !validSignature {
				format := map[string]string{"linux": "an ELF", "darwin": "a Mach-O", "windows": "a PE"}[goos]
				cleanup()
				return nil, fmt.Errorf("archive entry %q is not %s binary", header.Name, format)
			}
		}
	}
	remaining, err := io.CopyN(io.Discard, compressed, maxUpgradeBytes+1)
	if err != nil && err != io.EOF {
		cleanup()
		return nil, err
	}
	if remaining > maxUpgradeBytes {
		cleanup()
		return nil, errors.New("archive trailing data exceeds 128 MiB")
	}
	if !seen[mainBinary] {
		cleanup()
		return nil, fmt.Errorf("archive is missing %s", mainBinary)
	}
	return staged, nil
}

func installFiles(binDir string, staged []stagedFile) error {
	sort.Slice(staged, func(a, b int) bool { return staged[a].name < staged[b].name })
	installed := make([]installedFile, 0, len(staged))
	rollback := func(cause error) error {
		for index := len(installed) - 1; index >= 0; index-- {
			file := installed[index]
			target := filepath.Join(binDir, file.name)
			if file.installed {
				if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
					cause = errors.Join(cause, err)
				}
			}
			if file.backedUp {
				if err := os.Rename(file.backupPath, target); err != nil {
					cause = errors.Join(cause, err)
				}
			}
		}
		return cause
	}
	for _, file := range staged {
		target := filepath.Join(binDir, file.name)
		transaction := installedFile{name: file.name}
		backup := filepath.Join(binDir, ".bp-backup-"+file.name+".tmp")
		_, backupErr := os.Lstat(backup)
		if backupErr == nil {
			return rollback(fmt.Errorf("backup file already exists: %s", backup))
		}
		if backupErr != nil && !errors.Is(backupErr, os.ErrNotExist) {
			return rollback(backupErr)
		}
		info, err := os.Lstat(target)
		if err == nil {
			if info.IsDir() {
				return rollback(fmt.Errorf("upgrade target is a directory: %s", target))
			}
			if err := os.Rename(target, backup); err != nil {
				return rollback(err)
			}
			transaction.backupPath = backup
			transaction.backedUp = true
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return rollback(err)
		}
		installed = append(installed, transaction)
		if err := os.Rename(file.path, target); err != nil {
			return rollback(err)
		}
		installed[len(installed)-1].installed = true
	}
	for _, file := range installed {
		if file.backedUp {
			os.Remove(file.backupPath)
		}
	}
	return nil
}

func validateRequest(req UpgradeRequest) error {
	parsedURL, err := url.Parse(req.URL)
	if err != nil || !parsedURL.IsAbs() || parsedURL.Host == "" || parsedURL.Opaque != "" ||
		parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return errors.New("URL must be an absolute HTTP or HTTPS URL")
	}
	if req.ProxyURL != "" {
		proxyURL, err := url.Parse(req.ProxyURL)
		if err != nil || !proxyURL.IsAbs() || proxyURL.Host == "" || proxyURL.Opaque != "" ||
			proxyURL.Scheme != "http" && proxyURL.Scheme != "https" && proxyURL.Scheme != "socks5" && proxyURL.Scheme != "socks5h" {
			return errors.New("invalid proxy URL")
		}
	}
	if req.SHA256 != "" {
		_, err := hex.DecodeString(req.SHA256)
		if len(req.SHA256) != sha256.Size*2 || err != nil {
			return errors.New("SHA-256 must be 64 hexadecimal characters")
		}
	}
	return nil
}

func (u *Updater) setStage(stage string) {
	u.mu.Lock()
	u.status.Stage = stage
	u.status.UpdatedAt = time.Now().Unix()
	u.mu.Unlock()
}

func (u *Updater) finish(err error) {
	u.mu.Lock()
	u.status.Active = false
	u.running = false
	u.status.Stage = "failed"
	if err != nil {
		u.status.Error = err.Error()
	}
	u.status.UpdatedAt = time.Now().Unix()
	u.mu.Unlock()
}

func upgradeTransport(proxyAddress string) *http.Transport {
	transport := &http.Transport{}
	if proxyAddress == "" {
		return transport
	}
	proxyURL, _ := url.Parse(proxyAddress)
	if proxyURL.Scheme == "http" || proxyURL.Scheme == "https" {
		transport.Proxy = http.ProxyURL(proxyURL)
		return transport
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialSOCKS5(ctx, proxyURL, network, address)
	}
	return transport
}

func dialSOCKS5(ctx context.Context, proxyURL *url.URL, network, address string) (net.Conn, error) {
	proxyAddress := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyAddress = net.JoinHostPort(proxyURL.Hostname(), "1080")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, proxyAddress)
	if err != nil {
		return nil, err
	}
	keepOpen := false
	defer func() {
		if !keepOpen {
			conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	methods := []byte{0}
	if proxyURL.User != nil {
		methods = []byte{0, 2}
	}
	if _, err := conn.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return nil, err
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return nil, err
	}
	if response[0] != 5 || response[1] == 0xff {
		return nil, errors.New("SOCKS5 proxy rejected authentication methods")
	}
	if response[1] != 0 && response[1] != 2 {
		return nil, errors.New("SOCKS5 proxy selected an unsupported authentication method")
	}
	if response[1] == 2 {
		password, _ := proxyURL.User.Password()
		username := proxyURL.User.Username()
		if len(username) > 255 || len(password) > 255 {
			return nil, errors.New("SOCKS5 credentials are too long")
		}
		credentials := append([]byte{1, byte(len(username))}, []byte(username)...)
		credentials = append(credentials, byte(len(password)))
		credentials = append(credentials, []byte(password)...)
		if _, err := conn.Write(credentials); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			return nil, err
		}
		if response[0] != 1 || response[1] != 0 {
			return nil, errors.New("SOCKS5 proxy authentication failed")
		}
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	request := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() != nil {
		request = append(request, 1)
		request = append(request, ip.To4()...)
	}
	if ip != nil && ip.To4() == nil {
		request = append(request, 4)
		request = append(request, ip.To16()...)
	}
	if ip == nil {
		if len(host) > 255 {
			return nil, errors.New("SOCKS5 target host is too long")
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, []byte(host)...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 5 || header[1] != 0 {
		return nil, errors.New("SOCKS5 proxy could not connect to target")
	}
	addressLength := 0
	switch header[3] {
	case 1:
		addressLength = 4
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return nil, err
		}
		addressLength = int(length[0])
	case 4:
		addressLength = 16
	default:
		return nil, errors.New("SOCKS5 proxy returned an invalid address type")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addressLength+2)); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	keepOpen = true
	return conn, nil
}
