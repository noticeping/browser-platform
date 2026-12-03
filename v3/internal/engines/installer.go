package engines

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"browser-platform/v3/internal/osutil"
)

var ErrInstallInProgress = errors.New("engine install already in progress")

type InstallRequest struct {
	Engine     string `json:"engine"`
	Version    string `json:"version,omitempty"`
	GOOS       string `json:"goos,omitempty"`
	GOARCH     string `json:"goarch,omitempty"`
	URL        string `json:"url,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	ProxyURL   string `json:"proxy_url,omitempty"`
	InstallDir string `json:"install_dir,omitempty"`
}

type InstallProgress struct {
	Engine            string `json:"engine"`
	Version           string `json:"version"`
	GOOS              string `json:"goos"`
	GOARCH            string `json:"goarch"`
	URL               string `json:"url"`
	InstallDir        string `json:"install_dir"`
	Stage             string `json:"stage"`
	Active            bool   `json:"active"`
	DownloadedBytes   int64  `json:"downloaded_bytes"`
	TotalBytes        int64  `json:"total_bytes"`
	SpeedBPS          int64  `json:"speed_bps"`
	ExtractedFiles    int    `json:"extracted_files"`
	TotalFiles        int    `json:"total_files"`
	ExtractedBytes    int64  `json:"extracted_bytes"`
	UncompressedBytes int64  `json:"uncompressed_bytes"`
	Percent           int    `json:"percent"`
	SHA256Verified    bool   `json:"sha256_verified"`
	Error             string `json:"error,omitempty"`
	StartedAt         int64  `json:"started_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

type Installer struct {
	mu         sync.Mutex
	engineRoot string
	registerFn func(ctx context.Context, req InstallRequest, installDir string) error
	jobs       map[string]*installJob
	closed     bool
	wg         sync.WaitGroup
}

type installJob struct {
	progress   InstallProgress
	request    InstallRequest
	hash       string
	actualHash string
	approx     int64
	cancel     context.CancelFunc
	done       chan struct{}
	running    bool
}

func NewInstaller(engineRoot string, registerFn func(ctx context.Context, req InstallRequest, installDir string) error) *Installer {
	return &Installer{engineRoot: engineRoot, registerFn: registerFn, jobs: make(map[string]*installJob)}
}

func (i *Installer) Start(req InstallRequest) (InstallProgress, error) {
	if req.Engine != "chromix" && req.Engine != "camoufox" {
		return InstallProgress{}, errors.New("unsupported engine")
	}
	if req.GOOS == "" {
		req.GOOS = runtime.GOOS
	}
	if req.GOARCH == "" {
		req.GOARCH = runtime.GOARCH
	}
	var expectedHash string
	var approximateBytes int64
	if req.URL == "" {
		entry, found := LookupCatalog(req.Engine, req.GOOS, req.GOARCH)
		if !found {
			return InstallProgress{}, errors.New("no catalog package for platform")
		}
		req.URL = entry.URL
		req.Version = entry.Version
		req.SHA256 = entry.SHA256
		expectedHash = entry.SHA256
		approximateBytes = entry.ApproxBytes
	}
	parsedURL, err := url.Parse(req.URL)
	if err != nil || !parsedURL.IsAbs() || parsedURL.Host == "" || parsedURL.Opaque != "" || parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return InstallProgress{}, errors.New("URL must be an absolute HTTP or HTTPS URL")
	}
	if expectedHash == "" {
		expectedHash = req.SHA256
		if expectedHash != "" {
			decoded, decodeErr := hex.DecodeString(expectedHash)
			if len(expectedHash) != sha256.Size*2 || decodeErr != nil || len(decoded) != sha256.Size {
				return InstallProgress{}, errors.New("SHA-256 must be 64 hexadecimal characters")
			}
		}
		if req.Version == "" {
			req.Version = "custom"
		}
	}
	if req.ProxyURL != "" {
		proxyURL, parseErr := url.Parse(req.ProxyURL)
		if parseErr != nil || !proxyURL.IsAbs() || proxyURL.Host == "" || proxyURL.Opaque != "" ||
			proxyURL.Scheme != "http" && proxyURL.Scheme != "https" && proxyURL.Scheme != "socks5" && proxyURL.Scheme != "socks5h" {
			return InstallProgress{}, errors.New("invalid proxy URL")
		}
	}
	if req.InstallDir == "" {
		req.InstallDir = filepath.Join(i.engineRoot, req.Engine)
	}
	req.InstallDir = filepath.Clean(req.InstallDir)
	now := time.Now().Unix()
	ctx, cancel := context.WithCancel(context.Background())
	job := &installJob{
		request: req, hash: expectedHash, approx: approximateBytes, cancel: cancel, done: make(chan struct{}), running: true,
		progress: InstallProgress{Engine: req.Engine, Version: req.Version, GOOS: req.GOOS, GOARCH: req.GOARCH,
			URL: req.URL, InstallDir: req.InstallDir, Stage: "downloading", Active: true, StartedAt: now, UpdatedAt: now},
	}
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		cancel()
		return InstallProgress{}, errors.New("engine installer is closed")
	}
	if current := i.jobs[req.Engine]; current != nil && current.running {
		i.mu.Unlock()
		cancel()
		return InstallProgress{}, ErrInstallInProgress
	}
	i.jobs[req.Engine] = job
	i.wg.Add(1)
	i.mu.Unlock()
	go func() {
		defer i.wg.Done()
		err := i.install(ctx, job)
		i.mu.Lock()
		job.progress.Active = false
		job.progress.UpdatedAt = time.Now().Unix()
		if ctx.Err() != nil {
			job.progress.Stage = "cancelled"
			job.progress.Error = ""
		}
		if ctx.Err() == nil && err != nil {
			job.progress.Stage = "failed"
			job.progress.Error = err.Error()
		}
		if ctx.Err() == nil && err == nil {
			job.progress.Stage = "done"
			job.progress.Percent = 100
		}
		job.running = false
		job.cancel = nil
		close(job.done)
		i.mu.Unlock()
	}()
	i.mu.Lock()
	progress := job.progress
	i.mu.Unlock()
	return progress, nil
}

func (i *Installer) Cancel(engine string) (InstallProgress, bool) {
	i.mu.Lock()
	job := i.jobs[engine]
	if job == nil || !job.running {
		i.mu.Unlock()
		return InstallProgress{}, false
	}
	job.cancel()
	job.progress.Stage = "cancelled"
	job.progress.Active = false
	job.progress.Error = ""
	job.progress.UpdatedAt = time.Now().Unix()
	done := job.done
	i.mu.Unlock()
	<-done
	i.mu.Lock()
	progress := job.progress
	i.mu.Unlock()
	return progress, true
}

func (i *Installer) Status() map[string]InstallProgress {
	i.mu.Lock()
	defer i.mu.Unlock()
	status := make(map[string]InstallProgress, len(i.jobs))
	for engine, job := range i.jobs {
		status[engine] = job.progress
	}
	return status
}

func (i *Installer) Close() {
	i.mu.Lock()
	i.closed = true
	for _, job := range i.jobs {
		if job.running {
			job.cancel()
		}
	}
	i.mu.Unlock()
	i.wg.Wait()
}

func (i *Installer) install(ctx context.Context, job *installJob) error {
	installDir := job.request.InstallDir
	parent := filepath.Dir(installDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmpDir := filepath.Join(parent, fmt.Sprintf(".tmp-install-%s-%d", job.request.Engine, time.Now().UnixNano()))
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	archivePath := filepath.Join(tmpDir, "archive.zip")
	if err := i.download(ctx, job, archivePath); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	i.setStage(job, "verifying")
	if job.hash != "" {
		if !strings.EqualFold(job.actualHash, job.hash) {
			return errors.New("downloaded archive SHA-256 does not match")
		}
		i.mu.Lock()
		job.progress.SHA256Verified = true
		job.progress.UpdatedAt = time.Now().Unix()
		i.mu.Unlock()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	extractDir := filepath.Join(tmpDir, "extracted")
	if err := os.Mkdir(extractDir, 0o700); err != nil {
		return err
	}
	i.setStage(job, "extracting")
	if err := extractArchive(ctx, archivePath, extractDir, job.request.Engine, i, job); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	backupDir, err := replaceInstall(extractDir, installDir, job.request.Engine)
	if err != nil {
		return err
	}
	if backupDir != "" {
		if err := os.RemoveAll(backupDir); err != nil {
			return err
		}
	}
	i.setStage(job, "registering")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := i.registerFn(ctx, job.request, installDir); err != nil {
		return err
	}
	return nil
}

func (i *Installer) download(ctx context.Context, job *installJob, archivePath string) error {
	transport := &http.Transport{}
	if job.request.ProxyURL != "" {
		proxyURL, _ := url.Parse(job.request.ProxyURL)
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, job.request.URL, nil)
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned HTTP %d", response.StatusCode)
	}
	totalBytes := response.ContentLength
	if totalBytes < 0 {
		totalBytes = job.approx
	}
	stats := osutil.HostStats(filepath.Dir(job.request.InstallDir))
	if stats.DiskTotalMiB > 0 && totalBytes > 0 {
		freeBytes := uint64(0)
		if stats.DiskUsedMiB < stats.DiskTotalMiB {
			freeBytes = (stats.DiskTotalMiB - stats.DiskUsedMiB) << 20
		}
		margin := uint64(64 << 20)
		if uint64(totalBytes) > (^uint64(0)-margin)/2 {
			return errors.New("insufficient disk space for engine installation")
		}
		requiredBytes := uint64(totalBytes)*2 + margin
		if freeBytes < requiredBytes {
			return errors.New("insufficient disk space for engine installation")
		}
	}
	file, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	archiveWriter := io.MultiWriter(file, hasher)
	lastUpdate := time.Now()
	started := lastUpdate
	var downloaded int64
	buffer := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			file.Close()
			return ctx.Err()
		}
		read, readErr := response.Body.Read(buffer)
		if read > 0 {
			if _, err := archiveWriter.Write(buffer[:read]); err != nil {
				file.Close()
				return err
			}
			downloaded += int64(read)
			now := time.Now()
			if now.Sub(lastUpdate) >= 150*time.Millisecond {
				percent := 0
				if totalBytes > 0 {
					percent = int(downloaded * 100 / totalBytes)
				}
				if percent > 100 {
					percent = 100
				}
				elapsed := now.Sub(started).Seconds()
				if elapsed == 0 {
					elapsed = 0.001
				}
				i.mu.Lock()
				job.progress.DownloadedBytes = downloaded
				job.progress.TotalBytes = totalBytes
				job.progress.SpeedBPS = int64(float64(downloaded) / elapsed)
				job.progress.Percent = percent
				job.progress.UpdatedAt = now.Unix()
				i.mu.Unlock()
				lastUpdate = now
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			file.Close()
			return readErr
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	percent := 100
	if totalBytes > 0 && downloaded < totalBytes {
		percent = int(downloaded * 100 / totalBytes)
	}
	elapsed := time.Since(started).Seconds()
	if elapsed == 0 {
		elapsed = 0.001
	}
	i.mu.Lock()
	job.progress.DownloadedBytes = downloaded
	job.progress.TotalBytes = totalBytes
	job.progress.SpeedBPS = int64(float64(downloaded) / elapsed)
	job.progress.Percent = percent
	job.progress.UpdatedAt = time.Now().Unix()
	i.mu.Unlock()
	job.actualHash = hex.EncodeToString(hasher.Sum(nil))
	return nil
}

func (i *Installer) setStage(job *installJob, stage string) {
	i.mu.Lock()
	if job.running && job.progress.Stage != "cancelled" {
		job.progress.Stage = stage
		job.progress.UpdatedAt = time.Now().Unix()
	}
	i.mu.Unlock()
}

func extractArchive(ctx context.Context, archivePath, extractDir, engine string, installer *Installer, job *installJob) error {
	goos := job.request.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer archive.Close()
	prefix, totalFiles, uncompressedBytes := archiveTopLevelPrefix(archive.File)
	installer.mu.Lock()
	job.progress.TotalFiles = totalFiles
	job.progress.UncompressedBytes = uncompressedBytes
	job.progress.Percent = 0
	job.progress.UpdatedAt = time.Now().Unix()
	installer.mu.Unlock()
	root, err := filepath.Abs(extractDir)
	if err != nil {
		return err
	}
	for _, file := range archive.File {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name, err := safeArchiveName(file.Name)
		if err != nil {
			return err
		}
		if prefix != "" {
			name = strings.TrimPrefix(name, prefix+"/")
			if name == prefix {
				continue
			}
		}
		if name == "" {
			continue
		}
		destination := filepath.Join(root, filepath.FromSlash(name))
		if err := ensureWithin(root, destination); err != nil {
			return err
		}
		if file.Mode().IsDir() || strings.HasSuffix(file.Name, "/") {
			if err := os.MkdirAll(destination, 0o755); err != nil {
				return err
			}
			continue
		}
		if file.Mode()&os.ModeSymlink != 0 {
			reader, err := file.Open()
			if err != nil {
				return err
			}
			targetBytes, err := io.ReadAll(io.LimitReader(reader, 1<<20))
			reader.Close()
			if err != nil {
				return err
			}
			if len(targetBytes) == 1<<20 {
				return errors.New("zip symbolic link target is too long")
			}
			target, err := safeSymlinkTarget(string(targetBytes))
			if err != nil {
				return err
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(destination), filepath.FromSlash(target)))
			if err := ensureWithin(root, resolved); err != nil {
				return errors.New("zip symbolic link escapes extraction directory")
			}
			if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(filepath.FromSlash(target), destination); err != nil {
				return err
			}
			installer.recordExtracted(job, int64(len(targetBytes)))
			continue
		}
		if !file.Mode().IsRegular() {
			return errors.New("zip contains an unsupported file type")
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
			return err
		}
		perm := file.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		if goos == "windows" || runtime.GOOS == "windows" {
			perm |= 0o200
		}
		output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return err
		}
		input, err := file.Open()
		if err != nil {
			output.Close()
			return err
		}
		written, copyErr := copyContext(ctx, output, input)
		input.Close()
		if copyErr != nil {
			output.Close()
			return copyErr
		}
		if err := output.Close(); err != nil {
			return err
		}
		installer.recordExtracted(job, written)
	}
	entryPath := filepath.Join(root, filepath.FromSlash(EntryBinaryRelForOS(engine, goos)))
	entryInfo, err := os.Stat(entryPath)
	if err != nil || !entryInfo.Mode().IsRegular() {
		return errors.New("engine archive is missing its entry binary")
	}
	if goos == "windows" {
		return nil
	}
	if entryInfo.Mode().Perm()&0o111 == 0 {
		if err := os.Chmod(entryPath, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) recordExtracted(job *installJob, size int64) {
	i.mu.Lock()
	job.progress.ExtractedFiles++
	job.progress.ExtractedBytes += size
	if job.progress.UncompressedBytes > 0 {
		job.progress.Percent = int(job.progress.ExtractedBytes * 100 / job.progress.UncompressedBytes)
		if job.progress.Percent > 100 {
			job.progress.Percent = 100
		}
	}
	job.progress.UpdatedAt = time.Now().Unix()
	i.mu.Unlock()
}

func archiveTopLevelPrefix(files []*zip.File) (string, int, int64) {
	if len(files) == 0 {
		return "", 0, 0
	}
	prefix := ""
	commonRoot := true
	totalFiles := 0
	var uncompressedBytes int64
	for index, file := range files {
		isDirectory := file.Mode().IsDir() || strings.HasSuffix(file.Name, "/")
		if !isDirectory {
			totalFiles++
			uncompressedBytes += int64(file.UncompressedSize64)
		}
		name := strings.TrimSuffix(file.Name, "/")
		name = strings.ReplaceAll(name, "\\", "/")
		first, _, nested := strings.Cut(name, "/")
		if !nested && !isDirectory {
			commonRoot = false
			continue
		}
		if first == "" {
			commonRoot = false
			continue
		}
		if index == 0 {
			prefix = first
			continue
		}
		if first != prefix {
			commonRoot = false
		}
	}
	if !commonRoot || strings.HasSuffix(strings.ToLower(prefix), ".app") {
		prefix = ""
	}
	return prefix, totalFiles, uncompressedBytes
}

func safeArchiveName(name string) (string, error) {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return "", errors.New("zip contains an absolute or empty path")
	}
	name = strings.ReplaceAll(name, "\\", "/")
	if path.IsAbs(name) || filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return "", errors.New("zip contains an absolute path")
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", errors.New("zip path traversal detected")
		}
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("zip path traversal detected")
	}
	first, _, _ := strings.Cut(clean, "/")
	if strings.Contains(first, ":") {
		return "", errors.New("zip contains a volume path")
	}
	return clean, nil
}

func safeSymlinkTarget(target string) (string, error) {
	if target == "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\") {
		return "", errors.New("zip contains an absolute symbolic link")
	}
	target = strings.ReplaceAll(target, "\\", "/")
	if path.IsAbs(target) || filepath.IsAbs(target) || filepath.VolumeName(target) != "" {
		return "", errors.New("zip contains an absolute symbolic link")
	}
	first, _, _ := strings.Cut(target, "/")
	if strings.Contains(first, ":") {
		return "", errors.New("zip contains a volume symbolic link")
	}
	return target, nil
}

func ensureWithin(root, candidate string) error {
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("path escapes extraction directory")
	}
	return nil
}

func copyContext(ctx context.Context, destination io.Writer, source io.Reader) (int64, error) {
	buffer := make([]byte, 64<<10)
	var written int64
	for {
		if ctx.Err() != nil {
			return written, ctx.Err()
		}
		read, readErr := source.Read(buffer)
		if read > 0 {
			count, err := destination.Write(buffer[:read])
			written += int64(count)
			if err != nil {
				return written, err
			}
			if count != read {
				return written, io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return written, nil
		}
		if readErr != nil {
			return written, readErr
		}
	}
}

func replaceInstall(extractDir, installDir, engine string) (string, error) {
	backupDir := filepath.Join(filepath.Dir(installDir), fmt.Sprintf(".tmp-install-%s-backup-%d", engine, time.Now().UnixNano()))
	_, err := os.Lstat(installDir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(extractDir, installDir); err != nil {
			return "", err
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := os.Rename(installDir, backupDir); err != nil {
		return "", err
	}
	if err := os.Rename(extractDir, installDir); err != nil {
		if restoreErr := os.Rename(backupDir, installDir); restoreErr != nil {
			return "", fmt.Errorf("replace install directory failed: %v, restore backup failed: %w", err, restoreErr)
		}
		return "", err
	}
	return backupDir, nil
}
