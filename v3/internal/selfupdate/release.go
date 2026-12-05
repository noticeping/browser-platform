package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type ReleaseAsset struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
}

type ReleaseInfo struct {
	Repo         string                  `json:"repo"`
	Tag          string                  `json:"tag"`
	Version      string                  `json:"version"`
	PublishedAt  string                  `json:"published_at,omitempty"`
	ReleaseURL   string                  `json:"release_url,omitempty"`
	Notes        string                  `json:"notes,omitempty"`
	CheckedAt    int64                   `json:"checked_at"`
	Assets       map[string]ReleaseAsset `json:"assets,omitempty"`
	PackageSizes *PackageSizes           `json:"package_sizes,omitempty"`
	Error        string                  `json:"error,omitempty"`
}

type Checker struct {
	repo       string
	apiBaseURL string
	ttl        time.Duration
	client     *http.Client
	mu         sync.Mutex
	cached     ReleaseInfo
}

type githubRelease struct {
	TagName     string               `json:"tag_name"`
	PublishedAt string               `json:"published_at"`
	HTMLURL     string               `json:"html_url"`
	Body        string               `json:"body"`
	Draft       bool                 `json:"draft"`
	Assets      []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

func NewChecker(repo, apiBaseURL string, ttl time.Duration) *Checker {
	if repo == "" {
		repo = os.Getenv("BP_RELEASE_REPO")
	}
	if repo == "" {
		repo = "noticeping/browser-platform"
	}
	if apiBaseURL == "" {
		apiBaseURL = "https://api.github.com"
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &Checker{repo: repo, apiBaseURL: strings.TrimRight(apiBaseURL, "/"), ttl: ttl, client: &http.Client{Timeout: 30 * time.Second}}
}

func (c *Checker) Cached() ReleaseInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneReleaseInfo(c.cached)
}

func (c *Checker) CachedRelease() ReleaseInfo {
	return c.Cached()
}

func (c *Checker) Check(ctx context.Context, force bool) ReleaseInfo {
	if !force {
		cached := c.Cached()
		if cached.Error == "" && cached.CheckedAt > 0 && time.Since(time.Unix(cached.CheckedAt, 0)) < c.ttl {
			return cached
		}
	}

	info := ReleaseInfo{Repo: c.repo, CheckedAt: time.Now().Unix(), Assets: make(map[string]ReleaseAsset)}
	release, statusCode, err := c.fetchRelease(ctx, "/repos/"+c.repo+"/releases/latest")
	if err != nil && statusCode == http.StatusNotFound {
		releases, listErr := c.fetchReleases(ctx, "/repos/"+c.repo+"/releases?per_page=5")
		if listErr != nil {
			info.Error = listErr.Error()
			return info
		}
		for _, candidate := range releases {
			if !candidate.Draft {
				release = candidate
				err = nil
				break
			}
		}
		if err == nil && release.TagName == "" {
			err = errors.New("no published release found")
		}
	}
	if err != nil {
		info.Error = err.Error()
		return info
	}

	info.Tag = release.TagName
	info.Version = strings.TrimPrefix(strings.TrimPrefix(release.TagName, "v"), "V")
	info.PublishedAt = release.PublishedAt
	info.ReleaseURL = release.HTMLURL
	info.Notes = trimReleaseNotes(release.Body)
	for _, asset := range release.Assets {
		if !strings.HasPrefix(asset.Name, "bp-center-") && !strings.HasPrefix(asset.Name, "bp-node-") {
			continue
		}
		if !strings.HasSuffix(asset.Name, ".tar.gz") {
			continue
		}
		hash := strings.TrimPrefix(asset.Digest, "sha256:")
		info.Assets[asset.Name] = ReleaseAsset{Name: asset.Name, URL: asset.BrowserDownloadURL, SHA256: hash, SizeBytes: asset.Size}
	}
	if err := c.applySHA256Sums(ctx, release.Assets, info.Assets); err != nil {
		info.Error = err.Error()
		return info
	}
	c.applyPackageSizes(ctx, release.Assets, &info)
	c.mu.Lock()
	c.cached = cloneReleaseInfo(info)
	c.mu.Unlock()
	return info
}

func AssetFor(info ReleaseInfo, component, goos, goarch string) (ReleaseAsset, bool) {
	asset, ok := info.Assets[fmt.Sprintf("bp-%s-%s-%s.tar.gz", component, goos, goarch)]
	return asset, ok
}

func (c *Checker) fetchRelease(ctx context.Context, path string) (githubRelease, int, error) {
	response, err := c.get(ctx, c.apiBaseURL+path)
	if err != nil {
		return githubRelease{}, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return githubRelease{}, response.StatusCode, fmt.Errorf("GitHub release request returned HTTP %d", response.StatusCode)
	}
	var release githubRelease
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&release); err != nil {
		return githubRelease{}, response.StatusCode, err
	}
	return release, response.StatusCode, nil
}

func (c *Checker) fetchReleases(ctx context.Context, path string) ([]githubRelease, error) {
	response, err := c.get(ctx, c.apiBaseURL+path)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub releases request returned HTTP %d", response.StatusCode)
	}
	var releases []githubRelease
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, err
	}
	for _, release := range releases {
		if !release.Draft {
			return []githubRelease{release}, nil
		}
	}
	return nil, errors.New("no published release found")
}

func (c *Checker) applySHA256Sums(ctx context.Context, releaseAssets []githubReleaseAsset, assets map[string]ReleaseAsset) error {
	for _, asset := range releaseAssets {
		if asset.Name != "SHA256SUMS.txt" {
			continue
		}
		response, err := c.get(ctx, asset.BrowserDownloadURL)
		if err != nil {
			return err
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return fmt.Errorf("SHA256SUMS download returned HTTP %d", response.StatusCode)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
		closeErr := response.Body.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 || len(fields[0]) != 64 {
				continue
			}
			validHash := true
			for _, character := range fields[0] {
				if (character < '0' || character > '9') && (character < 'a' || character > 'f') && (character < 'A' || character > 'F') {
					validHash = false
					break
				}
			}
			if validHash {
				name := strings.TrimPrefix(fields[1], "*")
				asset, ok := assets[name]
				if ok {
					asset.SHA256 = strings.ToLower(fields[0])
					assets[name] = asset
				}
			}
		}
		return nil
	}
	return nil
}

func (c *Checker) applyPackageSizes(ctx context.Context, releaseAssets []githubReleaseAsset, info *ReleaseInfo) {
	for _, asset := range releaseAssets {
		if asset.Name != "release-sizes.json" {
			continue
		}
		response, err := c.get(ctx, asset.BrowserDownloadURL)
		if err != nil {
			return
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return
		}
		var parsed PackageSizes
		if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&parsed); err != nil {
			return
		}
		info.PackageSizes = &parsed
		return
	}
}

func (c *Checker) get(ctx context.Context, target string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	if token := os.Getenv("BP_GITHUB_TOKEN"); token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return c.client.Do(request)
}

func trimReleaseNotes(raw string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n"))
	const maxBytes = 16 << 10
	if len(clean) <= maxBytes {
		return clean
	}
	return strings.TrimSpace(clean[:maxBytes]) + "\n..."
}

func cloneReleaseInfo(info ReleaseInfo) ReleaseInfo {
	if info.Assets != nil {
		assets := make(map[string]ReleaseAsset, len(info.Assets))
		for name, asset := range info.Assets {
			assets[name] = asset
		}
		info.Assets = assets
	}
	if info.PackageSizes != nil {
		copied := clonePackageSizes(*info.PackageSizes)
		info.PackageSizes = &copied
	}
	return info
}
