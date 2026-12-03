package engines

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type UpstreamRelease struct {
	Engine      string `json:"engine"`
	Upstream    string `json:"upstream"`
	Version     string `json:"version"`
	Tag         string `json:"tag"`
	GOOS        string `json:"goos"`
	GOARCH      string `json:"goarch"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256,omitempty"`
	SizeBytes   int64  `json:"size_bytes"`
	PublishedAt string `json:"published_at,omitempty"`
	ReleaseURL  string `json:"release_url,omitempty"`
	CheckedAt   int64  `json:"checked_at"`
	Error       string `json:"error,omitempty"`
}

type upstreamCacheEntry struct {
	releases  map[string]UpstreamRelease
	expiresAt time.Time
}

type UpstreamChecker struct {
	apiBaseURL string
	ttl        time.Duration
	client     *http.Client
	mu         sync.Mutex
	cache      map[string]upstreamCacheEntry
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Draft       bool          `json:"draft"`
	PublishedAt string        `json:"published_at"`
	HTMLURL     string        `json:"html_url"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
	Size               int64  `json:"size"`
}

func NewUpstreamChecker(apiBaseURL string, ttl time.Duration) *UpstreamChecker {
	if apiBaseURL == "" {
		apiBaseURL = "https://api.github.com"
	}
	apiBaseURL = strings.TrimRight(apiBaseURL, "/")
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &UpstreamChecker{
		apiBaseURL: apiBaseURL,
		ttl:        ttl,
		client:     &http.Client{Timeout: 15 * time.Second},
		cache:      make(map[string]upstreamCacheEntry),
	}
}

func (c *UpstreamChecker) Cached(goos, goarch string) map[string]UpstreamRelease {
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cached, found := c.cache[goos+"/"+goarch]
	if !found || !time.Now().Before(cached.expiresAt) {
		return nil
	}
	return cloneUpstreamReleases(cached.releases)
}

func (c *UpstreamChecker) Check(ctx context.Context, goos, goarch string, force bool) map[string]UpstreamRelease {
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	platform := goos + "/" + goarch
	if !force {
		c.mu.Lock()
		cached, found := c.cache[platform]
		if found && time.Now().Before(cached.expiresAt) {
			result := cloneUpstreamReleases(cached.releases)
			c.mu.Unlock()
			return result
		}
		c.mu.Unlock()
	}

	checkedAt := time.Now().Unix()
	results := make(chan UpstreamRelease, 2)
	go func() {
		results <- c.checkRelease(ctx, "chromix", "xiaozhou26/Chromix", goos, goarch, checkedAt, func(name string) bool {
			if goos == "linux" && goarch == "amd64" {
				return name == "chromix-linux-x64.zip"
			}
			if goos == "linux" && goarch == "arm64" {
				return name == "chromix-linux-arm64.zip"
			}
			if goos == "darwin" && goarch == "arm64" {
				return name == "chromix-mac-arm64.zip"
			}
			if goos == "darwin" && goarch == "amd64" {
				return name == "chromix-mac-x64.zip"
			}
			if goos == "windows" && goarch == "amd64" {
				return name == "chromix-win-x64.zip"
			}
			if goos == "windows" && goarch == "arm64" {
				return name == "chromix-win-arm64.zip"
			}
			return false
		})
	}()
	go func() {
		results <- c.checkRelease(ctx, "camoufox", "daijro/camoufox", goos, goarch, checkedAt, func(name string) bool {
			if goos == "linux" && goarch == "amd64" {
				return strings.HasSuffix(name, "-lin.x86_64.zip")
			}
			if goos == "linux" && goarch == "arm64" {
				return strings.HasSuffix(name, "-lin.arm64.zip")
			}
			if goos == "darwin" && goarch == "arm64" {
				return strings.HasSuffix(name, "-mac.arm64.zip")
			}
			if goos == "darwin" && goarch == "amd64" {
				return strings.HasSuffix(name, "-mac.x86_64.zip")
			}
			if goos == "windows" && goarch == "amd64" {
				return strings.HasSuffix(name, "-win.x86_64.zip")
			}
			return false
		})
	}()

	first := <-results
	second := <-results
	releases := map[string]UpstreamRelease{first.Engine: first, second.Engine: second}
	if first.Error == "" && second.Error == "" {
		c.mu.Lock()
		c.cache[platform] = upstreamCacheEntry{releases: cloneUpstreamReleases(releases), expiresAt: time.Now().Add(c.ttl)}
		c.mu.Unlock()
	}
	return releases
}

func (c *UpstreamChecker) checkRelease(ctx context.Context, engine, upstream, goos, goarch string, checkedAt int64, matches func(string) bool) UpstreamRelease {
	result := UpstreamRelease{Engine: engine, Upstream: upstream, GOOS: goos, GOARCH: goarch, CheckedAt: checkedAt}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiBaseURL+"/repos/"+upstream+"/releases?per_page=5", nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "browser-platform/v3")
	if token := os.Getenv("BP_GITHUB_TOKEN"); token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := c.client.Do(request)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		result.Error = fmt.Sprintf("GitHub API returned %s", response.Status)
		return result
	}
	var releases []githubRelease
	if err := json.NewDecoder(response.Body).Decode(&releases); err != nil {
		result.Error = err.Error()
		return result
	}
	for _, release := range releases {
		if release.Draft {
			continue
		}
		for _, asset := range release.Assets {
			if !matches(asset.Name) {
				continue
			}
			result.Version = strings.TrimPrefix(release.TagName, "v")
			result.Tag = release.TagName
			result.URL = asset.BrowserDownloadURL
			digest := strings.ToLower(asset.Digest)
			if strings.HasPrefix(digest, "sha256:") {
				result.SHA256 = strings.TrimPrefix(digest, "sha256:")
			}
			result.SizeBytes = asset.Size
			result.PublishedAt = release.PublishedAt
			result.ReleaseURL = release.HTMLURL
			return result
		}
	}
	result.Error = "no release asset matches " + goos + "/" + goarch
	return result
}

func cloneUpstreamReleases(releases map[string]UpstreamRelease) map[string]UpstreamRelease {
	clone := make(map[string]UpstreamRelease, len(releases))
	for engine, release := range releases {
		clone[engine] = release
	}
	return clone
}
