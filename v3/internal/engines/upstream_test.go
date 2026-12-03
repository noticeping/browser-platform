package engines

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUpstreamCheckerMatchesGitHubReleases(t *testing.T) {
	t.Setenv("BP_GITHUB_TOKEN", "test-github-token")
	var mu sync.Mutex
	requests := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("per_page") != "5" {
			t.Errorf("per_page = %q", r.URL.Query().Get("per_page"))
		}
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		if r.Header.Get("User-Agent") != "browser-platform/v3" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Authorization") != "Bearer test-github-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/repos/xiaozhou26/Chromix/releases":
			_, _ = fmt.Fprint(w, `[
{"tag_name":"v999.0","draft":true,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/draft.zip"}]},
{"tag_name":"v158.0.1","draft":false,"published_at":"2026-11-20T00:00:00Z","html_url":"https://github.com/xiaozhou26/Chromix/releases/tag/v158.0.1","assets":[
{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/chromix-amd64.zip","digest":"SHA256:ABCDEF","size":123},
{"name":"chromix-linux-arm64.zip","browser_download_url":"https://example.invalid/chromix-arm64.zip","digest":"sha256:123ABC","size":456}]},
{"tag_name":"v157.0.0","draft":false,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/old.zip"}]}
]`)
		case "/repos/daijro/camoufox/releases":
			_, _ = fmt.Fprint(w, `[
{"tag_name":"v200.0","draft":true,"prerelease":true,"assets":[{"name":"camoufox-v200-lin.x86_64.zip","browser_download_url":"https://example.invalid/draft.zip"}]},
{"tag_name":"v160.0","draft":false,"prerelease":true,"assets":[{"name":"font-bundle-lin.zip","browser_download_url":"https://example.invalid/font.zip"},{"name":"camoufox-font-bundle-lin.zip","browser_download_url":"https://example.invalid/font-bundle.zip"}]},
{"tag_name":"v159.0-beta.44","draft":false,"prerelease":true,"published_at":"2026-11-21T00:00:00Z","html_url":"https://github.com/daijro/camoufox/releases/tag/v159.0-beta.44","assets":[
{"name":"camoufox-159.0-beta.44-lin.x86_64.zip","browser_download_url":"https://example.invalid/camoufox-amd64.zip","digest":"sha256:ABCDEF1234","size":789},
{"name":"camoufox-159.0-beta.44-lin.arm64.zip","browser_download_url":"https://example.invalid/camoufox-arm64.zip","digest":"sha256:123ABCDEF4","size":987}]},
{"tag_name":"v158.0","draft":false,"prerelease":false,"assets":[{"name":"camoufox-158.0-lin.x86_64.zip","browser_download_url":"https://example.invalid/old-camoufox.zip"}]}
]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	checker := NewUpstreamChecker(server.URL+"/", time.Minute)
	for _, platform := range []struct {
		goarch       string
		chromixURL   string
		chromixSHA   string
		chromixBytes int64
		camoufoxURL  string
		camoufoxSHA  string
		camoufoxSize int64
	}{
		{goarch: "amd64", chromixURL: "https://example.invalid/chromix-amd64.zip", chromixSHA: "abcdef", chromixBytes: 123, camoufoxURL: "https://example.invalid/camoufox-amd64.zip", camoufoxSHA: "abcdef1234", camoufoxSize: 789},
		{goarch: "arm64", chromixURL: "https://example.invalid/chromix-arm64.zip", chromixSHA: "123abc", chromixBytes: 456, camoufoxURL: "https://example.invalid/camoufox-arm64.zip", camoufoxSHA: "123abcdef4", camoufoxSize: 987},
	} {
		releases := checker.Check(context.Background(), "linux", platform.goarch, true)
		chromix := releases["chromix"]
		if chromix.Error != "" || chromix.Version != "158.0.1" || chromix.Tag != "v158.0.1" || chromix.GOARCH != platform.goarch || chromix.URL != platform.chromixURL || chromix.SHA256 != platform.chromixSHA || chromix.SizeBytes != platform.chromixBytes {
			t.Fatalf("chromix %s release = %#v", platform.goarch, chromix)
		}
		if chromix.Upstream != "xiaozhou26/Chromix" || chromix.PublishedAt != "2026-11-20T00:00:00Z" || chromix.ReleaseURL != "https://github.com/xiaozhou26/Chromix/releases/tag/v158.0.1" || chromix.CheckedAt == 0 {
			t.Fatalf("chromix release metadata = %#v", chromix)
		}
		camoufox := releases["camoufox"]
		if camoufox.Error != "" || camoufox.Version != "159.0-beta.44" || camoufox.Tag != "v159.0-beta.44" || camoufox.GOARCH != platform.goarch || camoufox.URL != platform.camoufoxURL || camoufox.SHA256 != platform.camoufoxSHA || camoufox.SizeBytes != platform.camoufoxSize {
			t.Fatalf("camoufox %s release = %#v", platform.goarch, camoufox)
		}
		if camoufox.Upstream != "daijro/camoufox" || camoufox.PublishedAt != "2026-11-21T00:00:00Z" || camoufox.ReleaseURL != "https://github.com/daijro/camoufox/releases/tag/v159.0-beta.44" {
			t.Fatalf("camoufox release metadata = %#v", camoufox)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if requests["/repos/xiaozhou26/Chromix/releases"] != 2 || requests["/repos/daijro/camoufox/releases"] != 2 {
		t.Fatalf("requests = %#v", requests)
	}
}

func TestUpstreamCheckerMatchesDesktopAssets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "Chromix") {
			_, _ = fmt.Fprint(w, `[{"tag_name":"v157.0.8103.78","draft":false,"assets":[
{"name":"chromix-mac-arm64.zip","browser_download_url":"https://example.invalid/chromix-mac-arm64.zip"},
{"name":"chromix-mac-x64.zip","browser_download_url":"https://example.invalid/chromix-mac-x64.zip"},
{"name":"chromix-win-x64.zip","browser_download_url":"https://example.invalid/chromix-win-x64.zip"},
{"name":"chromix-win-arm64.zip","browser_download_url":"https://example.invalid/chromix-win-arm64.zip"}]}]`)
			return
		}
		_, _ = fmt.Fprint(w, `[{"tag_name":"v159.0-beta.43","draft":false,"assets":[
{"name":"camoufox-159.0-beta.43-mac.arm64.zip","browser_download_url":"https://example.invalid/camoufox-mac-arm64.zip"},
{"name":"camoufox-159.0-beta.43-mac.x86_64.zip","browser_download_url":"https://example.invalid/camoufox-mac-x64.zip"},
{"name":"camoufox-159.0-beta.43-win.x86_64.zip","browser_download_url":"https://example.invalid/camoufox-win-x64.zip"}]}]`)
	}))
	t.Cleanup(server.Close)
	checker := NewUpstreamChecker(server.URL, time.Minute)
	for _, test := range []struct {
		goos        string
		goarch      string
		chromixURL  string
		camoufoxURL string
	}{
		{goos: "darwin", goarch: "arm64", chromixURL: "https://example.invalid/chromix-mac-arm64.zip", camoufoxURL: "https://example.invalid/camoufox-mac-arm64.zip"},
		{goos: "darwin", goarch: "amd64", chromixURL: "https://example.invalid/chromix-mac-x64.zip", camoufoxURL: "https://example.invalid/camoufox-mac-x64.zip"},
		{goos: "windows", goarch: "amd64", chromixURL: "https://example.invalid/chromix-win-x64.zip", camoufoxURL: "https://example.invalid/camoufox-win-x64.zip"},
		{goos: "windows", goarch: "arm64", chromixURL: "https://example.invalid/chromix-win-arm64.zip"},
	} {
		releases := checker.Check(context.Background(), test.goos, test.goarch, true)
		chromix := releases["chromix"]
		if chromix.Error != "" || chromix.URL != test.chromixURL || chromix.GOOS != test.goos || chromix.GOARCH != test.goarch {
			t.Errorf("chromix %s/%s release = %#v", test.goos, test.goarch, chromix)
		}
		camoufox := releases["camoufox"]
		if test.camoufoxURL == "" {
			if camoufox.Error == "" {
				t.Errorf("camoufox %s/%s unexpectedly found a release asset: %#v", test.goos, test.goarch, camoufox)
			}
			continue
		}
		if camoufox.Error != "" || camoufox.URL != test.camoufoxURL || camoufox.GOOS != test.goos || camoufox.GOARCH != test.goarch {
			t.Errorf("camoufox %s/%s release = %#v", test.goos, test.goarch, camoufox)
		}
	}
}

func TestUpstreamCheckerCacheAndForce(t *testing.T) {
	var mu sync.Mutex
	requests := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		_, _ = fmt.Fprint(w, `[{"tag_name":"v1.2.3","draft":false,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/chromix.zip"},{"name":"camoufox-v1-lin.x86_64.zip","browser_download_url":"https://example.invalid/camoufox.zip"}]}]`)
	}))
	t.Cleanup(server.Close)
	checker := NewUpstreamChecker(server.URL, time.Minute)

	first := checker.Check(context.Background(), "linux", "amd64", false)
	first["chromix"] = UpstreamRelease{Version: "mutated"}
	first["injected"] = UpstreamRelease{}
	second := checker.Check(context.Background(), "linux", "amd64", false)
	if second["chromix"].Version != "1.2.3" {
		t.Fatalf("cached release changed after caller mutation: %#v", second["chromix"])
	}
	if _, found := second["injected"]; found {
		t.Fatalf("cached result contains caller-injected entry: %#v", second)
	}
	assertUpstreamRequestCounts(t, &mu, requests, 1)
	checker.Check(context.Background(), "linux", "amd64", true)
	assertUpstreamRequestCounts(t, &mu, requests, 2)
}

func TestUpstreamCheckerCachedHitAndMiss(t *testing.T) {
	var mu sync.Mutex
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		_, _ = fmt.Fprint(w, `[{"tag_name":"v1.2.3","draft":false,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/chromix.zip"},{"name":"camoufox-v1-lin.x86_64.zip","browser_download_url":"https://example.invalid/camoufox.zip"}]}]`)
	}))
	t.Cleanup(server.Close)
	checker := NewUpstreamChecker(server.URL, time.Minute)

	if got := checker.Cached("linux", "amd64"); got != nil {
		t.Fatalf("empty cache = %#v, want nil", got)
	}
	checker.Check(context.Background(), "linux", "amd64", true)
	cached := checker.Cached("", "")
	if cached == nil || cached["chromix"].Version != "1.2.3" {
		t.Fatalf("default-platform cache = %#v", cached)
	}
	cached["chromix"] = UpstreamRelease{Version: "mutated"}
	if got := checker.Cached("linux", "amd64")["chromix"].Version; got != "1.2.3" {
		t.Fatalf("Cached returned a mutable internal map, got version %q", got)
	}
	if got := checker.Cached("linux", "arm64"); got != nil {
		t.Fatalf("uncached platform = %#v, want nil", got)
	}
	mu.Lock()
	requestCount := requests
	mu.Unlock()
	if requestCount != 2 {
		t.Fatalf("Cached triggered network requests, total requests = %d", requestCount)
	}

	checker.mu.Lock()
	checker.cache["windows/amd64"] = upstreamCacheEntry{
		releases:  map[string]UpstreamRelease{"chromix": {Version: "1.2.3"}},
		expiresAt: time.Now().Add(-time.Second),
	}
	checker.mu.Unlock()
	if got := checker.Cached("windows", "amd64"); got != nil {
		t.Fatalf("expired cache = %#v, want nil", got)
	}
	mu.Lock()
	requestCount = requests
	mu.Unlock()
	if requestCount != 2 {
		t.Fatalf("Cached miss triggered network requests, total requests = %d", requestCount)
	}
}

func TestUpstreamCheckerPartialFailureDoesNotCache(t *testing.T) {
	var mu sync.Mutex
	chromixCalls, camoufoxCalls := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(r.URL.Path, "Chromix") {
			chromixCalls++
			if chromixCalls == 1 {
				http.Error(w, "temporary failure", http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprint(w, `[{"tag_name":"v2.0","draft":false,"assets":[{"name":"chromix-linux-x64.zip","browser_download_url":"https://example.invalid/chromix.zip"}]}]`)
			return
		}
		camoufoxCalls++
		_, _ = fmt.Fprint(w, `[{"tag_name":"v2.0-beta","draft":false,"prerelease":true,"assets":[{"name":"camoufox-v2-lin.x86_64.zip","browser_download_url":"https://example.invalid/camoufox.zip"}]}]`)
	}))
	t.Cleanup(server.Close)
	checker := NewUpstreamChecker(server.URL, time.Minute)

	first := checker.Check(context.Background(), "linux", "amd64", false)
	if first["chromix"].Error == "" || first["camoufox"].Error != "" || first["camoufox"].Version != "2.0-beta" {
		t.Fatalf("partial result = %#v", first)
	}
	second := checker.Check(context.Background(), "linux", "amd64", false)
	if second["chromix"].Error != "" || second["chromix"].Version != "2.0" || second["camoufox"].Error != "" {
		t.Fatalf("retry result = %#v", second)
	}
	mu.Lock()
	defer mu.Unlock()
	if chromixCalls != 2 || camoufoxCalls != 2 {
		t.Fatalf("requests after partial error = chromix %d, camoufox %d", chromixCalls, camoufoxCalls)
	}
}

func assertUpstreamRequestCounts(t *testing.T, mu *sync.Mutex, requests map[string]int, expected int) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if requests["/repos/xiaozhou26/Chromix/releases"] != expected || requests["/repos/daijro/camoufox/releases"] != expected {
		t.Fatalf("requests = %#v, want %d per upstream", requests, expected)
	}
}
