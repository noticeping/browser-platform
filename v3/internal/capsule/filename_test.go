package capsule

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDownloadDispositionIncludesUTF8NameAndASCIIFallback(t *testing.T) {
	sealedAt := time.Date(2026, time.November, 29, 12, 34, 0, 0, time.FixedZone("test", 8*60*60))
	value := DownloadDisposition("浏览器", "br-123456789", 7, sealedAt)
	wantSuffix := sealedAt.Local().Format("20060102-1504")
	if !strings.Contains(value, `filename="12345678-`+wantSuffix+`.bpbundle"`) {
		t.Fatalf("ASCII fallback = %q", value)
	}
	encodedName := strings.TrimPrefix(value[strings.Index(value, "filename*=")+len("filename*="):], "UTF-8''")
	name, err := url.PathUnescape(encodedName)
	if err != nil {
		t.Fatal(err)
	}
	if name != "浏览器-12345678-20261129-0434.bpbundle" {
		t.Fatalf("UTF-8 filename = %q", name)
	}
}

func TestDownloadDispositionSanitizesIllegalCharacters(t *testing.T) {
	value := DownloadDisposition(`A/B C:\D:E*F?G"H<I>J|K`, "br-abcdef", 12, time.Time{})
	if !strings.Contains(value, `filename="AB-CDEFGHIJK-abcdef-seq-12.bpbundle"`) {
		t.Fatalf("sanitized disposition = %q", value)
	}
}

func TestDownloadDispositionUsesBrowserIDForEmptyName(t *testing.T) {
	value := DownloadDisposition(" \t... ", "browser-123", 42, time.Time{})
	if !strings.Contains(value, `filename="browser-123-seq-42.bpbundle"`) || !strings.Contains(value, "filename*=UTF-8''browser-123-seq-42.bpbundle") {
		t.Fatalf("empty-name disposition = %q", value)
	}
}

func TestDownloadDispositionPrefersTimestampToSequence(t *testing.T) {
	sealedAt := time.Date(2026, time.January, 2, 3, 4, 0, 0, time.UTC)
	value := DownloadDisposition("Browser", "br-id", 8, sealedAt)
	if !strings.Contains(value, "20260102-0304") || strings.Contains(value, "seq-8") {
		t.Fatalf("timestamp disposition = %q", value)
	}
}
