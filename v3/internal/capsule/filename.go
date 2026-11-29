package capsule

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
)

func DownloadDisposition(browserName, browserID string, seq uint64, sealedAt time.Time) string {
	safeName := sanitizeDownloadName(browserName)
	shortID := strings.TrimPrefix(browserID, "br-")
	if runes := []rune(shortID); len(runes) > 8 {
		shortID = string(runes[:8])
	}
	suffix := fmt.Sprintf("seq-%d", seq)
	if !sealedAt.IsZero() {
		suffix = sealedAt.Local().Format("20060102-1504")
	}
	baseName := browserID
	if safeName != "" {
		baseName = safeName + "-" + shortID
	}
	utf8Name := baseName + "-" + suffix + ".bpbundle"
	asciiName := asciiDownloadName(utf8Name)
	if asciiName == "" {
		asciiName = asciiDownloadName(browserID + "-" + suffix + ".bpbundle")
	}
	return fmt.Sprintf("attachment; filename=\"%s\"; filename*=UTF-8''%s", asciiName, url.PathEscape(utf8Name))
}

func sanitizeDownloadName(value string) string {
	var cleaned strings.Builder
	for _, char := range value {
		if unicode.IsControl(char) || strings.ContainsRune(`/\\:*?"<>|`, char) {
			continue
		}
		cleaned.WriteRune(char)
	}
	value = strings.Join(strings.Fields(cleaned.String()), "-")
	value = strings.Trim(value, "-.")
	if runes := []rune(value); len(runes) > 40 {
		value = strings.Trim(string(runes[:40]), "-.")
	}
	return value
}

func asciiDownloadName(value string) string {
	var fallback strings.Builder
	prevDash := false
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' || char == '.' {
			fallback.WriteRune(char)
			prevDash = false
			continue
		}
		if !prevDash {
			fallback.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(fallback.String(), "-.")
}
