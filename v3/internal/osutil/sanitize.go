package osutil

import (
	"regexp"
	"strings"
)

var (
	urlUserInfoPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s?#]*@`)
	secretTokenPattern = regexp.MustCompile(`(?i)\b(?:bpai1|bpoa1|bpenroll1)\.\S+`)
	bearerPattern      = regexp.MustCompile(`(?i)\bBearer\s+\S+`)
	secretFieldPattern = regexp.MustCompile(`(?i)\b(passphrase|password|secret|token)=([^&;\s]+)`)
)

func SanitizeErrorDetail(raw string, maxRunes int) string {
	detail := strings.Join(strings.Fields(raw), " ")
	detail = urlUserInfoPattern.ReplaceAllString(detail, `${1}***@`)
	detail = secretTokenPattern.ReplaceAllString(detail, "***")
	detail = bearerPattern.ReplaceAllString(detail, "Bearer ***")
	detail = secretFieldPattern.ReplaceAllString(detail, `$1=***`)
	if maxRunes <= 0 {
		return detail
	}
	runes := []rune(detail)
	if len(runes) <= maxRunes {
		return detail
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}
