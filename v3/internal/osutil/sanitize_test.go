package osutil

import "testing"

func TestSanitizeErrorDetail(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		maxRunes int
		want     string
	}{
		{
			name: "folds whitespace and sanitizes proxy and tokens",
			raw:  "proxy failed\n  https://user:password@proxy.example:8443 \nBearer abc123 bpai1.secret passphrase=phrase&keep=yes",
			want: "proxy failed https://***@proxy.example:8443 Bearer *** *** passphrase=***&keep=yes",
		},
		{name: "sanitizes every token prefix", raw: "bpoa1.secret bpenroll1.secret", want: "*** ***"},
		{name: "truncates by runes", raw: "浏览器启动错误详情", maxRunes: 6, want: "浏览器..."},
		{name: "short truncation uses the requested rune limit", raw: "abcdef", maxRunes: 3, want: "abc"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SanitizeErrorDetail(test.raw, test.maxRunes); got != test.want {
				t.Fatalf("SanitizeErrorDetail() = %q, want %q", got, test.want)
			}
		})
	}
}
