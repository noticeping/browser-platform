package viewwidget

import (
	"bytes"
	"embed"
	"encoding/json"
	"net/http"
	"strings"
)

//go:embed collab_widget.js cred_widget.js mobile_assist.js
var assets embed.FS

type InjectConfig struct {
	BrowserID   string `json:"browser_id"`
	BrowserName string `json:"browser_name"`
	SessionMode string `json:"session_mode"`
	CredOrigin  string `json:"cred_origin,omitempty"`
	CredToken   string `json:"cred_token,omitempty"`
}

func ServeJS(w http.ResponseWriter, name string) bool {
	file := ""
	if name == "collab.js" {
		file = "collab_widget.js"
	}
	if name == "cred_widget.js" {
		file = "cred_widget.js"
	}
	if name == "mobile_assist.js" {
		file = "mobile_assist.js"
	}
	if file == "" {
		return false
	}
	data, err := assets.ReadFile(file)
	if err != nil {
		http.Error(w, "widget asset unavailable", http.StatusInternalServerError)
		return true
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return true
}

func InjectHTML(raw []byte, cfg InjectConfig) []byte {
	if bytes.Contains(raw, []byte(`id="bp-view-meta"`)) {
		return raw
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return raw
	}
	safeJSON := strings.ReplaceAll(string(encoded), "</", `<\/`)
	snippet := []byte(`<script id="bp-view-meta" type="application/json">` + safeJSON + `</script>` +
		`<script src="./_bp/mobile_assist.js"></script>` +
		`<script src="./_bp/collab.js" defer></script>` +
		`<script src="./_bp/cred_widget.js" defer></script>`)
	lower := bytes.ToLower(raw)
	idx := bytes.LastIndex(lower, []byte("</body>"))
	if idx < 0 {
		out := make([]byte, 0, len(raw)+len(snippet))
		out = append(out, raw...)
		out = append(out, snippet...)
		return out
	}
	out := make([]byte, 0, len(raw)+len(snippet))
	out = append(out, raw[:idx]...)
	out = append(out, snippet...)
	out = append(out, raw[idx:]...)
	return out
}
