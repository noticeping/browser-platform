package viewwidget

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInjectHTMLAndServeJS(t *testing.T) {
	input := []byte(`<!doctype html><html><body><div id="screen"></div></body></html>`)
	out := string(InjectHTML(input, InjectConfig{
		BrowserID: "br-1", BrowserName: "Shop </script>", SessionMode: "account_round",
		CredOrigin: "https://center.example", CredToken: "bpcred1.x.y",
	}))
	if !strings.Contains(out, `id="bp-view-meta"`) || !strings.Contains(out, `./_bp/mobile_assist.js`) || !strings.Contains(out, `./_bp/collab.js`) || !strings.Contains(out, `./_bp/cred_widget.js`) {
		t.Fatalf("injected HTML missing widgets: %s", out)
	}
	if strings.Contains(out, `Shop </script>`) {
		t.Fatalf("injected JSON did not escape closing script tag: %s", out)
	}
	if string(InjectHTML([]byte(out), InjectConfig{BrowserID: "br-1"})) != out {
		t.Fatal("InjectHTML must be idempotent")
	}
	for _, name := range []string{"mobile_assist.js", "collab.js", "cred_widget.js"} {
		rec := httptest.NewRecorder()
		if !ServeJS(rec, name) || rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
			t.Fatalf("ServeJS(%s) = %d %v", name, rec.Code, rec.Header())
		}
		if name == "mobile_assist.js" {
			body := rec.Body.String()
			for _, token := range []string{`allow-native-input`, `bp-selkies-ime`, `co,end,`, `kd,`, `ku,`} {
				if !strings.Contains(body, token) {
					t.Errorf("mobile_assist.js missing %q", token)
				}
			}
		}
	}
}
