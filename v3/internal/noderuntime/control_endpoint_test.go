package noderuntime

import "testing"

func TestParseDevToolsActivePort(t *testing.T) {
	endpoint, err := ParseDevToolsActivePort([]byte("9222\n/devtools/browser/7f4e2a\n"))
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Port != 9222 || endpoint.Path != "/devtools/browser/7f4e2a" {
		t.Fatalf("endpoint = %+v", endpoint)
	}
}

func TestParseDevToolsActivePortRejectsInvalidInput(t *testing.T) {
	for _, raw := range []string{
		"0\n/devtools/browser/id",
		"70000\n/devtools/browser/id",
		"port\n/devtools/browser/id",
		"9222\n/json/list",
		"9222\n/devtools/browser/../page",
		"9222\n/devtools/browser/",
		"9222\n/devtools/browser/id with-space",
		"9222\n/devtools/browser/id\tinjected",
		"9222\n/devtools/browser/id\r",
		"9222\n/devtools/browser/id\ninjected",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := ParseDevToolsActivePort([]byte(raw)); err == nil {
				t.Fatalf("accepted invalid DevToolsActivePort %q", raw)
			}
		})
	}
}
