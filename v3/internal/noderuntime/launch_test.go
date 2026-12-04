package noderuntime

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
)

func TestParseProxyURL(t *testing.T) {
	for _, test := range []struct {
		input string
		mode  localrelay.Mode
		addr  string
		user  string
		pass  string
	}{
		{input: "direct", mode: localrelay.ModeDirect},
		{input: "socks5://proxy.example:1080", mode: localrelay.ModeSOCKS5, addr: "proxy.example:1080"},
		{input: "http://user:secret@proxy.example:8080", mode: localrelay.ModeHTTP, addr: "proxy.example:8080", user: "user", pass: "secret"},
		{input: "https://[2001:db8::1]:443", mode: localrelay.ModeHTTPS, addr: "[2001:db8::1]:443"},
	} {
		proxy, err := parseProxyURL(test.input)
		if err != nil || proxy.Mode != test.mode || proxy.UpstreamAddr != test.addr || proxy.Username != test.user || proxy.Password != test.pass {
			t.Fatalf("parseProxyURL(%q) = %+v, %v", test.input, proxy, err)
		}
	}
	for _, input := range []string{"ftp://proxy.example:21", "socks5://proxy.example:0", "http://proxy.example/path", "https://proxy.example:65536"} {
		if _, err := parseProxyURL(input); err == nil {
			t.Errorf("parseProxyURL(%q) accepted invalid input", input)
		}
	}
	override, err := parseRuntimeProxyOverride(RuntimeProxyOverride{
		ProxyURL: "https://resin:secret@alt.example:443", UsernameSuffixMode: "dot", CAPEM: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
	})
	if err != nil || override.Mode != localrelay.ModeHTTPS || override.UpstreamAddr != "alt.example:443" ||
		override.Username != "resin" || override.Password != "secret" || override.UsernameSuffixMode != "dot" || override.CAPEM == "" {
		t.Fatalf("parseRuntimeProxyOverride = %+v, %v", override, err)
	}
}

func TestPrepareSessionRelayAndDisplayPlan(t *testing.T) {
	dir := t.TempDir()
	direct, err := prepareDisplayPlan("direct", filepath.Join(dir, "direct"), fptemplates.DisplayTemplate{}, false)
	if err != nil || direct.Name != "direct" || direct.SocketPath != "" {
		t.Fatalf("direct display plan = %+v, %v", direct, err)
	}
	direct, err = prepareDisplayPlanWithDrivers("direct", filepath.Join(dir, "direct-custom"), fptemplates.DisplayTemplate{}, false, map[string]DisplayDriver{})
	if err != nil || direct.Name != "direct" {
		t.Fatalf("direct display plan with custom driver map = %+v, %v", direct, err)
	}
	if _, err := prepareDisplayPlan("headless", filepath.Join(dir, "display"), fptemplates.DisplayTemplate{}, false); err == nil {
		t.Fatal("persistent display plan accepted headless")
	}
	plan, err := prepareDisplayPlan("headless", filepath.Join(dir, "display"), fptemplates.DisplayTemplate{}, true)
	if err != nil || plan.Name != "headless" || plan.SocketPath != "" {
		t.Fatalf("ephemeral display plan = %+v, %v", plan, err)
	}

	configPath := filepath.Join(dir, "control", "relay-config.json")
	proxy := proxyConfig{Mode: localrelay.ModeSOCKS5, UpstreamAddr: "proxy.example:1080", Username: "resin", Password: "secret", UsernameSuffixMode: "dot"}
	proxyAddr, relay, err := prepareSessionRelay(proxy, 1, configPath, resinState{Sequence: 2, Active: true, RoundID: "round", AccountKey: "account"}, false, 0)
	if err != nil || proxyAddr != "profile-relay:1080" || relay != nil {
		t.Fatalf("Docker relay prep = %q, %v, %v", proxyAddr, relay, err)
	}
	encoded, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var dockerConfig localrelay.Config
	if err := json.Unmarshal(encoded, &dockerConfig); err != nil {
		t.Fatal(err)
	}
	if dockerConfig.ListenAddr != "0.0.0.0:1080" || dockerConfig.UsernameSuffixMode != "dot" || dockerConfig.Username != "resin" {
		t.Fatalf("Docker relay config = %+v", dockerConfig)
	}

	proxyAddr, relay, err = prepareSessionRelay(proxyConfig{Mode: localrelay.ModeDirect}, 2, "", resinState{}, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	connection, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("native relay %q is not listening: %v", proxyAddr, err)
	}
	connection.Close()
}
