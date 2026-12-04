package noderuntime

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/localrelay"
)

func parseProxyURL(raw string) (proxyConfig, error) {
	if raw == "" || raw == "direct" {
		return proxyConfig{Mode: localrelay.ModeDirect}, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Opaque != "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return proxyConfig{}, errors.New("invalid proxy URL")
	}
	var mode localrelay.Mode
	switch parsed.Scheme {
	case "socks5":
		mode = localrelay.ModeSOCKS5
	case "http":
		mode = localrelay.ModeHTTP
	case "https":
		mode = localrelay.ModeHTTPS
	default:
		return proxyConfig{}, fmt.Errorf("unsupported proxy URL scheme %q", parsed.Scheme)
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if host == "" {
		return proxyConfig{}, errors.New("proxy URL requires a host")
	}
	if port == "" {
		port = map[string]string{"socks5": "1080", "http": "80", "https": "443"}[parsed.Scheme]
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return proxyConfig{}, errors.New("proxy URL requires a valid port")
	}
	config := proxyConfig{Mode: mode, UpstreamAddr: net.JoinHostPort(host, port)}
	if parsed.User != nil {
		config.Username = parsed.User.Username()
		config.Password, _ = parsed.User.Password()
	}
	return config, nil
}

func parseRuntimeProxyOverride(override RuntimeProxyOverride) (proxyConfig, error) {
	parsed, err := parseProxyURL(override.ProxyURL)
	if err != nil {
		return proxyConfig{}, err
	}
	parsed.UsernameSuffixMode = strings.TrimSpace(override.UsernameSuffixMode)
	parsed.CAPEM = strings.TrimSpace(override.CAPEM)
	return parsed, nil
}

func prepareSessionRelay(proxy proxyConfig, isolationTier int, relayConfigPath string, resin resinState, strictLease bool, leaseTTL time.Duration) (string, *localrelay.Relay, error) {
	if isolationTier == 2 {
		relay, err := localrelay.New(localrelay.Config{
			ListenAddr: "127.0.0.1:0", Mode: proxy.Mode, UpstreamAddr: proxy.UpstreamAddr,
			Username: proxy.Username, Password: proxy.Password, UsernameSuffixMode: proxy.UsernameSuffixMode, CAPEM: proxy.CAPEM,
		})
		if err != nil {
			return "", nil, err
		}
		relay.SetRound(resin.Sequence, true, resin.RoundID, resin.AccountKey)
		if strictLease {
			if err := relay.EnableStrictLease(leaseTTL); err != nil {
				return "", nil, err
			}
		}
		if err := relay.Start(); err != nil {
			return "", nil, fmt.Errorf("upstream probe failed: %w", err)
		}
		return relay.Addr().String(), relay, nil
	}
	if isolationTier == 1 {
		encoded, err := json.Marshal(localrelay.Config{
			ListenAddr: "0.0.0.0:1080", Mode: proxy.Mode, UpstreamAddr: proxy.UpstreamAddr,
			Username: proxy.Username, Password: proxy.Password, UsernameSuffixMode: proxy.UsernameSuffixMode, CAPEM: proxy.CAPEM,
		})
		if err != nil {
			return "", nil, err
		}
		if err := os.MkdirAll(filepath.Dir(relayConfigPath), 0o700); err != nil {
			return "", nil, err
		}
		if err := os.WriteFile(relayConfigPath, encoded, 0o600); err != nil {
			return "", nil, err
		}
	}
	return "profile-relay:1080", nil, nil
}

func prepareDisplayPlan(driverName string, runtimeDir string, display fptemplates.DisplayTemplate, allowHeadless bool) (DisplayPlan, error) {
	if driverName == "headless" {
		if !allowHeadless {
			return DisplayPlan{}, errors.New("headless display is only available for ephemeral sessions")
		}
		return (HeadlessDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir})
	}
	switch driverName {
	case "direct":
		return (DirectDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir})
	case "selkies":
		return (SelkiesDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir, Mode: display.Mode, Width: display.Width, Height: display.Height})
	case "xvnc":
		return (XvncDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir, Mode: display.Mode, Width: display.Width, Height: display.Height})
	default:
		return DisplayPlan{}, fmt.Errorf("unsupported display driver %q", driverName)
	}
}

func prepareDisplayPlanWithDrivers(driverName string, runtimeDir string, display fptemplates.DisplayTemplate, allowHeadless bool, displays map[string]DisplayDriver) (DisplayPlan, error) {
	if driverName == "headless" {
		if !allowHeadless {
			return DisplayPlan{}, errors.New("headless display is only available for ephemeral sessions")
		}
		return (HeadlessDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir})
	}
	if driverName == "direct" {
		if driver := displays[driverName]; driver != nil {
			return driver.Prepare(DisplaySpec{RuntimeDir: runtimeDir, Mode: display.Mode, Width: display.Width, Height: display.Height})
		}
		return (DirectDriver{}).Prepare(DisplaySpec{RuntimeDir: runtimeDir})
	}
	driver := displays[driverName]
	if driver == nil {
		return DisplayPlan{}, fmt.Errorf("unsupported display driver %q", driverName)
	}
	return driver.Prepare(DisplaySpec{RuntimeDir: runtimeDir, Mode: display.Mode, Width: display.Width, Height: display.Height})
}
