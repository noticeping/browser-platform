package noderuntime

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"browser-platform/v3/internal/osutil"
)

type SelkiesDriver struct{}

type XvncDriver struct{}

type HeadlessDriver struct{}

type DirectDriver struct{}

func (DirectDriver) Name() string { return "direct" }

func (DirectDriver) Capabilities() DisplayCapabilities { return DisplayCapabilities{} }

func (DirectDriver) Prepare(spec DisplaySpec) (DisplayPlan, error) {
	if spec.RuntimeDir == "" {
		return DisplayPlan{}, errors.New("direct display requires a runtime directory")
	}
	if err := osutil.EnsurePrivateDir(spec.RuntimeDir); err != nil {
		return DisplayPlan{}, err
	}
	return DisplayPlan{Name: "direct"}, nil
}

func (HeadlessDriver) Name() string { return "headless" }

func (HeadlessDriver) Capabilities() DisplayCapabilities { return DisplayCapabilities{} }

func (HeadlessDriver) Prepare(spec DisplaySpec) (DisplayPlan, error) {
	if spec.RuntimeDir == "" {
		return DisplayPlan{}, errors.New("headless display requires a runtime directory")
	}
	if err := os.MkdirAll(spec.RuntimeDir, 0o700); err != nil {
		return DisplayPlan{}, err
	}
	if err := os.Chmod(spec.RuntimeDir, 0o700); err != nil {
		return DisplayPlan{}, err
	}
	return DisplayPlan{Name: "headless"}, nil
}

func (SelkiesDriver) Name() string { return "selkies" }

func (SelkiesDriver) Capabilities() DisplayCapabilities {
	return DisplayCapabilities{SupportsWebStream: true, SupportsAudio: true, SupportsSharedScaling: true}
}

func (SelkiesDriver) Prepare(spec DisplaySpec) (DisplayPlan, error) {
	if spec.Mode != "auto" && spec.Mode != "fixed" || spec.Width < 1 || spec.Height < 1 {
		return DisplayPlan{}, errors.New("invalid Selkies display configuration")
	}
	if err := os.MkdirAll(spec.RuntimeDir, 0o700); err != nil {
		return DisplayPlan{}, err
	}
	if err := os.Chmod(spec.RuntimeDir, 0o700); err != nil {
		return DisplayPlan{}, err
	}
	_ = os.Remove(filepath.Join(spec.RuntimeDir, "view.sock"))
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return DisplayPlan{}, err
	}
	tokenPath := filepath.Join(spec.RuntimeDir, "master-token")
	if err := os.WriteFile(tokenPath, []byte(hex.EncodeToString(token)), 0o600); err != nil {
		return DisplayPlan{}, err
	}
	plan := DisplayPlan{
		Name:       "selkies",
		SocketPath: filepath.Join(spec.RuntimeDir, "view.sock"),
		Env: map[string]string{
			"WS_ENTRYPOINT":             "1",
			"SELKIES_VIEW_SOCKET":       filepath.Join(spec.RuntimeDir, "view.sock"),
			"SELKIES_MASTER_TOKEN_FILE": tokenPath,
			"PULSE_SERVER":              "unix:" + filepath.Join(spec.RuntimeDir, "pulse.sock"),
		},
	}
	if spec.Mode == "auto" {
		plan.Env["MAX_RES"] = "5120x2880"
		plan.Args = []string{"--max-resolution=5120x2880"}
		return plan, nil
	}
	plan.Env["SELKIES_MANUAL_WIDTH"] = fmt.Sprint(spec.Width)
	plan.Env["SELKIES_MANUAL_HEIGHT"] = fmt.Sprint(spec.Height)
	plan.Args = []string{fmt.Sprintf("--width=%d", spec.Width), fmt.Sprintf("--height=%d", spec.Height)}
	return plan, nil
}

func (XvncDriver) Name() string { return "xvnc" }

func (XvncDriver) Capabilities() DisplayCapabilities {
	return DisplayCapabilities{SupportsWebStream: true}
}

func (XvncDriver) Prepare(spec DisplaySpec) (DisplayPlan, error) {
	if spec.Mode != "auto" && spec.Mode != "fixed" || spec.Width < 1 || spec.Height < 1 {
		return DisplayPlan{}, errors.New("invalid Xvnc display configuration")
	}
	if err := os.MkdirAll(spec.RuntimeDir, 0o700); err != nil {
		return DisplayPlan{}, err
	}
	if err := os.Chmod(spec.RuntimeDir, 0o700); err != nil {
		return DisplayPlan{}, err
	}
	_ = os.Remove(filepath.Join(spec.RuntimeDir, "view.sock"))
	return DisplayPlan{
		Name:       "xvnc",
		SocketPath: filepath.Join(spec.RuntimeDir, "view.sock"),
		Env: map[string]string{
			"XVNC_PIXEL_FORMAT": "rgb888",
			"XVNC_DEPTH":        "24",
			"XVNC_QUALITY":      "lossless",
		},
		Args: []string{"-depth", "24", "-pixelformat", "rgb888", "-geometry", fmt.Sprintf("%dx%d", spec.Width, spec.Height), "-quality", "lossless"},
	}, nil
}
