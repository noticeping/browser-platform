package noderuntime

import (
	"context"
	"errors"
	"time"

	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
)

var ErrStopOccupied = errors.New("instance did not stop before the deadline")

type DisplayCapabilities struct {
	SupportsWebStream     bool
	SupportsAudio         bool
	SupportsSharedScaling bool
}

type DisplaySpec struct {
	RuntimeDir string
	Mode       string
	Width      int
	Height     int
}

type DisplayPlan struct {
	Name       string
	SocketPath string
	Env        map[string]string
	Args       []string
}

type DisplayDriver interface {
	Name() string
	Capabilities() DisplayCapabilities
	Prepare(DisplaySpec) (DisplayPlan, error)
}

type ExitEvent struct {
	BrowserID string
	Err       error
	ExitedAt  time.Time
}

type InstanceHandle interface {
	ID() string
	DisplaySocketPath() string
	DisplayEnv() string
	AutomationSocketPath() string
	RequestGracefulStop(context.Context) error
	WaitExit() <-chan ExitEvent
}

type RuntimeBackend interface {
	Name() string
	IsolationTier() int
	Start(context.Context, BackendStartSpec) (InstanceHandle, error)
	Reattach(context.Context) ([]InstanceHandle, error)
}

type BackendStartSpec struct {
	BrowserID     string
	RuntimeDir    string
	ProfileDir    string
	ControlDir    string
	EngineRoot    string
	Engine        string
	OSPersona     string
	DisplayDriver string
	OwnerEpoch    uint64
	LeaseDeadline time.Time
	Display       DisplayPlan
	Launch        engines.LaunchSpec
	EngineDisplay fptemplates.DisplayTemplate
	Ephemeral     bool
}

type RuntimeProxyOverride struct {
	ProxyURL           string `json:"proxy_url"`
	UsernameSuffixMode string `json:"username_suffix_mode,omitempty"`
	CAPEM              string `json:"ca_pem,omitempty"`
}

type UnlockMaterial struct {
	DEK          []byte
	Passphrase   string
	RuntimeProxy *RuntimeProxyOverride
}
