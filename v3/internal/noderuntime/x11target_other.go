//go:build !linux

package noderuntime

import (
	"context"
	"errors"

	"browser-platform/v3/internal/mcpserver"
)

type unavailableX11Target struct{}

func NewX11Target(string) mcpserver.AutomationTarget { return unavailableX11Target{} }

func (unavailableX11Target) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{Lifecycle: true}
}

func (unavailableX11Target) Screenshot(context.Context) ([]byte, error) {
	return nil, errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) Click(context.Context, int, int, string) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) Move(context.Context, int, int) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) Drag(context.Context, int, int, int, int, string) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) Scroll(context.Context, int, int, int, int) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) TypeText(context.Context, string) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) PressKey(context.Context, string) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) Navigate(context.Context, string) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) WaitStable(context.Context) error {
	return errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) GetClipboard(context.Context) (string, error) {
	return "", errors.New("X11 automation is unavailable on this platform")
}

func (unavailableX11Target) SetClipboard(context.Context, string) error {
	return errors.New("X11 automation is unavailable on this platform")
}
