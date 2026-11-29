//go:build linux

package noderuntime

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/mcpserver"
)

type x11Target struct {
	display string
}

func NewX11Target(display string) mcpserver.AutomationTarget {
	return x11Target{display: display}
}

func (target x11Target) Capabilities() mcpserver.TargetCapabilities {
	return mcpserver.TargetCapabilities{VisualInput: target.display != "", Lifecycle: true}
}

func (target x11Target) Screenshot(ctx context.Context) ([]byte, error) {
	image, err := target.run(ctx, "ffmpeg", "-loglevel", "error", "-f", "x11grab", "-i", target.display,
		"-vframes", "1", "-f", "image2pipe", "-vcodec", "png", "-")
	if err == nil {
		return image, nil
	}
	image, err = target.run(ctx, "import", "-window", "root", "png:-")
	if err == nil {
		return image, nil
	}
	return target.run(ctx, "scrot", "-o", "/dev/stdout")
}

func (target x11Target) Click(ctx context.Context, x, y int, button string) error {
	if button == "" {
		button = "1"
	}
	return target.command(ctx, "xdotool", "mousemove", "--sync", strconv.Itoa(x), strconv.Itoa(y), "click", button)
}

func (target x11Target) Move(ctx context.Context, x, y int) error {
	return target.command(ctx, "xdotool", "mousemove", "--sync", strconv.Itoa(x), strconv.Itoa(y))
}

func (target x11Target) Drag(ctx context.Context, fromX, fromY, toX, toY int, button string) error {
	if button == "" {
		button = "1"
	}
	return target.command(ctx, "xdotool", "mousemove", "--sync", strconv.Itoa(fromX), strconv.Itoa(fromY),
		"mousedown", button, "mousemove", "--sync", strconv.Itoa(toX), strconv.Itoa(toY), "mouseup", button)
}

func (target x11Target) Scroll(ctx context.Context, x, y, deltaX, deltaY int) error {
	if err := target.Move(ctx, x, y); err != nil {
		return err
	}
	if deltaY != 0 {
		button := "5"
		count := int64(deltaY)
		if deltaY < 0 {
			button = "4"
			count = -count
		}
		if err := target.command(ctx, "xdotool", "click", "--repeat", strconv.FormatInt(count, 10), "--delay", "0", button); err != nil {
			return err
		}
	}
	if deltaX != 0 {
		button := "7"
		count := int64(deltaX)
		if deltaX < 0 {
			button = "6"
			count = -count
		}
		return target.command(ctx, "xdotool", "click", "--repeat", strconv.FormatInt(count, 10), "--delay", "0", button)
	}
	return nil
}

func (target x11Target) TypeText(ctx context.Context, value string) error {
	return target.command(ctx, "xdotool", "type", "--clearmodifiers", "--delay", "0", value)
}

func (target x11Target) PressKey(ctx context.Context, key string) error {
	return target.command(ctx, "xdotool", "key", key)
}

func (target x11Target) Navigate(ctx context.Context, rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return errors.New("invalid navigation URL")
	}
	if err := target.PressKey(ctx, "ctrl+l"); err != nil {
		return err
	}
	if err := target.TypeText(ctx, parsed.String()); err != nil {
		return err
	}
	return target.PressKey(ctx, "Return")
}

func (target x11Target) WaitStable(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	previous, err := target.Screenshot(ctx)
	if err != nil {
		return err
	}
	previousHash := sha256.Sum256(previous)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("display did not become stable")
		case <-ticker.C:
			image, err := target.Screenshot(ctx)
			if err != nil {
				return err
			}
			currentHash := sha256.Sum256(image)
			if currentHash == previousHash {
				return nil
			}
			previousHash = currentHash
		}
	}
}

func (target x11Target) GetClipboard(ctx context.Context) (string, error) {
	value, err := target.run(ctx, "xclip", "-o", "-selection", "clipboard")
	return string(value), err
}

func (target x11Target) SetClipboard(ctx context.Context, value string) error {
	command := exec.CommandContext(ctx, "xclip", "-i", "-selection", "clipboard")
	command.Env = target.environment()
	command.Stdin = strings.NewReader(value)
	return command.Run()
}

func (target x11Target) command(ctx context.Context, name string, args ...string) error {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = target.environment()
	return command.Run()
}

func (target x11Target) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = target.environment()
	return command.Output()
}

func (target x11Target) environment() []string {
	environment := make([]string, 0, len(os.Environ())+1)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "DISPLAY=") {
			environment = append(environment, value)
		}
	}
	return append(environment, "DISPLAY="+target.display)
}
