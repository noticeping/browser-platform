//go:build !unix && !windows

package osutil

import "os/exec"

func configureDetachedProcess(*exec.Cmd) {}
