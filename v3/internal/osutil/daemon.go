package osutil

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func MaybeDetachDaemon(dir string, detach bool, stdout io.Writer) (bool, error) {
	if !detach {
		return false, nil
	}
	if os.Getenv("BP_DAEMON_DETACHED") == "1" {
		_, err := fmt.Fprintln(stdout, "Detached daemon process started")
		return false, err
	}
	if err := EnsurePrivateDir(dir); err != nil {
		return false, err
	}
	logPath := filepath.Join(dir, "daemon.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	command := exec.Command(os.Args[0], os.Args[1:]...)
	command.Env = detachedEnvironment(os.Environ())
	configureDetachedProcess(command)
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		_ = logFile.Close()
		return false, err
	}
	_ = logFile.Close()
	pid := command.Process.Pid
	if err := command.Process.Release(); err != nil {
		return false, err
	}
	if _, err := fmt.Fprintf(stdout, "Started detached daemon (pid %d), log: %s\n", pid, logPath); err != nil {
		return false, err
	}
	return true, nil
}

func detachedEnvironment(environment []string) []string {
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		if !strings.HasPrefix(entry, "BP_DAEMON_DETACHED=") {
			result = append(result, entry)
		}
	}
	return append(result, "BP_DAEMON_DETACHED=1")
}
