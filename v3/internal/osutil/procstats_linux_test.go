package osutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseProcStatPPID(t *testing.T) {
	tests := []struct {
		name string
		stat string
		want int
		ok   bool
	}{
		{name: "ordinary process name", stat: "123 (bash) S 1 2 3", want: 1, ok: true},
		{name: "process name with spaces", stat: "81 (Web Content) S 12 2 3", want: 12, ok: true},
		{name: "nested parentheses", stat: "82 (chrome (gpu)) S 44 2 3", want: 44, ok: true},
		{name: "missing parentheses", stat: "82 chrome S 44 2 3"},
		{name: "invalid pid", stat: "x (chrome) S 44 2 3"},
		{name: "invalid ppid", stat: "82 (chrome) S x 2 3"},
		{name: "incomplete fields", stat: "82 (chrome) S"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := parseProcStatPPID(test.stat)
			if got != test.want || ok != test.ok {
				t.Fatalf("parseProcStatPPID(%q) = (%d, %t), want (%d, %t)", test.stat, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestParseKiBField(t *testing.T) {
	content := "Rss: 32 kB\nPss: 17 kB\nVmRSS: 45 kB\n"
	if got, ok := parseKiBField(content, "Pss"); !ok || got != 17 {
		t.Fatalf("Pss = (%d, %t), want (17, true)", got, ok)
	}
	if got, ok := parseKiBField(content, "VmRSS"); !ok || got != 45 {
		t.Fatalf("VmRSS = (%d, %t), want (45, true)", got, ok)
	}
	if got, ok := parseKiBField(content, "Swap"); ok || got != 0 {
		t.Fatalf("missing field = (%d, %t), want (0, false)", got, ok)
	}
}

func TestProcessTreeMemoryMiBReturnsZeroWithoutValidRoots(t *testing.T) {
	if got := ProcessTreeMemoryMiB(0, -1, 0); got != 0 {
		t.Fatalf("memory without valid roots = %d MiB, want 0", got)
	}
}

func TestProcessTreeMemoryMiBIncludesDescendantAndDeduplicatesRoots(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required to allocate child-process memory")
	}
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	script := `child=
trap 'if [ -n "$child" ]; then kill "$child" 2>/dev/null; wait "$child" 2>/dev/null; fi' EXIT TERM INT
"$2" -c 'import time; data=bytearray(96 * 1024 * 1024); [data.__setitem__(i, 1) for i in range(0, len(data), 4096)]; time.sleep(60)' &
child=$!
sleep 1
printf '%s' "$child" > "$1"
wait "$child"`
	cmd := exec.Command("sh", "-c", script, "proc-tree-test", pidFile, python)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})

	var childPID int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		content, err := os.ReadFile(pidFile)
		if err == nil {
			childPID, _ = strconv.Atoi(strings.TrimSpace(string(content)))
			if childPID > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID <= 0 {
		t.Fatal("child process did not publish its PID")
	}
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(childPID), "stat"))
	if err != nil {
		t.Fatalf("read child process stat: %v", err)
	}
	if ppid, ok := parseProcStatPPID(string(stat)); !ok || ppid != cmd.Process.Pid {
		t.Fatalf("child PPID = (%d, %t), want %d", ppid, ok, cmd.Process.Pid)
	}

	var treeMiB uint64
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		treeMiB = ProcessTreeMemoryMiB(cmd.Process.Pid)
		parentMiB := ProcessRSSMiB(cmd.Process.Pid)
		if treeMiB > parentMiB+32 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	parentMiB := ProcessRSSMiB(cmd.Process.Pid)
	if treeMiB <= parentMiB+32 {
		t.Fatalf("tree memory = %d MiB, parent RSS = %d MiB, want child allocation included", treeMiB, parentMiB)
	}

	withDuplicateRoots := ProcessTreeMemoryMiB(cmd.Process.Pid, cmd.Process.Pid, childPID)
	if withDuplicateRoots > treeMiB+24 {
		t.Fatalf("memory with duplicate roots = %d MiB, single-root tree = %d MiB, want no double count", withDuplicateRoots, treeMiB)
	}
}
