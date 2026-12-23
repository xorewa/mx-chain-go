package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stopNativeLocalnet (scripts/testnet/include/terminal.sh) reports success
// only after each package-owned pane process has exited. For a pane whose
// process is not the native /usr/bin/timeout wrapper it kills the pane; the
// removed pane's status lookup then fails, so only kill -0 can prove the exit.
// Before the stop waited on kill -0 for such a pane, it returned success while
// the process still ran. This test makes that window deterministic: the pane
// process ignores the hangup and the interrupt and exits on its own 3 s later.
// Its state is read from /proc right after the stop returns; a zombie (exited,
// not reaped) counts as exited.
func TestQualC45LocalnetStopReportsSuccessOnlyAfterAKilledPaneProcessExited(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp("", "ct-")
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(base, "native package with spaces")
	socket := filepath.Join(directory, "tmux.sock")
	if err := os.MkdirAll(filepath.Join(directory, "node"), 0700); err != nil {
		t.Fatal(err)
	}
	shell := filepath.Join(directory, "slow-exit-shell")
	if err := os.WriteFile(shell, []byte("#!/bin/sh\ntrap '' HUP INT\nexec /bin/sleep 3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	terminalEnv := []string{"PATH=/usr/bin:/bin", "SHELL=" + shell, "HOME=" + directory, "TERMINAL_FUNCTIONS=" + filepath.Join(root, "scripts/testnet/include/terminal.sh"), "TESTNETDIR=" + directory, "TMUX_SOCKET=" + socket, "USETMUX=1", "NATIVE_CONFIG_PREFLIGHT=1", "LOCALNET_MAX_SECONDS=30"}
	t.Cleanup(func() {
		if err := os.RemoveAll(base); err != nil {
			t.Error(err)
		}
	})
	registerPrivateTmuxCleanup(t, socket)
	start := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", `
source "$TERMINAL_FUNCTIONS"
setTerminalSession multiversx-nodes || exit
setWorkdirForNextCommands "$TESTNETDIR/node"
runCommandInTerminal "/bin/sh -c 'printf started > terminal.marker; exec /bin/sleep 60'" || exit
`)
	start.Env = terminalEnv
	if output, err := start.CombinedOutput(); err != nil {
		t.Fatalf("native private terminal: %v: %s", err, output)
	}
	listed, err := exec.Command("/usr/bin/tmux", "-f", "/dev/null", "-S", socket, "list-panes", "-a", "-F", "#{pane_pid}").CombinedOutput()
	if err != nil {
		t.Fatalf("list private panes: %v: %s", err, listed)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(listed)))
	if err != nil || pid <= 1 {
		t.Fatalf("expected one private pane, got %q", listed)
	}
	deadline := time.Now().Add(1200 * time.Millisecond)
	for {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err == nil && strings.TrimSpace(string(raw)) == "sleep" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pane process did not start: %v: %s", err, raw)
		}
		time.Sleep(5 * time.Millisecond)
	}

	stop := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", `source "$TERMINAL_FUNCTIONS"; stopNativeLocalnet`)
	stop.Env = terminalEnv
	output, err := stop.CombinedOutput()
	raw, statErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		// A refusal is not success; the stop may report that the process did not exit.
		return
	}
	if statErr == nil {
		state := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))[0]
		if state != "Z" && state != "X" {
			t.Fatalf("stop reported success while killed pane process %d is still running (state %s): %s", pid, state, output)
		}
	}
	if _, err := os.Stat(filepath.Join(directory, "node", "terminal.marker")); err == nil {
		t.Fatal("the pane ran its command; the killed-pane path was not reached")
	}
}
