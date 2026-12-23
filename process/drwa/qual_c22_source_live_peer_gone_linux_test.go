//go:build linux

package drwa

// C22 round 2, C21 finding L-1: every "peer is gone" branch of
// registrationSourceLive (self=false) is a refusal. A genuine peer process
// ("./node", holding a loopback listener) is accepted first; then, for each
// read of its /proc entry, the C20 seam (c20OnFilteredThread) stops the
// filtered call at exactly that read, kills and reaps the peer, and lets the
// call continue: the read itself then fails because the peer has exited, as
// when observer3 exits between two reads. No error is injected.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const c22PeerEnv = "C22_SOURCE_LIVE_PEER"

type c22PeerGone struct {
	Name      string
	Killed    bool
	Faulted   string
	Exact     bool
	NodeLocal bool
	Text      string
}

func c22StartPeer(t *testing.T, image string, argv []string) (*exec.Cmd, int) {
	t.Helper()
	cmd := exec.Command(image)
	cmd.Args = argv
	cmd.Env = append(os.Environ(), c22PeerEnv+"=1")
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	require.NoError(t, err)
	port, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "C22PEER ")))
	require.NoError(t, err, line)
	return cmd, port
}

func c22PeerGrant(t *testing.T, pid int) registrationLocalGrant {
	t.Helper()
	proc := fmt.Sprintf("/proc/%d", pid)
	ticks, err := registrationSourceTicks(proc)
	require.NoError(t, err)
	sub := registrationLocalSubject{PID: pid, UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks}
	for _, ns := range []struct {
		name string
		dst  *string
	}{{"mnt", &sub.MountNS}, {"net", &sub.NetNS}, {"pid", &sub.PIDNS}, {"user", &sub.UserNS}} {
		*ns.dst, err = os.Readlink(proc + "/ns/" + ns.name)
		require.NoError(t, err)
	}
	return registrationLocalGrant{Subject: sub}
}

func TestC22RegistrationSourceLivePeerGoneIsRefusal(t *testing.T) {
	if os.Getenv(c22PeerEnv) != "" {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		fmt.Printf("C22PEER %d\n", listener.Addr().(*net.TCPAddr).Port)
		select {}
	}
	image, err := os.Executable()
	require.NoError(t, err)
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "node"), 0o700))
	require.NoError(t, os.Symlink(image, filepath.Join(root, "node", "node")))
	argv := []string{"./node", "-test.run=^TestC22RegistrationSourceLivePeerGoneIsRefusal$", "-test.count=1"}
	role := registrationSourceRole{Argv: argv}

	// Each step is the peer read of one branch; n is the occurrence of that
	// path within one call (the start ticks are read twice).
	steps := []struct {
		name   string
		nr     uintptr
		suffix string
		n      int
	}{
		{"first-ticks", unix.SYS_OPENAT, "/stat", 1},
		{"namespace", unix.SYS_READLINKAT, "/ns/mnt", 1},
		{"status", unix.SYS_OPENAT, "/status", 1},
		{"image", unix.SYS_NEWFSTATAT, "/exe", 1},
		{"command", unix.SYS_OPENAT, "/cmdline", 1},
		{"listener", unix.SYS_OPENAT, "/net/tcp", 1},
		{"descriptors", unix.SYS_OPENAT, "/fd", 1},
		{"final-ticks", unix.SYS_OPENAT, "/stat", 2},
	}
	var got []c22PeerGone
	for _, step := range steps {
		peer, port := c22StartPeer(t, image, argv)
		grant := c22PeerGrant(t, peer.Process.Pid)
		// Control: the live peer is accepted as a peer role.
		live, err := registrationSourceLive(grant, role, root, port, false)
		require.NoError(t, err, step.name)
		require.NotEmpty(t, live)
		path := fmt.Sprintf("/proc/%d%s", peer.Process.Pid, step.suffix)
		var once sync.Once
		killed := false
		seen := 0
		decide := func(p string) (bool, *os.File) {
			if p != path {
				return false, nil
			}
			seen++
			if seen == step.n {
				once.Do(func() {
					_ = peer.Process.Kill()
					_ = peer.Wait()
					killed = true
				})
			}
			return false, nil
		}
		var faulted string
		err, _ = c20OnFilteredThread(step.nr, decide, func() error {
			var e error
			faulted, e = registrationSourceLive(grant, role, root, port, false)
			return e
		})
		r := c22PeerGone{Name: step.name, Killed: killed, Faulted: faulted, Exact: err == ErrRegistrationAckUnavailable,
			NodeLocal: vm.ClassOfDRWAError(err) == vm.DRWANodeLocal}
		if err != nil && !errors.Is(err, ErrRegistrationAckUnavailable) {
			r.Text = err.Error()
		} else if r.NodeLocal {
			r.Text = err.Error()
		}
		got = append(got, r)
	}
	var want []c22PeerGone
	for _, step := range steps {
		want = append(want, c22PeerGone{Name: step.name, Killed: true, Exact: true})
	}
	assert.Equal(t, want, got)
}
