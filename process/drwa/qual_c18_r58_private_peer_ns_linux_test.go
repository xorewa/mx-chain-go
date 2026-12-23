//go:build linux

package drwa

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/vm"
)

// c18PeerOutcome is the observable result of one private peer check, taken
// inside the namespace child and asserted by the parent.
type c18PeerOutcome struct {
	Class       string
	Unavailable bool
	NotExist    bool
	Execution   bool
	Text        string
}

func c18Outcome(err error) c18PeerOutcome {
	out := c18PeerOutcome{Unavailable: errors.Is(err, ErrRegistrationAckUnavailable), NotExist: errors.Is(err, os.ErrNotExist),
		Execution: errors.Is(err, vm.ErrDRWAExecution)}
	switch {
	case err == nil:
		out.Class = "accepted"
	case vm.ClassOfDRWAError(err) == vm.DRWANodeLocal:
		out.Class = "node-local"
	case vm.ClassOfDRWAError(err) == vm.DRWAPending:
		out.Class = "pending"
	default:
		out.Class = "deterministic"
	}
	if err != nil {
		out.Text = err.Error()
	}
	return out
}

// c18AwaitZombie waits until pid has exited and is not yet reaped.
func c18AwaitZombie(t *testing.T, pid int, path string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		require.NoError(t, err, "a zombie keeps its stat until reaped")
		fields := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
		if len(fields) > 0 && fields[0] == "Z" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("client %d did not exit", pid)
}

type c18PeerNSResult struct {
	Order []string
	Cases map[string]c18PeerOutcome
}

// The private peer is the registration ACK runner named by its exact grant.
// A runner that connected and then exited is never accepted: once reaped
// its start time cannot be read, and while it is a zombie its namespaces
// cannot be read. Both are this node's own failed local reads (block
// failing, the ACK refusal and the missing-process cause kept), never a
// positive peer. A live runner whose admitted image path has been removed
// from the release is refused the same way. The exact live runner is
// accepted before and after.
func TestC18R58PrivatePeerExitedRunnerAndRemovedImage(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		admission, client, grant := regackNSPrivateFixture(t)
		sock, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "/tmp/synthetic-c18-peer.sock"})
		require.NoError(t, err)
		defer sock.Close()
		result := c18PeerNSResult{Cases: map[string]c18PeerOutcome{}}
		record := func(name string, err error) {
			result.Order = append(result.Order, name)
			result.Cases[name] = c18Outcome(err)
		}
		accept := func(c *regackNSClient) *net.UnixConn {
			require.Equal(t, "dialed", c.do(t, "dial /tmp/synthetic-c18-peer.sock"))
			conn, err := sock.AcceptUnix()
			require.NoError(t, err)
			return conn
		}
		live := accept(client)
		record("accepted", registrationPrivatePeer(live, admission))
		_ = live.Close()
		require.Equal(t, "closed", client.do(t, "close"))

		// A runner with its own exact grant, connected, then exited.
		exiting := func(reap bool) error {
			runner := regackNSStartClient(t)
			g := grant
			g.Subject = regackNSSubject(t, runner.pid())
			regackNSWriteClientGrant(t, g)
			conn := accept(runner)
			defer conn.Close()
			_, err := io.WriteString(runner.in, "exit\n")
			require.NoError(t, err)
			require.NoError(t, runner.in.Close())
			proc := "/proc/" + strconv.Itoa(runner.pid())
			c18AwaitZombie(t, runner.pid(), proc+"/stat")
			if reap {
				_ = runner.cmd.Wait()
				_, statErr := os.Stat(proc)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
			got := registrationPrivatePeer(conn, admission)
			regackNSWriteClientGrant(t, grant)
			return got
		}
		record("runner-zombie", exiting(false))
		record("runner-reaped", exiting(true))

		// The admitted runner image path no longer exists; the live runner
		// keeps its own executable.
		conn := accept(client)
		regackNSUnmount(t, regackNSNode)
		require.NoError(t, os.Rename(regackNSNode, regackNSNode+".removed"))
		record("admitted-image-removed", registrationPrivatePeer(conn, admission))
		require.NoError(t, os.Rename(regackNSNode+".removed", regackNSNode))
		regackNSBindFile(t, "/proc/self/exe", regackNSNode)
		record("accepted-again", registrationPrivatePeer(conn, admission))
		_ = conn.Close()
		require.Equal(t, "closed", client.do(t, "close"))
		regackNSEmit(result)
		return
	}
	var result c18PeerNSResult
	regackNSSpawn(t, "", &result)
	require.Equal(t, []string{"accepted", "runner-zombie", "runner-reaped", "admitted-image-removed", "accepted-again"}, result.Order)
	require.Equal(t, "accepted", result.Cases["accepted"].Class)
	require.Equal(t, "accepted", result.Cases["accepted-again"].Class)
	for name, kind := range map[string]string{
		"runner-zombie":          "registration private peer namespace",
		"runner-reaped":          "registration source process stat",
		"admitted-image-removed": "registration private admitted image",
	} {
		got := result.Cases[name]
		require.Equal(t, "node-local", got.Class, name)
		require.True(t, got.Unavailable, name)
		require.True(t, got.Execution, name)
		require.True(t, got.NotExist, name)
		require.Contains(t, got.Text, kind, name)
	}
}

// c18DenySyscall installs a process-wide seccomp filter that fails exactly
// one system call with errno. It is irreversible, so it is the namespace
// child's final step before its result is emitted.
func c18DenySyscall(t *testing.T, nr uintptr, errno unix.Errno) {
	t.Helper()
	const allow = 0x7fff0000
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: uint32(nr)},
		{Code: unix.BPF_RET | unix.BPF_K, K: allow},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	require.Zero(t, e)
}

type c18StatFault struct {
	Before, After c18PeerOutcome
	IO            bool
}

// c18StatUnderFault describes one owned release directory, then the same
// descriptor once the filesystem query nr fails with EIO.
func c18StatUnderFault(t *testing.T, nr uintptr) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		dir := t.TempDir()
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		var got c18StatFault
		_, err = registrationSourceStat(fd)
		got.Before = c18Outcome(err)
		c18DenySyscall(t, nr, unix.EIO)
		_, err = registrationSourceStat(fd)
		got.After, got.IO = c18Outcome(err), errors.Is(err, unix.EIO)
		regackNSEmit(got)
		return
	}
	var got c18StatFault
	regackNSSpawn(t, "", &got)
	require.Equal(t, "accepted", got.Before.Class)
	require.Equal(t, "node-local", got.After.Class)
	require.True(t, got.After.Unavailable)
	require.True(t, got.After.Execution)
	require.True(t, got.IO, "the filesystem cause is kept")
}

// A release directory whose filesystem cannot be queried is this node's
// own failed read, never a release that is not read-only or not mounted.
func TestC18R58RegistrationSourceStatFilesystemFault(t *testing.T) {
	c18StatUnderFault(t, unix.SYS_FSTATFS)
}

// A release directory whose mount cannot be queried is this node's own
// failed read, never a different mount.
func TestC18R58RegistrationSourceStatMountFault(t *testing.T) {
	c18StatUnderFault(t, unix.SYS_STATX)
}
