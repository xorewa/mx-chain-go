//go:build linux

package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/vm"
)

// C20 (independent R3 check, TEST ONLY, scratch worktree).
//
// registrationPrivatePeer (registrationAckPrivate_linux.go:180-275): the
// blocks that production reaches only when the runner, its release or
// procfs changes between two reads of the same call are reachable, and each
// is made deterministic here inside the standing private user+mount
// namespace harness, with the exact admitted runner connected. The genuine
// peer is accepted before and after. Each case repeats the same call on one
// locked thread with a seccomp user-notification filter whose supervisor
// fails (EIO) or substitutes exactly one named read; every other call of
// that kind continues unchanged (c20OnFilteredThread, c20Nth). The
// peer-credential case fails every getsockopt of that thread (errno filter).

type c20PeerOutcome struct {
	NodeLocal, Exact, Unavailable, EIO bool
	Text                               string
	Failed                             []string
}

type c20PeerResult struct {
	Order    []string
	Accepted map[string]bool
	Cases    map[string]c20PeerOutcome
}

func c20PeerOutcomeOf(err error, failed []string) c20PeerOutcome {
	out := c20PeerOutcome{NodeLocal: vm.ClassOfDRWAError(err) == vm.DRWANodeLocal, Exact: err == ErrRegistrationAckUnavailable,
		Unavailable: errors.Is(err, ErrRegistrationAckUnavailable), EIO: errors.Is(err, unix.EIO), Failed: failed}
	if err != nil {
		out.Text = err.Error()
	}
	return out
}

var c20PeerKinds = map[string]string{
	"peer-credentials": "registration private peer credentials",
	"release-reopen":   "registration private peer release",
	"self-ns":          "registration private self namespace",
	"image":            "registration private peer image",
	"command":          "registration private peer command",
	"script":           "registration private digest read",
	"ticks-reread":     "registration source process stat",
}

func TestC20R3PrivatePeerSyscallSeams(t *testing.T) {
	order := []string{"peer-credentials", "release-reopen", "self-ns", "image", "command", "script", "ticks-reread", "pid-reuse"}
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		admission, client, _ := regackNSPrivateFixture(t)
		sock, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: "/tmp/synthetic-c20-peer.sock"})
		require.NoError(t, err)
		defer sock.Close()
		require.Equal(t, "dialed", client.do(t, "dial /tmp/synthetic-c20-peer.sock"))
		conn, err := sock.AcceptUnix()
		require.NoError(t, err)
		defer conn.Close()
		proc := fmt.Sprintf("/proc/%d", client.pid())

		// The same runner's stat with another start time: what a reused PID shows.
		stat, err := os.ReadFile(proc + "/stat")
		require.NoError(t, err)
		end := bytes.LastIndexByte(stat, ')')
		fields := strings.Fields(string(stat[end+1:]))
		fields[19] = fmt.Sprint(fields[19] + "1")
		reused, err := os.CreateTemp("/tmp", "c20-reused-stat")
		require.NoError(t, err)
		_, err = reused.WriteString(string(stat[:end+1]) + " " + strings.Join(fields, " ") + "\n")
		require.NoError(t, err)
		_, err = reused.Seek(0, 0)
		require.NoError(t, err)

		seams := map[string]struct {
			nr     uintptr
			decide func(string) (bool, *os.File)
		}{
			// 197-199: getsockopt(SO_PEERCRED) itself fails, as it does when a
			// host LSM denies the socket option (security_socket_getsockopt);
			// nothing else in the call uses getsockopt (errno filter).
			"peer-credentials": {unix.SYS_GETSOCKOPT, nil},
			// The context read opens the release first (2nd open is line 203).
			"release-reopen": {unix.SYS_OPENAT, c20Nth(registrationSourceRelease, 2, nil)},
			"self-ns":        {unix.SYS_READLINKAT, c20Nth("/proc/self/ns/mnt", 1, nil)},
			"image":          {unix.SYS_NEWFSTATAT, c20Nth(proc+"/exe", 1, nil)},
			"command":        {unix.SYS_OPENAT, c20Nth(proc+"/cmdline", 1, nil)},
			// The context read digests the script first (2nd open is line 260).
			"script": {unix.SYS_OPENAT, c20Nth(admission.script, 2, nil)},
			// The start time is read at 225 and again at 267.
			"ticks-reread": {unix.SYS_OPENAT, c20Nth(proc+"/stat", 2, nil)},
			"pid-reuse":    {unix.SYS_OPENAT, c20Nth(proc+"/stat", 2, reused)},
		}
		result := c20PeerResult{Accepted: map[string]bool{}, Cases: map[string]c20PeerOutcome{}}
		result.Accepted["before"] = registrationPrivatePeer(conn, admission) == nil
		for _, name := range order {
			seam := seams[name]
			err, failed := c20OnFilteredThread(seam.nr, seam.decide, func() error { return registrationPrivatePeer(conn, admission) })
			result.Order = append(result.Order, name)
			result.Cases[name] = c20PeerOutcomeOf(err, failed)
		}
		result.Accepted["after"] = registrationPrivatePeer(conn, admission) == nil
		require.Equal(t, "closed", client.do(t, "close"))
		regackNSEmit(result)
		return
	}
	var result c20PeerResult
	regackNSSpawn(t, "", &result)
	require.Equal(t, order, result.Order)
	require.True(t, result.Accepted["before"], "control: the genuine peer is accepted first")
	require.True(t, result.Accepted["after"], "the genuine peer is accepted again")
	for _, name := range order {
		got := result.Cases[name]
		if name != "peer-credentials" {
			require.Len(t, got.Failed, 1, "%s: exactly one named read was changed: %v", name, got.Failed)
		}
		if name == "pid-reuse" {
			require.True(t, got.Exact, "%s: another start time is the deterministic refusal: %s", name, got.Text)
			continue
		}
		require.True(t, got.NodeLocal, "%s: %s", name, got.Text)
		require.True(t, got.Unavailable, "%s: %s", name, got.Text)
		require.True(t, got.EIO, "%s: the failed read keeps its cause: %s", name, got.Text)
		require.Contains(t, got.Text, c20PeerKinds[name], name)
	}
}
