//go:build linux

package drwa

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Test only actual local process metadata. An ordinary process listening on a
// loopback socket is not a sealed original node or an authorized role.
func TestQualR57RegistrationLiveOrdinaryProcessUnavailable(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	ticks, err := registrationSourceTicks("/proc/self")
	require.NoError(t, err)
	require.Positive(t, ticks)
	link := func(name string) string {
		t.Helper()
		got, err := os.Readlink("/proc/self/ns/" + name)
		require.NoError(t, err)
		return got
	}
	observed := registrationLocalSubject{
		PID: os.Getpid(), UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks,
		MountNS: link("mnt"), NetNS: link("net"), PIDNS: link("pid"), UserNS: link("user"),
	}
	// There is no installed node in this ordinary temporary directory, no
	// admitted manifest, and no grant is written to disk.
	ordinary := t.TempDir()
	got, err := registrationSourceLive(registrationLocalGrant{}, registrationSourceRole{}, ordinary, port, true)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
	got, err = registrationSourceLive(registrationLocalGrant{Subject: observed}, registrationSourceRole{}, ordinary, port, true)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)

	// Refusal does not affect the unrelated live listener.
	client, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	server, err := listener.Accept()
	require.NoError(t, err)
	defer server.Close()
	require.Equal(t, client.LocalAddr().String(), server.RemoteAddr().String())
}

// Test-only ordinary peer. It uses a real loopback TCP listener and stays
// alive until its owning test closes stdin. It never opens a DRWA listener,
// installs a release or produces registration evidence.
func registrationOrdinaryMetadataPeer(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	_, err = fmt.Fprintln(os.Stdout, listener.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, os.Stdin)
	require.NoError(t, err)
}

// Exercise the process-liveness observation in isolation. Expected metadata
// comes from this test's actual child and immutable local executable, not an
// admitted release. No system role grant or private service is created.
func TestQualR57RegistrationLiveOwnedOrdinaryPeer(t *testing.T) {
	if os.Getenv("DRWA_R57_TEST_ORDINARY_METADATA_PEER") == "1" {
		registrationOrdinaryMetadataPeer(t)
		return
	}
	root := t.TempDir()
	dir := filepath.Join(root, "node")
	require.NoError(t, os.Mkdir(dir, 0700))
	image, err := os.Executable()
	require.NoError(t, err)
	peer := filepath.Join(dir, "node")
	require.NoError(t, os.Link(image, peer))

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, peer, "-test.run=^TestQualR57RegistrationLiveOwnedOrdinaryPeer$")
	child.Dir = dir
	child.Args[0] = "./node"
	child.Env = append(os.Environ(), "DRWA_R57_TEST_ORDINARY_METADATA_PEER=1")
	output, err := child.StdoutPipe()
	require.NoError(t, err)
	input, err := child.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, child.Start())
	waited := false
	defer func() {
		_ = input.Close()
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	line, err := bufio.NewReader(output).ReadString('\n')
	require.NoError(t, err)
	port, err := strconv.Atoi(strings.TrimSpace(line))
	require.NoError(t, err)
	require.Positive(t, port)
	proc := fmt.Sprintf("/proc/%d", child.Process.Pid)
	ticks, err := registrationSourceTicks(proc)
	require.NoError(t, err)
	link := func(name string) string {
		t.Helper()
		got, err := os.Readlink(proc + "/ns/" + name)
		require.NoError(t, err)
		return got
	}
	sub := registrationLocalSubject{
		PID: child.Process.Pid, UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks,
		MountNS: link("mnt"), NetNS: link("net"), PIDNS: link("pid"), UserNS: link("user"),
	}
	metadata := registrationLocalGrant{Subject: sub}
	role := registrationSourceRole{Argv: child.Args}
	got, err := registrationSourceLive(metadata, role, root, port, false)
	require.NoError(t, err)
	prefix := fmt.Sprintf("%d:%d:", sub.PID, ticks)
	require.True(t, strings.HasPrefix(got, prefix))
	inode, err := strconv.ParseUint(strings.TrimPrefix(got, prefix), 10, 64)
	require.NoError(t, err)
	require.Positive(t, inode)
	t.Run("admitted image replacement refuses the live peer", func(t *testing.T) {
		require.NoError(t, os.Remove(peer))
		require.NoError(t, os.WriteFile(peer, []byte("SYNTHETIC-FIXTURE: replaced image"), 0o700))
		defer func() {
			require.NoError(t, os.Remove(peer))
			require.NoError(t, os.Link(image, peer))
		}()
		observed, e := registrationSourceLive(metadata, role, root, port, false)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
		require.Empty(t, observed)
	})
	// An incomplete metadata observation cannot establish liveness.
	incomplete := metadata
	incomplete.Subject.NetNS = ""
	got, err = registrationSourceLive(incomplete, role, root, port, false)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
	// A real listening socket owned by the test process, not by the
	// child, is not an observation of the child's listener.
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	otherPort := other.Addr().(*net.TCPAddr).Port
	defer other.Close()
	got, err = registrationSourceLive(metadata, role, root, otherPort, false)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
	require.NoError(t, other.Close())
	got, err = registrationSourceLive(metadata, role, root, otherPort, false)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
	t.Run("ordinary IPv6 listener is not the IPv4 role", func(t *testing.T) {
		v6, e := net.Listen("tcp6", "[::1]:0")
		if e != nil {
			t.Skipf("host has no IPv6 loopback listener: %v", e)
		}
		defer v6.Close()
		observed, e := registrationSourceLive(metadata, role, root, v6.Addr().(*net.TCPAddr).Port, false)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Empty(t, observed)
	})
	// The parent's actual command line is not the child's runtime.
	got, err = registrationSourceLive(metadata, registrationSourceRole{Argv: os.Args}, root, port, false)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
	// A peer observation cannot be treated as a self observation.
	got, err = registrationSourceLive(metadata, role, root, port, true)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
	require.NoError(t, input.Close())
	err = child.Wait()
	waited = true
	require.NoError(t, err)
	// The same original metadata is unavailable after the real child exits.
	got, err = registrationSourceLive(metadata, role, root, port, false)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, got)
}

// The local owning observer and the metachain self role are separate.
func TestQualR57RegistrationLocalRoleScope(t *testing.T) {
	source := &registrationLocalSource{database: t.TempDir()}
	role, err := source.authorizeRole(0, true)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, privateRegistrationRole{}, role)
	require.ErrorIs(t, source.authorizeOwningShard(3), ErrRegistrationAckUnavailable)
}
