//go:build linux

package drwa

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/vm"
)

func c18RequireLocalReadFault(t *testing.T, err, cause error, kind string) {
	t.Helper()
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, err, cause)
	require.ErrorContains(t, err, kind)
}

// A release directory or record that this process does not own is refused
// as the public ACK refusal before any further read: it is a fact of the
// local files, never a read fault.
func TestC18R58RegistrationSourceStatRefusesForeignOwner(t *testing.T) {
	var st unix.Stat_t
	require.NoError(t, unix.Stat("/", &st))
	if int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid() {
		t.Skip("the root directory is owned by this process identity")
	}
	got, err := registrationSourceDirectory("/")
	require.Same(t, ErrRegistrationAckUnavailable, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Zero(t, got)

	// The same directory owned by this process is described exactly.
	own := t.TempDir()
	got, err = registrationSourceDirectory(own)
	require.NoError(t, err)
	require.NoError(t, unix.Stat(own, &st))
	require.Equal(t, uint64(st.Ino), got.inode)
	require.Equal(t, uint64(st.Dev), got.device)
	require.NotZero(t, got.mount)
}

// A record the release directory does not hold, or holds as a link, fails
// its own open: a local read fault carrying the refusal and the exact errno.
func TestC18R58RegistrationSourceRecordOpenFaults(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "grant.json"), []byte("{}\n"), 0o644))
	require.NoError(t, os.Symlink("grant.json", filepath.Join(dir, "linked.json")))
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	info, err := registrationSourceStat(fd)
	require.NoError(t, err)
	var out map[string]any

	raw, err := registrationSourceRecord(fd, info.mount, "absent.json", &out)
	require.Nil(t, raw)
	c18RequireLocalReadFault(t, err, syscall.ENOENT, "registration source record")
	raw, err = registrationSourceRecord(fd, info.mount, "linked.json", &out)
	require.Nil(t, raw)
	c18RequireLocalReadFault(t, err, syscall.ELOOP, "registration source record")

	// The present record on a writable mount is the deterministic refusal.
	raw, err = registrationSourceRecord(fd, info.mount, "grant.json", &out)
	require.Nil(t, raw)
	require.Same(t, ErrRegistrationAckUnavailable, err)

	// A record another identity owns is refused by its own stat, before its
	// mount or bytes are considered.
	var st unix.Stat_t
	if unix.Stat("/etc/passwd", &st) != nil || int(st.Uid) == os.Geteuid() {
		t.Skip("no readable record owned by another identity")
	}
	etc, err := unix.Open("/etc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(etc)
	raw, err = registrationSourceRecord(etc, info.mount, "passwd", &out)
	require.Nil(t, raw)
	require.Same(t, ErrRegistrationAckUnavailable, err)
}

// A digest input the process cannot read is a local read fault, not a
// mismatch: the caller must not treat an unreadable file as a different one.
func TestC18R58RegistrationPrivateDigestUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path := filepath.Join(dir, "script.mjs")
	require.NoError(t, os.WriteFile(path, []byte("synthetic"), 0o600))
	const digest = "b5f3c9b2e9d2b7f1c6a1f9e93f0b5e5c3d9bd7c8e1e1a8b5b0c6a6c5d4e3f2a1"
	matched, err := registrationPrivateDigestRead(path, digest)
	require.NoError(t, err)
	require.False(t, matched)
	require.NoError(t, os.Chmod(path, 0))
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	matched, err = registrationPrivateDigestRead(path, digest)
	require.False(t, matched)
	c18RequireLocalReadFault(t, err, syscall.EACCES, "registration private digest read")
	require.False(t, registrationPrivateDigest(path, digest))
}

func c18SelfSubject(t *testing.T, pid int) registrationLocalSubject {
	t.Helper()
	proc := fmt.Sprintf("/proc/%d", pid)
	ticks, err := registrationSourceTicks(proc)
	require.NoError(t, err)
	link := func(name string) string {
		t.Helper()
		got, err := os.Readlink("/proc/self/ns/" + name)
		require.NoError(t, err)
		return got
	}
	return registrationLocalSubject{PID: pid, UID: os.Geteuid(), GID: os.Getegid(), StartTicks: ticks,
		MountNS: link("mnt"), NetNS: link("net"), PIDNS: link("pid"), UserNS: link("user")}
}

// The live source check of a role process. A process whose image is not
// the installed node is refused as a fact. An exited peer is also refused,
// whether it is still a zombie or has been reaped.
func TestC18R58RegistrationSourceLiveImageAndExitedProcess(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "node"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "node", "node"), []byte("synthetic other image"), 0o700))
	self := registrationLocalGrant{Subject: c18SelfSubject(t, os.Getpid())}
	got, err := registrationSourceLive(self, registrationSourceRole{Argv: os.Args}, root, 0, true)
	require.Same(t, ErrRegistrationAckUnavailable, err)
	require.Empty(t, got)

	image, err := os.Executable()
	require.NoError(t, err)
	child := exec.Command(image, "-test.run=^$")
	require.NoError(t, child.Start())
	reaped := false
	defer func() {
		if !reaped {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	proc := fmt.Sprintf("/proc/%d", child.Process.Pid)
	c18AwaitZombie(t, child.Process.Pid, proc+"/stat")
	exited := registrationLocalGrant{Subject: c18SelfSubject(t, child.Process.Pid)}
	got, err = registrationSourceLive(exited, registrationSourceRole{Argv: child.Args}, root, 0, false)
	require.Empty(t, got)
	require.Same(t, ErrRegistrationAckUnavailable, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, child.Wait())
	reaped = true
	got, err = registrationSourceLive(exited, registrationSourceRole{Argv: child.Args}, root, 0, false)
	require.Empty(t, got)
	require.Same(t, ErrRegistrationAckUnavailable, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, os.ErrNotExist)
}
