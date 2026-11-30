package node

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): statOriginalMount, 11/13. The two uncovered returns are L61-63
// (Fstatfs fails after Fstat succeeded on the same descriptor) and L66-68
// (statx gives no mount id). MEASURED here over every kind of descriptor a
// process can hold - a regular file, a directory, a pipe, a socket, a memfd, a
// proc file and a closed descriptor - on this kernel: an open descriptor that
// Fstat accepts is accepted by Fstatfs and given a mount id by statx, and a
// closed one is refused by Fstat first. Evidence for the per-line proof (owner
// decision 114 item 1). The behaviour held: a descriptor of the caller's own
// directory is read with its mount; a file where a directory is required, or
// a closed descriptor, is refused.
func TestQualCICovStatOriginalMountOverEveryDescriptorKind(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	open := func(path string, flags int) int {
		fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0)
		require.NoError(t, err, path)
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	pipe := make([]int, 2)
	require.NoError(t, unix.Pipe2(pipe, unix.O_CLOEXEC))
	t.Cleanup(func() { _ = unix.Close(pipe[0]); _ = unix.Close(pipe[1]) })
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) })
	memfd, err := unix.MemfdCreate("ci-cov", unix.MFD_CLOEXEC)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(memfd) })

	kinds := map[string]int{
		"a regular file": open(file, unix.O_RDONLY),
		"a pipe":         pipe[0],
		"a socket":       pair[0],
		"a memfd":        memfd,
		"a proc file":    open("/proc/self/status", unix.O_RDONLY),
	}
	for name, fd := range kinds {
		mount, err := statOriginalMount(fd, false)
		require.NoError(t, err, "%s: Fstatfs and statx answer for a descriptor Fstat accepts", name)
		// MEASURED: statx reports STATX_MNT_ID for every kind; its value is 0
		// for a memfd on this kernel (logged, not asserted).
		t.Logf("CI-COV statOriginalMount %s: mount id %d", name, mount.mount)
		if name == "a regular file" || name == "a proc file" {
			require.NotZero(t, mount.mount, "%s: statx gives the mount id", name)
		}
		_, err = statOriginalMount(fd, true)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity, "%s: not a directory", name)
	}
	d := open(dir, unix.O_RDONLY|unix.O_DIRECTORY)
	mount, err := statOriginalMount(d, true)
	require.NoError(t, err, "the caller's own directory")
	require.NotZero(t, mount.mount)

	closed := open(file, unix.O_RDONLY)
	require.NoError(t, unix.Close(closed))
	_, err = statOriginalMount(closed, false)
	require.True(t, errors.Is(err, unix.EBADF), "a closed descriptor is refused by Fstat first: %v", err)
}
