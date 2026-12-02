//go:build linux

package node

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The mount observation is read-only and identifies the descriptor, not
// a pathname. Verify the mount ID against the kernel's fdinfo record and
// the device/inode against file.Stat, for both supported descriptor kinds.
func TestQualF5StatOriginalMountObservesExactDescriptor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ordinary")
	require.NoError(t, os.WriteFile(path, []byte("ordinary"), 0600))
	for _, c := range []struct {
		path string
		dir  bool
	}{{dir, true}, {path, false}} {
		f, err := os.Open(c.path)
		require.NoError(t, err)
		fd := int(f.Fd())
		info, err := f.Stat()
		require.NoError(t, err)
		st := info.Sys().(*syscall.Stat_t)
		raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
		require.NoError(t, err)
		var mount uint64
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "mnt_id:" {
				mount, err = strconv.ParseUint(fields[1], 10, 64)
				require.NoError(t, err)
			}
		}
		require.NotZero(t, mount)
		got, err := statOriginalMount(fd, c.dir)
		require.NoError(t, err)
		require.Equal(t, originalMount{device: uint64(st.Dev), inode: uint64(st.Ino), mount: mount, readonly: false}, got)
		if !c.dir {
			got, err = statOriginalMount(fd, true)
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			require.Equal(t, originalMount{}, got)
		}
		require.NoError(t, f.Close())
	}
	got, err := statOriginalMount(-1, false)
	require.ErrorIs(t, err, unix.EBADF)
	require.Equal(t, originalMount{}, got)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, []byte("ordinary"), after)
}
