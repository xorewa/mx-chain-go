//go:build linux && amd64

package processing

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDRWAOriginalOutputIdentityParentSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native chain")
	identityPath, err := drwaIdentityPath(path)
	require.NoError(t, err)

	t.Run("new native ancestor must sync before opening its child", func(t *testing.T) {
		filterX20KernelCall(t, unix.SYS_FSYNC, nil, unix.EIO)
		alias, directory, err := openDRWAIdentityDirectory(identityPath)
		require.ErrorIs(t, err, unix.EIO)
		require.Empty(t, alias)
		require.Nil(t, directory)
		require.DirExists(t, path)
		require.NoDirExists(t, identityPath)
	})

	t.Run("new identity directory must sync its containing directory", func(t *testing.T) {
		filterX20KernelCall(t, unix.SYS_FSYNC, nil, unix.ENOSPC)
		alias, directory, err := openDRWAIdentityDirectory(identityPath)
		require.ErrorIs(t, err, unix.ENOSPC)
		require.Empty(t, alias)
		require.Nil(t, directory)
		require.DirExists(t, identityPath)
		require.NoFileExists(t, filepath.Join(identityPath, "CURRENT"))
	})

	alias, directory, err := openDRWAIdentityDirectory(identityPath)
	require.NoError(t, err)
	require.NotEmpty(t, alias)
	require.NoError(t, directory.close())
}
