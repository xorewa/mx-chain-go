//go:build linux

package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualR57OriginalBackingStoreRequiresObservation(t *testing.T) {
	dir := t.TempDir()
	mount, err := readOriginalDirectory(dir)
	require.NoError(t, err)
	// A local directory observation is not a role grant. Its contents may
	// change after genesis without altering the backing directory itself.
	contents := []byte("ordinary retained data")
	path := filepath.Join(dir, "data")
	require.NoError(t, os.WriteFile(path, contents, 0600))
	observation := &acquiredDRWAOriginal{path: dir, store: mount}
	require.NoError(t, checkOriginalBackingStore(observation))
	require.ErrorIs(t, checkOriginalBackingStore(nil), drwa.ErrDeploymentIdentity)
	require.NoError(t, checkOriginalBackingStore(observation))
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, contents, after)
	afterMount, err := readOriginalDirectory(dir)
	require.NoError(t, err)
	require.Equal(t, mount, afterMount)
}
