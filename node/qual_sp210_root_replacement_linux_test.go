//go:build linux

package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// A fresh empty directory at the same pathname is not the acquired original
// backing store. The grant must stay bound to the observed device/inode/mount.
func TestQualSP210OriginalBackingStoreReplacementRefuses(t *testing.T) {
	base := t.TempDir()
	selected := filepath.Join(base, "selected")
	require.NoError(t, os.Mkdir(selected, 0700))
	observed, err := readOriginalDirectory(selected)
	require.NoError(t, err)
	grant := &acquiredDRWAOriginal{path: selected, store: observed}
	require.NoError(t, checkOriginalBackingStore(grant))

	parked := filepath.Join(base, "parked")
	require.NoError(t, os.Rename(selected, parked))
	require.NoError(t, os.Mkdir(selected, 0700))
	replacement, err := readOriginalDirectory(selected)
	require.NoError(t, err)
	require.NotEqual(t, observed, replacement)
	require.ErrorIs(t, checkOriginalBackingStore(grant), drwa.ErrDeploymentIdentity)
	require.ErrorIs(t, recheckOriginalStore(grant), drwa.ErrDeploymentIdentity)
}
