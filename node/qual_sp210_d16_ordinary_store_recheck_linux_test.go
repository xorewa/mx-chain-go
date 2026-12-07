//go:build linux

package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryDirectoryRecheck(t *testing.T) {
	// Private test directory only. This is the package-level recheck of
	// directory availability, not acquisition, mounting or deployment.
	path := t.TempDir()
	store, err := readOriginalDirectory(path)
	require.NoError(t, err)
	fixture := &acquiredDRWAOriginal{path: path, store: store}
	require.NoError(t, recheckOriginalStore(fixture))

	name := filepath.Join(path, "editor-note")
	require.NoError(t, os.WriteFile(name, []byte("ordinary test file"), 0600))
	require.Error(t, recheckOriginalStore(fixture))
	readback, err := os.ReadFile(name)
	require.NoError(t, err)
	require.Equal(t, []byte("ordinary test file"), readback)
	require.NoError(t, os.Remove(name))
	require.NoError(t, recheckOriginalStore(fixture))
}
