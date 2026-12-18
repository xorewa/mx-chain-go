package processing

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// Base-visible behaviour of owner entry 326, clause 7 ("never a panic"): a
// revocation that no store can hold must stop the node in a controlled way.
func TestClaudeExt4Entry326NonDurableRevocationDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	n, err := claudeExt4Open(t, dir, true)
	require.NoError(t, err)
	require.NoError(t, n.chain.CloseAll())
	holder, err := leveldb.OpenFile(filepath.Join(dir, nativeWindowDirectory), &opt.Options{ErrorIfMissing: true})
	require.NoError(t, err)
	defer func() { _ = holder.Close() }()
	held := false
	n.e.parkNativeWindow = func() { held = true }
	require.NotPanics(t, func() { n.e.RecordNativeWindowFault(errors.New("rejected native capture")) })
	require.True(t, held, "the save is held instead")
	require.True(t, n.e.stopRequested)
}
