package processing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"encoding/binary"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func claudeRestartGapCapacity(entries int) []byte {
	capacity := binary.BigEndian.AppendUint64([]byte{2}, 8192)
	return binary.BigEndian.AppendUint64(capacity, uint64(entries))
}

func claudeRestartGapWitness(t *testing.T, dir string) []byte {
	t.Helper()
	db, err := leveldb.OpenFile(filepath.Join(dir, nativeWindowDirectory), &opt.Options{ErrorIfMissing: true, ReadOnly: true})
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	value, err := db.Get(nativeWindowContinuityKey, nil)
	require.NoError(t, err)
	return value
}

func claudeRestartGapStopped(e *drwaFinalityEvidence, cause error) (value interface{}) {
	defer func() { value = recover() }()
	e.RecordNativeWindowFault(cause)
	return nil
}

// In-process coverage of each revocation route; the crash points above run
// the same routes across real process exits.
func TestQualClaudeEXT3RestartGapRevocationRoutes(t *testing.T) {
	maxFiles := qualEvidenceDBConfig().MaxOpenFiles
	cause := errors.New("rejected native capture")
	t.Run("history holds the revocation", func(t *testing.T) {
		dir := t.TempDir()
		n := claudeRestartGapOpen(t, dir, true, 16, true)
		require.NoError(t, n.e.installNativeWindow(n.startup, maxFiles))
		n.e.RecordNativeWindowFault(cause)
		require.True(t, n.e.windowRevoked)
		require.EqualError(t, n.e.windowFault, vm.ErrDRWAExecution.Error()+": native window retention: "+cause.Error())
		fault := n.e.windowFault
		n.e.RecordNativeWindowFault(errors.New("later fault"))
		require.Same(t, fault, n.e.windowFault)
		require.NoError(t, n.chain.CloseAll())
		require.Empty(t, claudeRestartGapWitness(t, dir))
	})
	t.Run("the reopened released history holds a late revocation", func(t *testing.T) {
		dir := t.TempDir()
		n := claudeRestartGapOpen(t, dir, true, 16, false)
		require.NoError(t, n.e.installNativeWindow(n.startup, maxFiles))
		require.NoError(t, n.chain.CloseAll())
		require.Equal(t, claudeRestartGapCapacity(16), claudeRestartGapWitness(t, dir))
		n.e.RecordNativeWindowFault(cause)
		require.True(t, n.e.windowRevoked)
		require.ErrorIs(t, n.e.windowFault, leveldb.ErrClosed)
		require.Empty(t, claudeRestartGapWitness(t, dir))
	})
	t.Run("no durable store stops and every later fault stops again", func(t *testing.T) {
		dir := t.TempDir()
		n := claudeRestartGapOpen(t, dir, true, 16, false)
		require.NoError(t, n.e.installNativeWindow(n.startup, maxFiles))
		require.NoError(t, n.chain.CloseAll())
		holder, err := leveldb.OpenFile(filepath.Join(dir, nativeWindowDirectory), &opt.Options{ErrorIfMissing: true})
		require.NoError(t, err)
		first := claudeRestartGapStopped(n.e, cause)
		require.NotNil(t, first)
		stop, ok := first.(error)
		require.True(t, ok)
		require.ErrorIs(t, stop, vm.ErrDRWAExecution)
		require.ErrorIs(t, stop, leveldb.ErrClosed)
		require.ErrorContains(t, stop, cause.Error())
		joined, ok := stop.(interface{ Unwrap() []error })
		require.True(t, ok)
		require.Len(t, joined.Unwrap(), 4)
		for _, c := range joined.Unwrap() {
			require.Error(t, c)
		}
		require.Same(t, first, interface{}(n.e.windowFault))
		require.False(t, n.e.windowRevoked)
		later := errors.New("later rejected capture")
		second := claudeRestartGapStopped(n.e, later)
		require.NotNil(t, second)
		require.ErrorIs(t, second.(error), later)
		require.False(t, n.e.windowRevoked)
		require.Same(t, first, interface{}(n.e.windowFault))
		require.NoError(t, holder.Close())
		// Once the history can be reopened the retried revocation holds.
		n.e.RecordNativeWindowFault(later)
		require.True(t, n.e.windowRevoked)
		require.Empty(t, claudeRestartGapWitness(t, dir))
	})
	t.Run("direct store transitions", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, nativeWindowDirectory)
		store, err := openNativeWindowStore(path, 32, nativeWindowLimits{bytes: 8192, entries: 16}, 1, true, nil)
		require.NoError(t, err)
		require.Equal(t, errNativeWindowRevocation, store.revokeClosed())
		require.NoError(t, store.revoke())
		require.NoError(t, store.Close())
		require.Equal(t, leveldb.ErrClosed, store.revoke())
		require.NoError(t, store.revokeClosed())
		require.Empty(t, claudeRestartGapWitness(t, dir))
		require.NoError(t, os.RemoveAll(path))
		require.Error(t, store.revokeClosed())
	})
}
