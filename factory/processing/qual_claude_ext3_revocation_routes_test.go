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

// claudeRestartGapStopped records a fault and reports the stop requests and
// whether the save was held (owner entry 326: never a panic).
func claudeRestartGapStopped(e *drwaFinalityEvidence, cause error) (stops []string, held bool) {
	e.stopNode = func(description string) { stops = append(stops, description) }
	e.parkNativeWindow = func() { held = true }
	e.RecordNativeWindowFault(cause)
	return stops, held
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
		// Lane I2 I1: the site's vm creator; node-local with the cause kept.
		require.ErrorIs(t, n.e.windowFault, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(n.e.windowFault))
		require.Contains(t, n.e.windowFault.Error(), "native window retention: "+cause.Error())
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
		stops, held := claudeRestartGapStopped(n.e, cause)
		require.True(t, held, "the save is held: its native write never follows")
		require.Len(t, stops, 1)
		require.Contains(t, stops[0], "DRWA native window revocation is not durable")
		require.Contains(t, stops[0], cause.Error())
		stop := n.e.windowFault
		require.ErrorIs(t, stop, vm.ErrDRWAExecution)
		require.ErrorIs(t, stop, leveldb.ErrClosed)
		require.ErrorContains(t, stop, cause.Error())
		joined, ok := stop.(interface{ Unwrap() []error })
		require.True(t, ok)
		require.Len(t, joined.Unwrap(), 4)
		for _, c := range joined.Unwrap() {
			require.Error(t, c)
		}
		require.False(t, n.e.windowRevoked)
		later := errors.New("later rejected capture")
		_, heldAgain := claudeRestartGapStopped(n.e, later)
		require.True(t, heldAgain, "the next fault is held again because nothing is durably revoked")
		require.False(t, n.e.windowRevoked)
		require.Equal(t, stop, n.e.windowFault)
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
