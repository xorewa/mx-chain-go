package state_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// SP2-21 21.1 (P-05/IA-05): the pruning entries that the block processor
// leaves outside its native lease (PruneStateOnRollback, baseSync.go:2343;
// PruneTrieAsyncHeader, headersExecutor.go:414) reach the store only through
// CancelPrune and PruneTrie. Called while the store holds a staged mutation
// whose native revert failed, they change neither the journal, nor the
// current root, nor the staged value, nor the retained failure; the store
// still refuses to commit, and the permitted recovery from the committed root
// still reads the committed state. The pruned and cancelled roots are not the
// committed root, so no committed node is a pruning target here.
func TestQualSixSP221PruningBesideRetainedRollbackFailure(t *testing.T) {
	for _, handler := range []state.PruningHandler{
		state.NewPruningHandler(state.EnableDataRemoval),
		state.NewPruningHandler(state.DisableDataRemoval),
	} {
		adb, address, root := qualSP221CommittedStore(t)
		qualSP221Credit(t, adb, address, 5)
		require.Same(t, state.ErrSnapshotValueOutOfBounds, adb.RevertToSnapshot(adb.JournalLen()+1))
		failure := adb.RollbackFailure()
		require.ErrorIs(t, failure, state.ErrRollbackFailed)
		journal := adb.JournalLen()
		require.NotZero(t, journal)
		staged, err := adb.RootHash()
		require.NoError(t, err)
		require.NotEqual(t, root, staged)

		rolledBack, previous := bytes.Repeat([]byte{0x5a}, 32), bytes.Repeat([]byte{0x5b}, 32)
		adb.CancelPrune(previous, state.OldRoot)
		adb.PruneTrie(rolledBack, state.NewRoot, handler)
		adb.CancelPrune(root, state.OldRoot)
		adb.PruneTrie(previous, state.OldRoot, handler)

		require.Equal(t, journal, adb.JournalLen(), "pruning does not touch the journal")
		current, err := adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, staged, current, "pruning does not change the staged root")
		require.Equal(t, big.NewInt(15), qualSP221Balance(t, adb, address), "the staged mutation is neither kept nor undone")
		require.Same(t, failure, adb.RollbackFailure(), "the identical retained failure")
		committed, err := adb.Commit()
		require.Same(t, failure, err, "the store still refuses to commit")
		require.Nil(t, committed)

		require.NoError(t, adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		require.NoError(t, adb.RollbackFailure())
		require.Zero(t, adb.JournalLen())
		require.Equal(t, big.NewInt(10), qualSP221Balance(t, adb, address), "the committed state is still readable")
		recreated, err := adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, recreated)
	}
}
