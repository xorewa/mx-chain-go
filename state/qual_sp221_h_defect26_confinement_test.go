package state_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// DEFECTS item 26 (owner decision entry 79, point 17: "Confine to DRWA
// nodes"), the paired case on the store itself. The same sequence - a
// committed store, a write, a revert that fails with a native error, a
// commit - on two stores:
//
//   - the store of a node that does not enforce DRWA (the switch never
//     called): upstream's behaviour exactly. The caller gets the native
//     error; the store keeps no status; the commit is NOT refused and commits
//     what the journal holds, as upstream's store does.
//   - the store of a node that enforces DRWA (EnforceRollbackFailure called
//     at construction): P-05's refusal. The caller gets the same native
//     error; the store keeps the failure; the commit is refused with it and
//     the committed root is unchanged; recreating the trie from the committed
//     root clears it and the store commits again.
func TestQualSP221RollbackStatusIsConfinedToEnforcingStores(t *testing.T) {
	address := make([]byte, 32)
	address[31] = 9
	build := func(enforcing bool) (*state.AccountsDB, []byte) {
		adb := integrationtests.CreateInMemoryShardAccountsDB()
		if enforcing {
			adb.EnforceRollbackFailure()
		}
		qualSP221Credit(t, adb, address, 10)
		root, err := adb.Commit()
		require.NoError(t, err)
		return adb, root
	}

	ordinary, ordinaryRoot := build(false)
	qualSP221Credit(t, ordinary, address, 2)
	require.Same(t, state.ErrSnapshotValueOutOfBounds, ordinary.RevertToSnapshot(ordinary.JournalLen()+1))
	require.NoError(t, ordinary.RollbackFailure(), "an ordinary store keeps no status")
	committed, err := ordinary.Commit()
	require.NoError(t, err, "and refuses no commit")
	require.NotEqual(t, ordinaryRoot, committed, "it commits what its journal holds, as upstream does")
	require.Equal(t, big.NewInt(12), qualSP221Balance(t, ordinary, address))

	enforcing, enforcingRoot := build(true)
	require.Equal(t, ordinaryRoot, enforcingRoot, "the switch changes no state")
	qualSP221Credit(t, enforcing, address, 2)
	require.Same(t, state.ErrSnapshotValueOutOfBounds, enforcing.RevertToSnapshot(enforcing.JournalLen()+1), "the caller's result is the native one on both")
	failure := enforcing.RollbackFailure()
	require.ErrorIs(t, failure, state.ErrRollbackFailed)
	require.ErrorIs(t, failure, state.ErrSnapshotValueOutOfBounds)
	refused, err := enforcing.Commit()
	require.ErrorIs(t, err, state.ErrRollbackFailed)
	require.Nil(t, refused)
	require.NoError(t, enforcing.RevertToSnapshot(0))
	require.NoError(t, enforcing.RollbackFailure())
	again, err := enforcing.Commit()
	require.NoError(t, err)
	require.Equal(t, enforcingRoot, again)

	// A revert that succeeds leaves both alike.
	for _, adb := range []*state.AccountsDB{ordinary, enforcing} {
		snapshot := adb.JournalLen()
		qualSP221Credit(t, adb, address, 5)
		require.NoError(t, adb.RevertToSnapshot(snapshot))
		require.NoError(t, adb.RollbackFailure())
	}
}

// qualD26ClosingEntry is a journal entry whose undo fails as an entry's does
// while the node's storage is closing.
type qualD26ClosingEntry struct{}

func (qualD26ClosingEntry) Revert() (vmcommon.AccountHandler, error) { return nil, core.ErrDBIsClosed }
func (qualD26ClosingEntry) IsInterfaceNil() bool                     { return false }

// The owner's first detail of DEFECTS item 26: a revert that fails because
// the storage is closing ("the closing error at shutdown"). The failure is
// the store's own: a journal entry's undo returns the storage's closing error.
//
//   - a store of a node without DRWA: upstream's behaviour - the caller gets
//     the closing error, the store keeps no status and refuses no commit;
//   - a store of an enforcing node: the failure is retained like any other
//     failed revert (P-05: nothing partially reverted may commit) - the status
//     carries both the rollback failure and the closing error, and the commit
//     is refused. (It is reported at debug level and not as a warning; the
//     level is not asserted here.)
func TestQualSP221ClosingErrorOfARevertIsRetainedOnEnforcingStoresOnly(t *testing.T) {
	require.True(t, core.IsClosingError(core.ErrDBIsClosed))
	address := make([]byte, 32)
	address[31] = 9
	for _, enforcing := range []bool{false, true} {
		adb := integrationtests.CreateInMemoryShardAccountsDB()
		if enforcing {
			adb.EnforceRollbackFailure()
		}
		qualSP221Credit(t, adb, address, 10)
		root, err := adb.Commit()
		require.NoError(t, err)

		qualSP221Credit(t, adb, address, 2)
		snapshot := adb.JournalLen()
		require.NotZero(t, snapshot, "a revert to zero resets the whole store and undoes no entry")
		adb.Journalize(qualD26ClosingEntry{})
		require.ErrorIs(t, adb.RevertToSnapshot(snapshot), core.ErrDBIsClosed, "the caller's result is the closing error on both")
		committed, commitErr := adb.Commit()
		if !enforcing {
			require.NoError(t, adb.RollbackFailure())
			require.NoError(t, commitErr)
			require.NotEqual(t, root, committed, "as upstream: what the journal still held is committed")
			continue
		}
		failure := adb.RollbackFailure()
		require.ErrorIs(t, failure, state.ErrRollbackFailed)
		require.ErrorIs(t, failure, core.ErrDBIsClosed)
		require.ErrorIs(t, commitErr, state.ErrRollbackFailed)
		require.Nil(t, committed)
	}
}
