package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The native persistence receipts of the containment owner answer for the
// stores it owns, as they were when the receipt was taken. A store it does
// not own gets no answer, and a store that changed after the receipt turns
// the owner's answer into a failure that stays.
func TestQualClosingNativeReceiptsAnswerOnlyForTheReceiptedStores(t *testing.T) {
	t.Run("after the commit of both stores", func(t *testing.T) {
		a, b, foreign := qualContainmentStore(t), qualContainmentStore(t), qualContainmentStore(t)
		owner, err := newNativeRollbackContainment(a, b)
		require.NoError(t, err)
		require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
			return &vmcommon.VMOutput{}, qualContainmentBalance(a, 95)
		}))
		require.NoError(t, owner.nativeBeforeCommit())
		_, err = a.Commit()
		require.NoError(t, err)
		_, err = b.Commit()
		require.NoError(t, err)
		_, _, err = owner.nativeCommitReceipt()
		require.NoError(t, err)
		require.NoError(t, owner.nativeCommittedFor(a))
		require.ErrorIs(t, owner.nativeCommittedFor(foreign), errNativePersistenceReceipt, "a store the owner does not own")
		require.ErrorIs(t, owner.nativeCommittedFor(nil), errNativePersistenceReceipt)
		require.NoError(t, owner.nativeCommittedFor(b), "a refused question changes nothing")
		require.ErrorIs(t, owner.nativeResetFor(a), errNativePersistenceReceipt, "committed, not reset")

		// One store is written again after the receipt.
		require.NoError(t, qualContainmentBalance(b, 104))
		require.ErrorIs(t, owner.nativeCommittedFor(a), ErrUncommittedState)
		_, err = b.Commit()
		require.NoError(t, err)
		require.Error(t, owner.nativeCommittedFor(a), "the failure stays after the store is committed again")
		require.Error(t, owner.nativeCommittedFor(b))
	})
	t.Run("after a store of the receipt was committed to another root", func(t *testing.T) {
		a, b := qualContainmentStore(t), qualContainmentStore(t)
		owner, err := newNativeRollbackContainment(a, b)
		require.NoError(t, err)
		require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
			return &vmcommon.VMOutput{}, qualContainmentBalance(a, 95)
		}))
		require.NoError(t, owner.nativeBeforeCommit())
		_, err = a.Commit()
		require.NoError(t, err)
		_, err = b.Commit()
		require.NoError(t, err)
		_, _, err = owner.nativeCommitReceipt()
		require.NoError(t, err)
		require.NoError(t, qualContainmentBalance(a, 90))
		_, err = a.Commit()
		require.NoError(t, err)
		require.ErrorIs(t, owner.nativeCommittedFor(b), errNativePersistenceReceipt, "another root than the receipt's")
		require.Error(t, owner.nativeCommittedFor(a))
	})
	t.Run("after the reset of both stores", func(t *testing.T) {
		a, b, foreign := qualContainmentStore(t), qualContainmentStore(t), qualContainmentStore(t)
		owner, err := newNativeRollbackContainment(a, b)
		require.NoError(t, err)
		require.NoError(t, owner.nativeResetReceipt())
		require.NoError(t, owner.nativeResetFor(a))
		require.ErrorIs(t, owner.nativeResetFor(foreign), errNativePersistenceReceipt, "a store the owner does not own")
		require.ErrorIs(t, owner.nativeResetFor(nil), errNativePersistenceReceipt)
		require.NoError(t, owner.nativeResetFor(b))
		require.ErrorIs(t, owner.nativeCommittedFor(a), errNativePersistenceReceipt, "reset, not committed")

		require.NoError(t, qualContainmentBalance(a, 99))
		require.ErrorIs(t, owner.nativeResetFor(b), ErrUncommittedState)
		_, err = a.Commit()
		require.NoError(t, err)
		require.Error(t, owner.nativeResetFor(b), "the failure stays")
	})
	t.Run("after a reset store was committed to another root", func(t *testing.T) {
		a, b := qualContainmentStore(t), qualContainmentStore(t)
		owner, err := newNativeRollbackContainment(a, b)
		require.NoError(t, err)
		require.NoError(t, owner.nativeResetReceipt())
		require.NoError(t, qualContainmentBalance(b, 99))
		_, err = b.Commit()
		require.NoError(t, err)
		require.ErrorIs(t, owner.nativeResetFor(a), errNativePersistenceReceipt, "another root than the reset left")
	})
}
