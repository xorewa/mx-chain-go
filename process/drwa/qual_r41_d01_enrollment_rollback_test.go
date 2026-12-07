package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Security Spec L348: use the existing native account fault seam through
// the D01 component, not an isolated budget mock. Test both immutable
// record kinds, including the enclosing original operation.
func qualR41D01WriteRollback(t *testing.T, store *qualNativeStore, owner *RollbackContainment,
	key, expected []byte, epoch uint32, write func(*rollbackOperation) error) *RollbackContainment {
	t.Helper()
	budgetKey := scopedAdmissionPrefix + "budget"
	budget := bytes.Clone(qualRegistryValue(t, store, budgetKey))
	exempt := bytes.Clone(qualRegistryValue(t, store, string(scopedExemptKey())))
	root, journal := qualSP224State(t, store)
	require.Zero(t, journal)
	require.Equal(t, [][]byte{root}, owner.roots)
	outputs := len(owner.outputs)
	require.Zero(t, outputs)
	require.Len(t, budget, 32)
	require.Empty(t, qualRegistryValue(t, store, string(key)))
	require.NotEmpty(t, expected)
	charged := bytes.Clone(budget)
	binary.BigEndian.PutUint64(charged, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(charged[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(key)+len(expected)))
	rate := binary.BigEndian.Uint64(budget[24:])
	if uint64(epoch) > binary.BigEndian.Uint64(budget[16:]) {
		rate = 0
	}
	binary.BigEndian.PutUint64(charged[16:], uint64(epoch))
	binary.BigEndian.PutUint64(charged[24:], rate+1)
	unchanged := func(t *testing.T, s *qualNativeStore) {
		t.Helper()
		got, at := qualSP224State(t, s)
		require.Equal(t, root, got)
		require.Equal(t, journal, at)
		require.Empty(t, qualRegistryValue(t, s, string(key)), "no partially retained D01 record")
		require.Equal(t, budget, qualRegistryValue(t, s, budgetKey), "no record, byte, epoch or rate counter advanced")
		require.Equal(t, exempt, qualRegistryValue(t, s, string(scopedExemptKey())))
		require.Len(t, owner.outputs, outputs)
	}
	// Reconstruct independently at the committed root, without committing a
	// potentially dirty candidate (in particular after a failed revert).
	reopen := func(t *testing.T) *qualNativeStore {
		t.Helper()
		cfg, _ := qualContainmentArgs(t, store.backing)
		db, err := state.NewAccountsDB(cfg)
		require.NoError(t, err)
		require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		reopened := &qualNativeStore{AccountsAdapter: db, backing: store.backing}
		unchanged(t, reopened)
		return reopened
	}
	restored := func(t *testing.T) *qualNativeStore {
		t.Helper()
		unchanged(t, store)
		return reopen(t)
	}
	failure := errors.New("D01 native store unavailable")
	// A successful write observed within an outer refusal measures the
	// actual write geometry and proves that the full component is reversible.
	fault, restore := sp238Faulted(store, failure)
	err := owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		require.NoError(t, write(op))
		require.Equal(t, expected, qualRegistryValue(t, store, string(key)))
		require.Equal(t, charged, qualRegistryValue(t, store, budgetKey))
		return nil, failure
	})
	writes, saves := fault.writes, fault.saves
	restore()
	require.ErrorIs(t, err, failure)
	require.Equal(t, 2, writes, "record and aggregate key")
	require.Equal(t, 1, saves, "one native account persistence")
	restored(t)

	// Fail each key write and the final account save before delegation.
	// No manual RevertToSnapshot: the original containment must do it.
	for _, c := range []struct {
		name                               string
		failWrite, failSave, writes, saves int
	}{
		{"record write", 1, 0, 1, 0},
		{"budget write", 2, 0, 2, 0},
		{"native account save", 0, 1, 2, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			fault, restore := sp238Faulted(store, failure)
			defer restore()
			fault.failWrite, fault.failSave = c.failWrite, c.failSave
			err := owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				e := write(op)
				require.ErrorIs(t, e, failure)
				// The original owner must retain the failure even when its
				// enclosing callback fails to propagate the error.
				return nil, nil
			})
			require.ErrorIs(t, err, failure)
			require.Equal(t, c.writes, fault.writes)
			require.Equal(t, c.saves, fault.saves)
			restored(t)
		})
	}
	t.Run("save reports failure after native journal write", func(t *testing.T) {
		fault, restore := sp238Faulted(store, failure)
		defer restore()
		store.saveErr = failure // native SaveAccount runs before reporting this error
		err := owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, write(op)
		})
		store.saveErr = nil
		require.ErrorIs(t, err, failure)
		require.Equal(t, writes, fault.writes)
		require.Equal(t, saves, fault.saves)
		restored(t)
	})

	t.Run("encompassing original rollback", func(t *testing.T) {
		// qualContainmentStore starts with an ordinary account at 100.
		qualAssertContainmentBalance(t, store, 100)
		err := owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			require.NoError(t, op.withWrite(owner, store, func() error {
				return qualContainmentBalance(store, 7)
			}))
			require.NoError(t, write(op))
			qualAssertContainmentBalance(t, store, 7)
			require.Equal(t, expected, qualRegistryValue(t, store, string(key)))
			require.Equal(t, charged, qualRegistryValue(t, store, budgetKey))
			return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, failure
		})
		require.ErrorIs(t, err, failure)
		reopened := restored(t)
		qualAssertContainmentBalance(t, store, 100)
		qualAssertContainmentBalance(t, reopened, 100)
	})

	require.True(t, t.Run("native revert failure", func(t *testing.T) {
		// An earlier observation must not escape a poisoned owner either.
		require.NoError(t, owner.executeOwned(func(*rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
		}))
		require.Len(t, owner.outputs, 1)
		rollbackFailure := errors.New("D01 native revert unavailable")
		reverts, commits, recreates := store.reverts, store.commits, store.recreates
		store.saveErr, store.revertErr = failure, rollbackFailure
		err := owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, write(op)
		})
		store.saveErr, store.revertErr = nil, nil
		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, err, rollbackFailure)
		require.Equal(t, reverts+1, store.reverts)
		// The native save reached the journal. Failed rollback is containment,
		// not a claim that the live dirty store was instantaneously restored.
		dirtyRoot, dirtyJournal := qualSP224State(t, store)
		require.NotEqual(t, root, dirtyRoot)
		require.Greater(t, dirtyJournal, journal)
		require.Equal(t, expected, qualRegistryValue(t, store, string(key)))
		require.Equal(t, charged, qualRegistryValue(t, store, budgetKey))
		require.Empty(t, owner.outputs)
		// rollbackContainment.go:292-296, 328-340, 349-357: both
		// errors persist and no further operation, root or output is released.
		err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			t.Fatal("poisoned owner invoked the D01 callback")
			return nil, write(op)
		})
		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, err, rollbackFailure)
		roots, observations, err := owner.Commit()
		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, err, rollbackFailure)
		require.Nil(t, roots)
		require.Nil(t, observations)
		require.Equal(t, commits, store.commits)
		got, at := qualSP224State(t, store)
		require.Equal(t, dirtyRoot, got)
		require.Equal(t, dirtyJournal, at)
		reopen(t) // durable boundary is unchanged even before recovery

		// Recovery reconstructs the retained root and closes the old owner.
		require.NoError(t, owner.Recover())
		require.Equal(t, recreates+1, store.recreates)
		restored(t)
		err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			t.Fatal("recovered owner revived an old D01 context")
			return nil, write(op)
		})
		require.ErrorIs(t, err, ErrExecutionClosed)
		roots, observations, err = owner.Commit()
		require.ErrorIs(t, err, ErrExecutionClosed)
		require.Nil(t, roots)
		require.Nil(t, observations)
		require.Equal(t, commits, store.commits)
	}))
	fresh, err := NewRollbackContainment(store)
	require.NoError(t, err)
	return fresh
}
