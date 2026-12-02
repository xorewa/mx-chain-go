package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// The native smart-contract processor consults the account deletion guard
// after EVERY successful VM output, an empty batch included
// (scProcessor.deleteAccounts), and on a node the factory gives it that guard
// (blockProcessorCreator.go, nativeDRWAAccountDeletionGuard). Inside a
// lease-bound operation the candidate holds its registry exclusively for the
// whole native SC processing of the original (executeRegistrationOwned).
//
// Before the fix the guard's read of that registry was refused there with
// ErrExecutionBusy, which the System-SC context retains as the execution
// failure (drwaPublicCall.go, WithDRWAAccountDeletion): the first successful
// lease-bound operation stopped every metachain node of the localnet dry run
// (enrolment, metachain nonce 43, "DRWA system operation refused").
//
// After it the guard reads through the operation's own exclusive hold, with
// every check it made before: the protected-account refusal stays an
// ordinary refusal, and a holder of the registry that is not this candidate's
// operation is refused as before.
func TestQualSP238DeletionGuardInsideALeaseBoundOperation(t *testing.T) {
	r, user := qualSystemSCOrdinaryCandidate(t)
	f := qualSystemSCNative(t, user, r)
	guard := f.runtime.(vm.DRWAAccountDeletionGuard)
	status := f.runtime.(interface{ DRWAExecutionError() error })
	calls := 0
	require.NoError(t, r.executeRegistrationOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		require.Same(t, operation, r.exclusiveOperation())
		require.False(t, r.view.parent.mut.TryRLock(), "the operation holds the registry exclusively")
		// The batch of an output that deletes nothing, as every lease-bound
		// operation's output is.
		require.NoError(t, guard.WithDRWAAccountDeletion(user, nil, func() error {
			calls++
			return nil
		}))
		require.NoError(t, status.DRWAExecutionError(), "no retained execution failure")
		// The protected account stays refused, as an ordinary refusal.
		err := guard.WithDRWAAccountDeletion(user, [][]byte{core.SystemAccountAddress}, func() error {
			calls++
			return nil
		})
		require.ErrorIs(t, err, process.ErrNotAllowedToWriteUnderProtectedKey)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
		require.NoError(t, status.DRWAExecutionError())
		require.NoError(t, operation.failure, "a refused deletion is not the operation's failure")
		return nil, nil
	}))
	require.Equal(t, 1, calls)
	require.Nil(t, r.exclusiveOperation(), "released with the operation")
	require.NoError(t, r.DRWAExecutionError())
	require.NoError(t, status.DRWAExecutionError())

	// Any other holder of the registry keeps the existing refusal and its
	// retained failure.
	other, store := qualSystemSCOrdinaryCandidate(t)
	g := qualSystemSCNative(t, store, other)
	other.view.parent.mut.Lock()
	err := g.runtime.(vm.DRWAAccountDeletionGuard).WithDRWAAccountDeletion(store, nil, func() error {
		t.Fatal("not reached")
		return nil
	})
	other.view.parent.mut.Unlock()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrExecutionBusy)
	require.ErrorIs(t, g.runtime.(interface{ DRWAExecutionError() error }).DRWAExecutionError(), vm.ErrDRWAExecution)
}

// The candidate's own protection under its operation's exclusive hold makes
// every check of the shared hold before the deletion runs.
func TestQualSP238ProtectionUnderTheExclusiveHoldChecks(t *testing.T) {
	r, user := qualSystemSCOrdinaryCandidate(t)
	foreign := qualContainmentStore(t)
	sentinel := errors.New("native deletion outcome")
	calls := 0
	count := func() error { calls++; return nil }
	require.NoError(t, r.executeRegistrationOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		// The native deletion's own result is returned unchanged and is not
		// the operation's failure.
		require.Same(t, sentinel, r.WithDRWAAccountProtection(user, func() error { return sentinel }))
		require.NoError(t, operation.failure)
		// Another store, or no callback, is refused before the hold.
		require.ErrorIs(t, r.WithDRWAAccountProtection(foreign, count), errInvalidMetaContext)
		require.ErrorIs(t, r.WithDRWAAccountProtection(user, nil), errInvalidMetaContext)
		// A view that is not the registry's active one.
		active := r.view.parent.active
		r.view.parent.active = nil
		require.ErrorIs(t, r.WithDRWAAccountProtection(user, count), errInvalidMetaContext)
		r.view.parent.active = active
		// A view that is no longer ready.
		r.view.ready = false
		require.ErrorIs(t, r.WithDRWAAccountProtection(user, count), errInvalidMetaContext)
		r.view.ready = true
		require.NoError(t, r.WithDRWAAccountProtection(user, count))
		return nil, nil
	}))
	require.Equal(t, 1, calls)
	require.Nil(t, r.exclusiveOperation())
	// A candidate without a containment has no exclusive operation.
	require.Nil(t, (&registrationCandidate{writer: &RegistryRegistration{}}).exclusiveOperation())
}

// withExclusiveRead makes withWrite's liveness, ownership, sticky-failure and
// store checks; a failed check is the operation's failure, the read's own
// result is not.
func TestQualSP238ExclusiveReadChecks(t *testing.T) {
	store := qualContainmentStore(t)
	other := qualContainmentStore(t)
	sentinel := errors.New("read outcome")
	read := func() error { return sentinel }
	live := func(t *testing.T) (*RollbackContainment, *rollbackOperation) {
		t.Helper()
		owner, err := NewRollbackContainment(store)
		require.NoError(t, err)
		owner.running = true
		return owner, &rollbackOperation{owner: owner, active: true}
	}

	t.Run("invalid", func(t *testing.T) {
		owner, operation := live(t)
		foreign, _ := live(t)
		require.ErrorIs(t, (*rollbackOperation)(nil).withExclusiveRead(owner, store, read), errInvalidMetaContext)
		require.ErrorIs(t, operation.withExclusiveRead(nil, store, read), errInvalidMetaContext)
		require.ErrorIs(t, operation.withExclusiveRead(foreign, store, read), errInvalidMetaContext)
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, nil), errInvalidMetaContext)
		require.NoError(t, operation.failure)
	})
	t.Run("concurrent", func(t *testing.T) {
		owner, operation := live(t)
		operation.mut.Lock()
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionBusy)
		operation.mut.Unlock()
		require.True(t, operation.misused.Load())
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionBusy)
		require.ErrorIs(t, operation.failure, ErrExecutionBusy)
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionBusy, "sticky")
	})
	t.Run("expired", func(t *testing.T) {
		owner, operation := live(t)
		operation.active = false
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionClosed)
	})
	t.Run("operation-failed", func(t *testing.T) {
		owner, operation := live(t)
		operation.failure = ErrExecutionInterrupted
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionInterrupted)
	})
	t.Run("owner-failed", func(t *testing.T) {
		owner, operation := live(t)
		owner.failure = ErrExecutionInterrupted
		require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionInterrupted)
		require.ErrorIs(t, operation.failure, ErrExecutionInterrupted)
	})
	for name, change := range map[string]func(owner *RollbackContainment){
		"owner-not-running": func(owner *RollbackContainment) { owner.running = false },
		"owner-closed":      func(owner *RollbackContainment) { owner.closed = true },
	} {
		t.Run(name, func(t *testing.T) {
			owner, operation := live(t)
			change(owner)
			require.ErrorIs(t, operation.withExclusiveRead(owner, store, read), ErrExecutionClosed)
			require.ErrorIs(t, operation.failure, ErrExecutionClosed)
		})
	}
	t.Run("foreign-store", func(t *testing.T) {
		owner, operation := live(t)
		require.ErrorIs(t, operation.withExclusiveRead(owner, other, read), errInvalidMetaContext)
		require.ErrorIs(t, operation.failure, errInvalidMetaContext)
	})
	t.Run("no-store", func(t *testing.T) {
		owner, operation := live(t)
		require.ErrorIs(t, operation.withExclusiveRead(owner, nil, read), errInvalidMetaContext)
		require.ErrorIs(t, operation.failure, errInvalidMetaContext)
	})
	t.Run("read", func(t *testing.T) {
		owner, operation := live(t)
		require.Same(t, sentinel, operation.withExclusiveRead(owner, store, read))
		require.NoError(t, operation.failure)
		require.False(t, operation.misused.Load())
		require.NoError(t, operation.withExclusiveRead(owner, store, func() error { return nil }))
	})
}
