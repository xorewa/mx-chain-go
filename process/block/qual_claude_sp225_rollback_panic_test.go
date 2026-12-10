package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

var errSP225Invalidated = errors.New("sp225 stub owner is invalidated")

type sp225PanickingOwner struct {
	panicValue  any
	invalidated []error
	invalidPan  bool
	rolledBack  int
}

func (o *sp225PanickingOwner) BeginExecution() error {
	if len(o.invalidated) != 0 {
		return errSP225Invalidated
	}
	return nil
}
func (o *sp225PanickingOwner) Committed() error     { return nil }
func (o *sp225PanickingOwner) IsInterfaceNil() bool { return o == nil }
func (o *sp225PanickingOwner) RolledBack() error {
	o.rolledBack++
	if o.panicValue != nil {
		panic(o.panicValue)
	}
	return nil
}
func (o *sp225PanickingOwner) Invalidate(cause error) {
	o.invalidated = append(o.invalidated, cause)
	if o.invalidPan {
		panic("invalidation panic")
	}
}

type sp225NoInvalidate struct{}

func (*sp225NoInvalidate) BeginExecution() error { return nil }
func (*sp225NoInvalidate) Committed() error      { return nil }
func (*sp225NoInvalidate) IsInterfaceNil() bool  { return false }
func (*sp225NoInvalidate) RolledBack() error     { panic("no invalidate") }

// R57 recheck: a panic of the owner's rollback hook that escapes is contained
// by the block processor and the protected failure is retained: the owner is
// invalidated (its next BeginExecution refuses), or - when it cannot be
// invalidated - the block processor itself refuses every later DRWA execution
// and asks the node to stop. The ordinary store revert has completed.
func TestQualClaudeSP225RolledBackPanicIsContainedAndInvalidates(t *testing.T) {
	both := map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}

	t.Run("invalidation_succeeds", func(t *testing.T) {
		w := newClosingRollbackWorld(nil, nil)
		w.bp.drwaStateOwnerExclusive = true
		owner := &sp225PanickingOwner{panicValue: "owner panic"}
		w.bp.drwaClassification = owner
		var err error
		require.NotPanics(t, func() { err = w.bp.revertCurrentBlock(nil) })
		require.NoError(t, err, "the caller-visible return is unchanged")
		require.Equal(t, both, w.reverted)
		require.Equal(t, 1, owner.rolledBack)
		require.Len(t, owner.invalidated, 1)
		require.ErrorIs(t, owner.invalidated[0], vm.ErrDRWAExecution)
		require.Contains(t, owner.invalidated[0].Error(), "owner panic")
		require.ErrorIs(t, w.bp.beginDRWAExecution(), errSP225Invalidated, "the next protected execution refuses")
		require.NoError(t, w.bp.blockRollbackError(), "the owner carries the failure")
		require.NoError(t, w.bp.revertBlockProposalState())
		require.Empty(t, w.stop)
	})

	type failingOwner interface {
		RolledBack() error
		BeginExecution() error
		Committed() error
		IsInterfaceNil() bool
	}
	for name, newOwner := range map[string]func() failingOwner{
		"invalidation_panics_too": func() failingOwner { return &sp225PanickingOwner{panicValue: "owner panic", invalidPan: true} },
		"owner_cannot_invalidate": func() failingOwner { return &sp225NoInvalidate{} },
	} {
		for _, route := range []string{"revertCurrentBlock", "revertBlockProposalState"} {
			t.Run(name+"/"+route, func(t *testing.T) {
				w := newClosingRollbackWorld(nil, nil)
				w.bp.drwaStateOwnerExclusive = true
				owner := newOwner()
				w.bp.drwaClassification = owner
				var returned error
				require.NotPanics(t, func() {
					if route == "revertCurrentBlock" {
						returned = w.bp.revertCurrentBlock(nil)
					} else {
						returned = w.bp.revertBlockProposalState()
					}
				})
				require.Equal(t, both, w.reverted, "every store is reset once")
				retained := w.bp.blockRollbackError()
				require.ErrorIs(t, retained, vm.ErrDRWAExecution)
				require.Contains(t, retained.Error(), "classification rollback panicked")
				var marked interface{ BlockRollbackFailed() }
				require.ErrorAs(t, retained, &marked)
				// The initial protected call returns the retained failure itself.
				require.Equal(t, retained, returned)
				if stub, ok := owner.(*sp225PanickingOwner); ok {
					require.Equal(t, 1, stub.rolledBack)
					require.Len(t, stub.invalidated, 1, "invalidation was attempted once")
					require.ErrorIs(t, stub.invalidated[0], vm.ErrDRWAExecution)
					require.Contains(t, stub.invalidated[0].Error(), "owner panic")
					require.Contains(t, retained.Error(), "owner panic")
				}
				// Every later DRWA execution entry refuses with the same error.
				require.Equal(t, retained, w.bp.drwaEntryExecutionError())
				require.Equal(t, retained, w.bp.drwaExecutionError())
				require.Equal(t, retained, w.bp.revertBlockProposalState())
				require.Len(t, w.stop, 1, "the node is asked to stop once")
				require.Equal(t, common.DRWAExecutionFailure, (<-w.stop).Reason)
			})
		}
	}

	t.Run("an owner that does not panic is not invalidated", func(t *testing.T) {
		w := newClosingRollbackWorld(nil, nil)
		w.bp.drwaStateOwnerExclusive = true
		owner := &sp225PanickingOwner{}
		w.bp.drwaClassification = owner
		require.NoError(t, w.bp.revertCurrentBlock(nil))
		require.Empty(t, owner.invalidated)
		require.NoError(t, w.bp.beginDRWAExecution())
		require.NoError(t, w.bp.blockRollbackError())
		require.Empty(t, w.stop)
		require.Equal(t, both, w.reverted)
	})

	t.Run("a node without the owner is unchanged", func(t *testing.T) {
		w := newClosingRollbackWorld(nil, nil)
		require.NoError(t, w.bp.revertCurrentBlock(nil))
		require.Equal(t, both, w.reverted)
		require.NoError(t, w.bp.blockRollbackError())
		require.Empty(t, w.stop)
	})
}

// R57 recheck: combined failures on the configured native route
// (restoreBlockAccounts, and the plain revertCurrentBlock): the retained
// classification failure and every other cause stay matchable.
func TestQualClaudeSP225RolledBackPanicWithOtherRollbackFailures(t *testing.T) {
	scheduledFailure := errors.New("sp225 scheduled cleanup failure")
	resetFailure := errors.New("sp225 user store reset failure")
	both := map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}

	newWorld := func(scheduled, reset error) *closingRollbackWorld {
		w := newClosingRollbackWorld(&closingSystemVM{configured: true}, nil)
		w.bp.drwaStateOwnerExclusive = true
		w.bp.drwaClassification = &sp225NoInvalidate{}
		if scheduled != nil {
			w.header, w.scheduledErr = &block.HeaderV2{Header: &block.Header{}}, scheduled
		}
		if reset != nil {
			w.revertErr[state.UserAccountsState] = reset
		}
		return w
	}
	check := func(t *testing.T, w *closingRollbackWorld, returned error, causes ...error) {
		t.Helper()
		retained := w.bp.blockRollbackError()
		require.ErrorIs(t, retained, vm.ErrDRWAExecution)
		require.Contains(t, retained.Error(), "classification rollback panicked")
		require.ErrorIs(t, returned, retained, "the retained failure is matchable in the result")
		for _, cause := range causes {
			require.ErrorIs(t, returned, cause)
		}
		var marked interface{ BlockRollbackFailed() }
		require.ErrorAs(t, returned, &marked)
		require.Equal(t, both, w.reverted, "every store is reset once")
		require.Len(t, w.stop, 1)
		require.Equal(t, retained, w.bp.drwaEntryExecutionError(), "later entries refuse with the retained failure")
	}

	t.Run("revertCurrentBlock_scheduled_cleanup_and_retained", func(t *testing.T) {
		w := newWorld(scheduledFailure, nil)
		returned := w.bp.revertCurrentBlock(nil)
		check(t, w, returned, scheduledFailure)
		require.Equal(t, 1, w.rolledBack)
	})
	t.Run("restore_scheduled_cleanup_and_retained", func(t *testing.T) {
		w := newWorld(scheduledFailure, nil)
		returned := w.bp.revertBlockProposalState()
		check(t, w, returned, scheduledFailure)
		require.Equal(t, 1, w.rolledBack)
	})
	t.Run("restore_account_reset_and_retained", func(t *testing.T) {
		w := newWorld(nil, resetFailure)
		returned := w.bp.revertBlockProposalState()
		check(t, w, returned, resetFailure)
	})
	t.Run("restore_account_reset_scheduled_cleanup_and_retained", func(t *testing.T) {
		w := newWorld(scheduledFailure, resetFailure)
		returned := w.bp.revertBlockProposalState()
		check(t, w, returned, resetFailure, scheduledFailure)
	})
	t.Run("restore_retained_alone_is_returned_exactly", func(t *testing.T) {
		w := newWorld(nil, nil)
		returned := w.bp.revertBlockProposalState()
		check(t, w, returned)
		require.NotNil(t, returned)
		require.Equal(t, w.bp.blockRollbackError(), returned, "exactly the retained failure")
	})
}
