package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Which restore a failed block takes (owner entry 82, the P-05 point of the
// rollback branch), for the shared failure cause of the block-level tests
// (process.ErrTimeIsOut, an upstream processing error) and for a DRWA
// execution error. finishBlockFailure (shardblock.go L314-333): a DRWA
// execution error takes restoreBlockAccounts; any other processing error
// takes revertBlockProposalState (baseProcess.go L2647-2663), which takes
// restoreBlockAccounts when the system VM reports the native call configured
// and the upstream RevertCurrentBlock otherwise. Both reset every account
// store with RevertToSnapshot(0) (revertCurrentBlock, baseProcess.go
// L2735-2747); they differ in what a failed reset becomes: restoreBlockAccounts
// turns it into a standing rollback failure (vm.ErrDRWAExecution) and asks the
// node to stop, RevertCurrentBlock does not inspect it. The two routes are
// told apart here by a failing reset of the user store. The world is Lane H's
// newClosingRollbackWorld (qual_closing_h_block_rollback_test.go), called, not
// changed.
func TestQualLanetFinishBlockFailureRoutes(t *testing.T) {
	resetFailure := errors.New("selected user store reset failure")
	both := map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}

	type route string
	const upstream, restore route = "upstream RevertCurrentBlock", "restoreBlockAccounts"
	for _, c := range []struct {
		label      string
		configured bool
		original   error
		want       route
	}{
		{"node without the configured native call, the block time out", false, process.ErrTimeIsOut, upstream},
		{"node with the configured native call, the block time out", true, process.ErrTimeIsOut, restore},
		{"node without the configured native call, a DRWA execution error", false, vm.ErrDRWAExecution, restore},
		{"node with the configured native call, a DRWA execution error", true, vm.ErrDRWAExecution, restore},
	} {
		t.Run(c.label, func(t *testing.T) {
			w := newClosingRollbackWorld(&closingSystemVM{configured: c.configured}, nil)
			// A DRWA marker models an enforcing deployment even if this
			// particular system VM has no native call configured.
			w.bp.drwaStateOwnerExclusive = c.configured || errors.Is(c.original, vm.ErrDRWAExecution)
			w.revertErr[state.UserAccountsState] = resetFailure
			err := w.bp.finishBlockFailure(c.original, c.original)
			require.Equal(t, both, w.reverted, "every store is reset once")
			require.ErrorIs(t, err, c.original, "the block's own error is returned")
			switch c.want {
			case upstream:
				require.Equal(t, c.original, err, "the upstream revert's reset failure is not inspected")
				require.NoError(t, w.bp.blockRollbackError())
				require.Empty(t, w.stop)
			case restore:
				var marked interface{ BlockRollbackFailed() }
				require.ErrorAs(t, err, &marked, "the failed reset is a rollback failure")
				require.ErrorIs(t, w.bp.blockRollbackError(), vm.ErrDRWAExecution, "and it stays")
				require.Len(t, w.stop, 1, "the node is asked to stop")
			}
		})
	}

	// Without a failing reset, both routes succeed and return the block's own
	// error unchanged.
	for _, configured := range []bool{false, true} {
		w := newClosingRollbackWorld(&closingSystemVM{configured: configured}, nil)
		err := w.bp.finishBlockFailure(process.ErrTimeIsOut, process.ErrTimeIsOut)
		require.Equal(t, process.ErrTimeIsOut, err, "configured=%v", configured)
		require.Equal(t, both, w.reverted, "configured=%v", configured)
		require.NoError(t, w.bp.blockRollbackError(), "configured=%v", configured)
		require.Empty(t, w.stop, "configured=%v", configured)
	}
}
