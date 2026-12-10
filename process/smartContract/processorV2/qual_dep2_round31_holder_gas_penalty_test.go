package processorV2

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A TEST ONLY writer result that would leave excessive gas cannot publish
// a protected holder decision. The real signed-original processor owns
// payment and checks the native penalty rule before the completion callback.
func TestDep2Round31HolderTerminalExcessGasRefusesPublication(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	root, err := w.db.RootHash()
	require.NoError(t, err)
	tx := w.signed(0)
	completes := 0
	provided := tx.GasLimit - claudeAcceptMoveGas
	used := uint64(1)
	require.Greater(t, provided, used*w.economics.MaxGasHigherFactorAccepted(),
		"independent native overprovision predicate")
	w.holderFinish(used, nil, &completes)
	code, err := w.txProc.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Zero(t, completes)
	require.Empty(t, w.forwarded)
	require.Empty(t, w.fees)
	_, published := w.cached.Get(w.hash(tx))
	require.False(t, published)
	// Fatal native execution failures remain owned by the outer native
	// block journal, as in the existing entry-refusal fixture.
	require.NoError(t, w.db.RevertToSnapshot(0))
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	sender := w.account(w.sender)
	require.Zero(t, sender.GetNonce())
	require.Equal(t, big.NewInt(claudeAcceptBalance), sender.GetBalance())
}
