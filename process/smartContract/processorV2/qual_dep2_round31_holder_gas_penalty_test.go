package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/process"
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
	// BLOCKABORT H4: the gas limit is the transaction's own content. The
	// decision is refused publicly and ends as an ordinary failed transaction
	// (nonce and fee consumed), never a block-aborting vm.ErrDRWAExecution.
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, process.ErrFailedTransaction, err)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
	require.Zero(t, completes, "no decision is completed")
	// Exact native failed-transaction outcome (N-4): no result is forwarded
	// (no refund, no decision output); exactly one fee, the whole prepaid
	// gasLimit*gasPrice, is accumulated; the transaction goes to the failed
	// transaction forwarder once; the sender pays exactly that fee.
	require.Empty(t, w.forwarded, "no result is forwarded")
	fee := new(big.Int).SetUint64(tx.GasLimit * tx.GasPrice)
	require.Equal(t, []*big.Int{fee}, w.fees, "exactly the failed transaction's fee")
	require.Equal(t, 1, w.failedSave, "one failed-transaction forward")
	cached, published := w.cached.Get(w.hash(tx))
	require.True(t, published)
	require.NotEqual(t, vmcommon.Ok, cached.(*vmcommon.VMOutput).ReturnCode)
	sender := w.account(w.sender)
	require.Equal(t, uint64(1), sender.GetNonce(), "the nonce is consumed")
	require.Equal(t, new(big.Int).Sub(big.NewInt(claudeAcceptBalance), fee), sender.GetBalance(), "exactly the fee is charged")
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, root, after)
}
