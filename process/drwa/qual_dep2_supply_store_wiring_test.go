package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A second opened native database is not the database owned by this
// reader's journal, even if it opens the very same committed root. Exercise
// the component wiring failure without executing any native supply effect.
func TestDep2OwnedSupplyStoreWiring(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	before, journal := qualSP224State(t, w.db)
	accounting := w.recordsSupply(t).accounting
	require.Zero(t, accounting.nextSupplyNonce)
	require.Zero(t, accounting.liveSupply.Sign())

	other := qualReopenSupplyAccounts(t, w.setup, before, nil)
	require.NotSame(t, w.db, other)
	otherBefore, otherJournal := qualSP224State(t, other)
	require.Equal(t, before, otherBefore)
	args := w.args
	args.Accounts = other
	op, err := newSupplyNativeOperation(args, core.BuiltInFunctionESDTLocalMint)
	require.NoError(t, err)
	input := w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{1})
	// The existing qualification setup is a test supplier. Neither the
	// resolver nor the policy is needed for this ordinary wiring failure.
	err = w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, err := op.executeOwned(owner, w.reader, w.setup.context, input, nil, nil,
			supplyWriteBinding{token: w.token, cebHash: w.setup.hash, epoch: 1, cumulativeCap: big.NewInt(10)})
		require.Nil(t, out)
		return nil, err
	})
	require.ErrorIs(t, err, errSupplyAccounting)
	after, afterJournal := qualSP224State(t, w.db)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	otherAfter, otherAfterJournal := qualSP224State(t, other)
	require.Equal(t, otherBefore, otherAfter)
	require.Equal(t, otherJournal, otherAfterJournal)
	require.Equal(t, accounting, w.recordsSupply(t).accounting)
	require.Empty(t, w.owner.outputs)
	require.Zero(t, w.host.calls)
}
