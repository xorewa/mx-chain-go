package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// This enters the real V2 native writer with a signed external original.
func X43RootGasStartDestinationForTest(t *testing.T) ([]byte, func(*nativeTx.Transaction) ([]data.TransactionHandler, *big.Int)) {
	t.Helper()
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{RootGasStartFunctionName}, prices: sp238SPrices})
	w := p.r.w
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	base := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt),
		initial: true, start: true, terminal: true}
	writer, boundary := x54RootWriter(t, w.store, base)
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
	for i := range quote.value.Phases {
		quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
	}
	quote.value.Phases[0].Source = x43R2WriterStorageBudget // ADMITted component; synthetic test, not full tariff.
	quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
	writer, _ = x54RootWriter(t, w.store, base)
	owner, err := NewRootGasPhaseOwner(writer, quote, NewRootNativePhaseEmitter(), 4096)
	require.NoError(t, err)
	require.NoError(t, owner.BindRetrySource(&x43R6RetrySource{budget: RootGasRetryBudget{Source: 1000, AckSource: 1000}}))
	classification := &MetaClassification{stores: []state.AccountsAdapter{w.store}, extensions: w.candidate.extensions}
	require.NoError(t, InstallRootGasPhaseOwner(classification, owner))
	require.ErrorIs(t, InstallRootGasPhaseOwner(classification, owner), ErrInvalidRegistryRegistration,
		"the paid phase driver cannot replace an already installed owner")
	p.data = []byte(RootGasStartFunctionName + "@" + hexEncode(base.selected.TransitionID))
	return bytes.Clone(p.data), func(tx *nativeTx.Transaction) ([]data.TransactionHandler, *big.Int) {
		w.confirmEpoch()
		code, e := w.processor.ExecuteSmartContractTransaction(tx, nil, w.target(t))
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		p.requireProcessorV2()
		output := w.lastOutput()
		require.NotNil(t, output)
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		for _, shard := range base.selected.Shards {
			account := output.OutputAccounts[string(registryDeltaSystemAddress(shard))]
			require.NotNil(t, account, "each selected shard receives its native result")
			require.Len(t, account.OutputTransfers, 1)
			require.Equal(t, rootNativeReplicaData(base.selected.TransitionID, RootFenceDisseminating, shard),
				account.OutputTransfers[0].Data)
		}
		retained, e := owner.Read(base.selected)
		require.NoError(t, e)
		require.Equal(t, uint8(1), retained.Paid)
		require.Equal(t, tx.SndAddr, retained.Payers[0])
		fee, _ := w.fees()
		return w.results(), new(big.Int).Set(fee)
	}
}
