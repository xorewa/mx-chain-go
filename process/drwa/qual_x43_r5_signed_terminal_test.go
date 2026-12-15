package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// Prior phases are prepared with test-only selected inputs. The returned final
// phase executes through the native V2 processor for a genuine signed original.
func X43RootGasFinalDestinationForTest(t *testing.T) ([]byte, func(*nativeTx.Transaction) ([]data.TransactionHandler, *big.Int)) {
	t.Helper()
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{RootGasAdvanceFunctionName}, prices: sp238SPrices})
	w := p.r.w
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	base := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt),
		initial: true, start: true, terminal: true}
	writer, boundary := x54RootWriter(t, w.store, base)
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, 32)}}
	for i := range quote.value.Phases {
		quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
	}
	quote.value.Phases[4] = RootGasPhaseQuote{Source: x43R2WriterStorageBudget} // ADMITted R2 component; test-only, not full tariff.
	emitter := &x43R5Emitter{}
	writer, boundary = x54RootWriter(t, w.store, base)
	owner, err := NewRootGasPhaseOwner(writer, quote, emitter, 4096)
	require.NoError(t, err)
	_, _, err = owner.Drive(x43R5GasInput(base.selected, RootGasStartFunctionName, nil, 1300, 0x40), 1300)
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	for index := uint8(0); index < 3; index++ {
		writer, boundary = x54RootWriter(t, w.store, base)
		owner, err = NewRootGasPhaseOwner(writer, quote, emitter, 4096)
		require.NoError(t, err)
		b, e := writer.selected()
		require.NoError(t, e)
		phase := RootFencePhase(uint8(RootFenceDisseminating) + index)
		base.completed[phase] = RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(base.selected.TransitionID),
			Lineage: b.old.ref.lineage, Old: b.old.ref.version, Target: b.target.ref.version,
			Binding: bytes.Clone(base.selected.PhaseBindings[index]), Shards: append([]uint32(nil), base.selected.Shards...),
			Commitment: r04TestDigest("SYNTHETIC signed V2 prior receipt")}
		_, _, err = owner.Drive(x43R5GasInput(base.selected, RootGasAdvanceFunctionName, []byte{index}, 1300, byte(0x41+index)), 1300)
		require.NoError(t, err)
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	writer, _ = x54RootWriter(t, w.store, base)
	owner, err = NewRootGasPhaseOwner(writer, quote, emitter, 4096)
	require.NoError(t, err)
	require.NoError(t, owner.BindRetrySource(&x43R6RetrySource{budget: RootGasRetryBudget{Source: 1000, AckSource: 1000}}))
	b, err := writer.selected()
	require.NoError(t, err)
	base.completed[RootFenceClearConvergence] = RootPhaseReceipt{Phase: RootFenceClearConvergence,
		TransitionID: bytes.Clone(base.selected.TransitionID), Lineage: b.old.ref.lineage,
		Old: b.old.ref.version, Target: b.target.ref.version,
		Binding: bytes.Clone(base.selected.PhaseBindings[3]), Shards: append([]uint32(nil), base.selected.Shards...),
		Commitment: r04TestDigest("SYNTHETIC signed V2 terminal receipt")}
	classification := &MetaClassification{stores: []state.AccountsAdapter{w.store}, extensions: w.candidate.extensions}
	require.NoError(t, InstallRootGasPhaseOwner(classification, owner))
	p.data = []byte(RootGasAdvanceFunctionName + "@" + hexEncode(base.selected.TransitionID) + "@03")
	return bytes.Clone(p.data), func(tx *nativeTx.Transaction) ([]data.TransactionHandler, *big.Int) {
		w.confirmEpoch()
		code, e := w.processor.ExecuteSmartContractTransaction(tx, nil, w.target(t))
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		p.requireProcessorV2()
		output := w.lastOutput()
		require.NotNil(t, output)
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		retained, e := owner.Read(base.selected)
		require.NoError(t, e)
		require.Equal(t, uint8(5), retained.Paid)
		require.Equal(t, tx.SndAddr, retained.Payers[4])
		fee, _ := w.fees()
		return w.results(), new(big.Int).Set(fee)
	}
}
