package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The selected quote and emitter are test suppliers. The writer and journal are native.
type x43R5Quote struct {
	value         RootGasQuote
	expectedPayer []byte
}

func (q *x43R5Quote) IsInterfaceNil() bool                                  { return q == nil }
func (q *x43R5Quote) RootGasQuote(RootSelectedRecord) (RootGasQuote, error) { return q.value, nil }
func (q *x43R5Quote) VerifyPayingRootOriginal(_ RootSelectedRecord, _ string, _ RootFencePhase,
	_ []byte, original, payer []byte) error {
	if len(original) != common.HashSize || len(payer) != len(core.ESDTSCAddress) ||
		(len(q.expectedPayer) != 0 && !bytes.Equal(payer, q.expectedPayer)) {
		return ErrCarrierFunding
	}
	return nil
}

type x43R5Emitter struct{ malformed bool }

func (e *x43R5Emitter) IsInterfaceNil() bool { return e == nil }
func (e *x43R5Emitter) BuildRootPhase(selected RootSelectedRecord, phase RootFencePhase, gas uint64) (*vmcommon.VMOutput, error) {
	out, err := NewRootNativePhaseEmitter().BuildRootPhase(selected, phase, gas)
	if err != nil {
		return nil, err
	}
	if e.malformed {
		out.OutputAccounts[string(registryDeltaSystemAddress(selected.Shards[0]))].OutputTransfers[0].GasLimit++
	}
	return out, nil
}

func x43R5GasInput(selected RootSelectedRecord, function string, phase []byte, available uint64, hashByte byte) *vmcommon.ContractCallInput {
	args := [][]byte{bytes.Clone(selected.TransitionID)}
	if phase != nil {
		args = append(args, bytes.Clone(phase))
	}
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallType: vmData.DirectCall,
		CallerAddr:    bytes.Repeat([]byte{0x31}, len(core.ESDTSCAddress)),
		CurrentTxHash: bytes.Repeat([]byte{hashByte}, common.HashSize),
		CallValue:     big.NewInt(0), GasProvided: available, Arguments: args},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: function}
}

func TestC8SourceGasPhaseSpendingAndPinnedRestart(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	writer, boundary := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, meta.store, source)
	quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
	for i := range quote.value.Phases {
		quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
	}
	quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
	emitter := &x43R5Emitter{}
	_, err = NewRootGasPhaseOwner(writer, quote, nil, 4096)
	require.ErrorIs(t, err, ErrCarrierFunding)
	owner, err := NewRootGasPhaseOwner(writer, quote, emitter, 4096)
	require.NoError(t, err)
	require.ErrorIs(t, writer.Start(), ErrRootEffectivity)
	start := x43R5GasInput(source.selected, RootGasStartFunctionName, nil, 1300, 0x42)
	asset := x43R5GasInput(source.selected, RootGasStartFunctionName, nil, 1300, 0x40)
	asset.CallValue = big.NewInt(1)
	_, _, err = owner.Drive(asset, 1300)
	require.ErrorIs(t, err, ErrCarrierFunding, "asset value cannot fund a gas-unit phase")
	_, _, err = owner.Drive(start, 1299)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	quote.value.Phases[0].Source = ^uint64(0)
	maxInput := x43R5GasInput(source.selected, RootGasStartFunctionName, nil, ^uint64(0), 0x41)
	_, _, err = owner.Drive(maxInput, ^uint64(0))
	require.ErrorIs(t, err, ErrCarrierFunding, "phase partition overflow must refuse")
	quote.value.Phases[0].Source = 1000
	_, err = writer.ReadProgress()
	require.ErrorIs(t, err, ErrRootEffectivity)
	emitter.malformed = true
	_, _, err = owner.Drive(start, 1300)
	require.ErrorIs(t, err, ErrCarrierFunding)
	emitter.malformed = false
	owner.maxBytes = 1
	_, _, err = owner.Drive(start, 1300)
	require.ErrorIs(t, err, ErrCarrierFunding, "exhausted retained capacity refuses before the fence")
	owner.maxBytes = 4096
	output, remaining, err := owner.Drive(start, 1300)
	require.NoError(t, err)
	require.Zero(t, remaining)
	require.Len(t, output.OutputAccounts, len(source.selected.Shards))
	_, _, err = owner.Drive(start, 1300)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	// A changed active quote cannot reprice the accepted phase after restart.
	quote.value.PriceIdentity = bytes.Repeat([]byte{0x20}, common.HashSize)
	quote.value.Phases[1].Source = 999999
	for index := uint8(0); index < 4; index++ {
		writer, boundary = x54RootWriter(t, meta.store, source)
		owner, err = NewRootGasPhaseOwner(writer, quote, emitter, 4096)
		require.NoError(t, err)
		retained, err := owner.Read(source.selected)
		require.NoError(t, err)
		require.Equal(t, uint8(index+1), retained.Paid)
		require.EqualValues(t, 1000, retained.Phases[index].Source)
		require.Equal(t, bytes.Repeat([]byte{0x19}, common.HashSize), retained.PriceIdentity)
		phase := RootFencePhase(uint8(RootFenceDisseminating) + index)
		b, err := writer.selected()
		require.NoError(t, err)
		input := x43R5GasInput(source.selected, RootGasAdvanceFunctionName, []byte{index}, 1300, byte(0x43+index))
		_, _, err = owner.Drive(input, 1300)
		require.ErrorIs(t, err, ErrRootEffectivity, "missing canonical phase receipt")
		source.completed[phase] = RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(source.selected.TransitionID),
			Lineage: b.old.ref.lineage, Old: b.old.ref.version, Target: b.target.ref.version,
			Binding: bytes.Clone(source.selected.PhaseBindings[index]), Shards: append([]uint32(nil), source.selected.Shards...),
			Commitment: r04TestDigest("SYNTHETIC complete C8 receipt")}
		short := x43R5GasInput(source.selected, RootGasAdvanceFunctionName, []byte{index}, 1299, byte(0x43+index))
		if index == 3 {
			short.GasProvided = 999
		}
		_, _, err = owner.Drive(short, short.GasProvided)
		require.ErrorIs(t, err, ErrCarrierUnderfunded)
		wrong := x43R5GasInput(source.selected, RootGasAdvanceFunctionName, []byte{index + 1}, 1300, byte(0x43+index))
		_, _, err = owner.Drive(wrong, 1300)
		require.ErrorIs(t, err, ErrCarrierFunding)
		available := uint64(1300)
		if index == 3 {
			available = 1000
			input.GasProvided = available
		}
		output, remaining, err = owner.Drive(input, available)
		require.NoError(t, err)
		require.Zero(t, remaining)
		if index == 3 {
			require.Empty(t, output.OutputAccounts)
		} else {
			require.Len(t, output.OutputAccounts, len(source.selected.Shards))
		}
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	writer, _ = x54RootWriter(t, meta.store, source)
	owner, err = NewRootGasPhaseOwner(writer, quote, emitter, 4096)
	require.NoError(t, err)
	retained, err := owner.Read(source.selected)
	require.NoError(t, err)
	require.Equal(t, uint8(5), retained.Paid)
	foreign := rootSelectedCopy(source.selected)
	foreign.Keys.Current = []byte(core.ProtectedKeyPrefix + "SYNTHETIC-foreign-current")
	_, err = owner.Read(foreign)
	require.ErrorIs(t, err, ErrCarrierFunding)
	progress, err := writer.ReadProgress()
	require.NoError(t, err)
	require.Equal(t, RootFenceTerminal, progress.Phase)
	_, _, err = owner.Drive(x43R5GasInput(source.selected, RootGasAdvanceFunctionName, []byte{3}, 1000, 0x50), 1000)
	require.ErrorIs(t, err, ErrCarrierFunding, "terminal replay must refuse")
	account, err := writer.account()
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue([]byte(rootGasPhaseTotalKey), []byte("SYNTHETIC corrupt ledger")))
	require.NoError(t, meta.store.SaveAccount(account))
	_, err = owner.Read(source.selected)
	require.ErrorIs(t, err, ErrCarrierFunding, "corrupt aggregate capacity cannot support a retained phase")
}
