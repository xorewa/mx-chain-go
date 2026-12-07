package drwa

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached source outcome supplier: the settlement vs return classification,
// exact quantity and accounting observations are already supplied by this
// fixture. The component consumes their independent receipt coordinates and
// numeric position effects, never a native transaction or a proof.
func TestQualR50SP250DetachedValueOutcomes(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	for _, row := range []struct {
		name                          string
		outcome                       SourceReceiptOutcome
		sourceAfter, destinationAfter int64
	}{
		{"settled", SourceReceiptSettled, 7, 8},
		{"returned", SourceReceiptReturned, 10, 5},
	} {
		t.Run(row.name, func(t *testing.T) {
			original := codec.hasher.Compute("detached value fixture " + row.name)
			payer := bytes.Repeat([]byte{3}, 32)
			start := SourceReceiptCoordinates{Shard: 1, Epoch: 2, Nonce: 7, Round: 9}
			pending := SourceReceipt{OriginalHash: original, Payer: payer,
				RefundBeneficiary: make([]byte, 32), Outcome: SourceReceiptPending, Source: start, Updated: start}
			definitive := pending
			definitive.Outcome, definitive.Updated = row.outcome, SourceReceiptCoordinates{Shard: 1, Epoch: 2, Nonce: 8, Round: 10}
			final := definitive
			final.Updated = SourceReceiptCoordinates{Shard: 1, Epoch: 2, Nonce: 9, Round: 11}
			final.GasFinal, final.RefundKnown, final.Completed = true, true, true
			final.ChargedGas, final.RefundedGas, final.RefundBeneficiary = 61, 9, payer
			read := func(observation SourceReceipt) SourceReceipt {
				raw, err := encodeSourceReceipt(codec, observation)
				require.NoError(t, err)
				out, err := decodeSourceReceipt(codec, original, raw)
				require.NoError(t, err)
				require.Equal(t, observation, *out)
				return *out
			}
			pending, definitive, final = read(pending), read(definitive), read(final)
			require.True(t, sourceReceiptNext(pending, definitive))
			require.True(t, sourceReceiptNext(definitive, final))
			require.False(t, definitive.Completed)
			require.False(t, definitive.RefundKnown)
			require.True(t, final.Completed)
			require.Equal(t, row.outcome, final.Outcome)
			require.Equal(t, payer, final.RefundBeneficiary)

			// Separate numeric model of pending ownership. Quantities
			// are illustrative fixture inputs, not a native position
			// map/root or real producer evidence.
			source := initializedPositionState{family: core.Fungible, quantity: big.NewInt(10)}
			destination := initializedPositionState{family: core.Fungible, quantity: big.NewInt(5)}
			quantity := big.NewInt(3)
			debited, err := source.quantityAfter(false, quantity, 32)
			require.NoError(t, err)
			require.Equal(t, int64(15), new(big.Int).Add(new(big.Int).Add(debited, destination.quantity), quantity).Int64())
			source.quantity = debited
			if row.outcome == SourceReceiptSettled {
				destination.quantity, err = destination.quantityAfter(true, quantity, 32)
			} else {
				source.quantity, err = source.quantityAfter(true, quantity, 32)
			}
			require.NoError(t, err)
			require.Equal(t, row.sourceAfter, source.quantity.Int64())
			require.Equal(t, row.destinationAfter, destination.quantity.Int64())
			require.Equal(t, int64(15), new(big.Int).Add(source.quantity, destination.quantity).Int64())
		})
	}
}

// Test-scoped native output/schedule supplier at the existing partition
// interface, using wide exact unsigned arithmetic and no selected tariff.
func TestQualR50SP250DetachedWideLocalGasPartition(t *testing.T) {
	const provided = uint64(math.MaxUint64)
	schedule := map[string]map[string]uint64{common.BuiltInCost: {core.BuiltInFunctionESDTTransfer: 17}}
	for _, row := range []struct{ gate, remaining uint64 }{
		{1, math.MaxUint64 - 18},
		{math.MaxUint64 - 17, 0},
		{math.MaxUint64 - 18, 1},
	} {
		output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: row.remaining}
		require.NoError(t, verifyNativeLocalValueGasPartition(schedule, core.BuiltInFunctionESDTTransfer, provided, row.gate, output))
		require.Equal(t, row.remaining, output.GasRemaining)
		require.Equal(t, uint64(17), schedule[common.BuiltInCost][core.BuiltInFunctionESDTTransfer])
	}
}
