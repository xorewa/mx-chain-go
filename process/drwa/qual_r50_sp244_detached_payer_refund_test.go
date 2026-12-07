package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Test-scoped, already-observed accounting supplier. The mode labels and
// payer/refund observations are literal fixture premises, not proofs of a
// guardian, signature, admission, relay flag, fee schedule or final block.
// Check the common receipt representation without changing native charging.
func TestQualR50SP244DetachedPayerRefundEquivalence(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	sender := bytes.Repeat([]byte{1}, 32)
	relayer := bytes.Repeat([]byte{2}, 32)
	for _, row := range []struct {
		mode              string
		payer             []byte
		charged, refunded uint64
		fee, refund       int64
	}{
		{"plain", sender, 30, 10, 90, 30},
		{"guarded", sender, 35, 10, 105, 30},
		{"relayed", relayer, 40, 12, 120, 36},
		{"guarded-relayed", relayer, 45, 12, 135, 36},
	} {
		t.Run(row.mode, func(t *testing.T) {
			// Native values may differ by ordinary mode. The actual
			// accounting source, not the DRWA classification, supplies
			// these values. Only the payer identity follows the fixture.
			coords := SourceReceiptCoordinates{Shard: core.MetachainShardId, Epoch: 5, Nonce: 17, Round: 20}
			original := codec.hasher.Compute("detached payer fixture " + row.mode)
			local := NativeLifecycleReceipt{
				OriginalHash: original, Payer: row.payer, RefundBeneficiary: row.payer,
				ChargedGas: row.charged, RefundGas: row.refunded, FeeAtomic: big.NewInt(row.fee), RefundAtomic: big.NewInt(row.refund),
				NativeCompleted: true, LocalRefund: true, Coordinates: coords,
			}
			raw, err := encodeNativeLifecycleReceipt(codec, local)
			require.NoError(t, err)
			decoded, err := decodeNativeLifecycleReceipt(codec, original, raw)
			require.NoError(t, err)
			require.Equal(t, row.payer, decoded.Payer)
			require.Equal(t, row.payer, decoded.RefundBeneficiary)
			require.Equal(t, row.charged, decoded.ChargedGas)
			require.Equal(t, row.refunded, decoded.RefundGas)
			require.Equal(t, row.fee, decoded.FeeAtomic.Int64())
			require.Equal(t, row.refund, decoded.RefundAtomic.Int64())
			require.Equal(t, coords, decoded.Coordinates)
			require.True(t, decoded.NativeCompleted)
			// Receipt semantics do not imply any canonical source
			// completion or controlled holder admission. The decoding
			// is detached from the supplier's address storage.
			decoded.Payer[0] = 0
			again, err := decodeNativeLifecycleReceipt(codec, original, raw)
			require.NoError(t, err)
			require.Equal(t, row.payer, again.Payer)
			require.Equal(t, row.payer, again.RefundBeneficiary)
		})
	}
}
