package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func sp280LifecycleFixture(hash []byte) NativeLifecycleReceipt {
	payer := bytes.Repeat([]byte{4}, 32)
	return NativeLifecycleReceipt{OriginalHash: hash, Payer: payer, RefundBeneficiary: bytes.Clone(payer),
		ChargedGas: 117, RefundGas: 23, FeeAtomic: big.NewInt(117), RefundAtomic: big.NewInt(23), LocalRefund: true, NativeCompleted: true,
		Coordinates: SourceReceiptCoordinates{Shard: core.MetachainShardId, Epoch: 3, Nonce: 11, Round: 21}}
}

func TestQualSP280LifecycleRecordCodec(t *testing.T) {
	w := sp279Default(t)
	writer, _ := sp280Receipt(t, w)
	r := sp280LifecycleFixture(w.hasher.Compute("native"))
	raw, err := encodeNativeLifecycleReceipt(writer.codec, r)
	require.NoError(t, err)
	got, err := decodeNativeLifecycleReceipt(writer.codec, r.OriginalHash, raw)
	require.NoError(t, err)
	require.Equal(t, r, *got)
	for _, mutate := range []func(*NativeLifecycleReceipt){
		func(v *NativeLifecycleReceipt) { v.OriginalHash = nil },
		func(v *NativeLifecycleReceipt) { v.Payer = nil },
		func(v *NativeLifecycleReceipt) { v.Coordinates.Shard = 0 },
		func(v *NativeLifecycleReceipt) { v.FeeAtomic = nil },
		func(v *NativeLifecycleReceipt) { v.RefundAtomic = nil },
		func(v *NativeLifecycleReceipt) { v.FeeAtomic = big.NewInt(-1) },
		func(v *NativeLifecycleReceipt) { v.RefundAtomic = big.NewInt(-1) },
		func(v *NativeLifecycleReceipt) { v.RefundAtomic = big.NewInt(0) },
		func(v *NativeLifecycleReceipt) { v.RefundGas = 0 },
		func(v *NativeLifecycleReceipt) { v.RefundBeneficiary = nil },
		func(v *NativeLifecycleReceipt) { v.Refused = true },
		func(v *NativeLifecycleReceipt) { v.RefundSCRHash = w.hasher.Compute("local must not have carrier") },
		func(v *NativeLifecycleReceipt) { v.LocalRefund = false },
	} {
		bad := r
		mutate(&bad)
		_, err = encodeNativeLifecycleReceipt(writer.codec, bad)
		require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	}
	_, err = decodeNativeLifecycleReceipt(writer.codec, r.OriginalHash, raw[:len(raw)-1])
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = decodeNativeLifecycleReceipt(writer.codec, w.hasher.Compute("foreign"), raw)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	fields, err := writer.codec.unframeBatch(true, raw, 10)
	require.NoError(t, err)
	fields[5] = append([]byte{0}, fields[5]...)
	bad, err := writer.codec.frameBatch(true, fields...)
	require.NoError(t, err)
	_, err = decodeNativeLifecycleReceipt(writer.codec, r.OriginalHash, bad)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
}
