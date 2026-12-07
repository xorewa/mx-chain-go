package esdtmetadata_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryNativeRoyaltyDomain(t *testing.T) {
	domain := esdtmetadata.NativeRoyaltyDomain()
	require.Equal(t, esdtmetadata.RoyaltyDomain{
		Minimum: 0, Maximum: 10000,
		MaximumProtobufValueBytes: 2, MaximumProtobufFieldBytes: 3,
		MaximumDisplayDecimalBytes: 5, ZeroOmittedInProtobuf: true, ZeroDisplay: "0",
	}, domain)
	owner := &marshal.GogoProtoMarshalizer{}
	// Known ordinary native scalar framing, not transaction or policy inputs.
	for _, row := range []struct {
		value   uint32
		wire    []byte
		display string
	}{
		{0, nil, "0"}, {1, []byte{0x20, 0x01}, "1"},
		{127, []byte{0x20, 0x7f}, "127"}, {128, []byte{0x20, 0x80, 0x01}, "128"},
		{10000, []byte{0x20, 0x90, 0x4e}, "10000"},
	} {
		native := &esdt.MetaData{Royalties: row.value}
		wire, err := owner.Marshal(native)
		require.NoError(t, err)
		require.Equal(t, len(row.wire), len(wire))
		if len(row.wire) > 0 {
			require.Equal(t, row.wire, wire)
		}
		var decoded esdt.MetaData
		require.NoError(t, owner.Unmarshal(&decoded, wire))
		require.Equal(t, native, &decoded)
		display, present := esdtmetadata.ReadDisplay(&decoded)
		require.True(t, present)
		require.Equal(t, row.display, display.Royalties)
	}
}
