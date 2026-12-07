package esdtmetadata_test

import (
	"encoding/binary"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryDisclosureRevisionCodec(t *testing.T) {
	for _, tc := range []struct {
		revision uint64
		want     []byte
	}{
		{0, []byte{0x0a, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}},
		{0x0102030405060708, []byte{0x0a, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}},
		{math.MaxUint64, []byte{0x0a, 0x08, 255, 255, 255, 255, 255, 255, 255, 255}},
	} {
		// The independent byte oracle specifies repeated Batch field 1,
		// length 8, followed by the exact ordinary unsigned big-endian value.
		got, err := esdtmetadata.EncodeDisclosureRevision(tc.revision)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
		var native batch.Batch
		require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&native, got))
		require.Len(t, native.Data, 1)
		require.Len(t, native.Data[0], 8)
		require.Equal(t, tc.revision, binary.BigEndian.Uint64(native.Data[0]))
		metadata := &esdt.MetaData{Attributes: got}
		wire, ok := esdtmetadata.MeasureNativeMetadataWireBounds(esdtmetadata.NativeMetadataWireBounds{AttributesBytes: uint64(len(got))})
		require.True(t, ok)
		require.Equal(t, uint64(12), wire.Attributes)
		require.Equal(t, uint64(metadata.Size()), wire.Total)
		got[2] ^= 0xff
		again, err := esdtmetadata.EncodeDisclosureRevision(tc.revision)
		require.NoError(t, err)
		require.Equal(t, tc.want, again)
	}
}
