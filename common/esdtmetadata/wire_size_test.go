package esdtmetadata_test

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryNativeMetadataWireBounds(t *testing.T) {
	cases := []struct {
		name   string
		bounds esdtmetadata.NativeMetadataWireBounds
		want   esdtmetadata.NativeMetadataWireSize
	}{
		{"omitted singular fields", esdtmetadata.NativeMetadataWireBounds{}, esdtmetadata.NativeMetadataWireSize{}},
		{"neutral fixture at nonce one", esdtmetadata.NativeMetadataWireBounds{Nonce: 1, NameBytes: 14, CreatorBytes: 32, Royalties: 10000, AttributesBytes: 35}, esdtmetadata.NativeMetadataWireSize{Nonce: 2, Name: 16, Creator: 34, Royalties: 3, Attributes: 37, Total: 92}},
		{"native repeated empty entries", esdtmetadata.NativeMetadataWireBounds{URIEntries: 2}, esdtmetadata.NativeMetadataWireSize{URIs: 4, Total: 4}},
		{"all fields across varint boundary", esdtmetadata.NativeMetadataWireBounds{Nonce: math.MaxUint64, NameBytes: 127, CreatorBytes: 128, Royalties: math.MaxUint32, HashBytes: 1, AttributesBytes: 128, URIEntries: 3, URIBytes: 128}, esdtmetadata.NativeMetadataWireSize{Nonce: 11, Name: 129, Creator: 131, Royalties: 6, Hash: 3, Attributes: 131, URIs: 393, Total: 804}},
		{"no URI occurrences even when value maximum exists", esdtmetadata.NativeMetadataWireBounds{URIBytes: 128}, esdtmetadata.NativeMetadataWireSize{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actual, representable := esdtmetadata.MeasureNativeMetadataWireBounds(tc.bounds)
			require.True(t, representable)
			require.Equal(t, tc.want, actual)
			// Materialize only small inert ordinary DTOs for the independent
			// existing generated native Size and Marshal oracle.
			b := tc.bounds
			m := &esdt.MetaData{Nonce: b.Nonce, Name: make([]byte, b.NameBytes), Creator: make([]byte, b.CreatorBytes),
				Royalties: b.Royalties, Hash: make([]byte, b.HashBytes), Attributes: make([]byte, b.AttributesBytes)}
			for i := uint64(0); i < b.URIEntries; i++ {
				m.URIs = append(m.URIs, make([]byte, b.URIBytes))
			}
			raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(m)
			require.NoError(t, err)
			require.Equal(t, uint64(len(raw)), actual.Total)
			require.Equal(t, uint64(m.Size()), actual.Total)
		})
	}
}

func TestQualM8OrdinaryNativeMetadataWireArithmetic(t *testing.T) {
	// Pure uint64 sizing boundaries, no input allocation or native execution.
	for _, b := range []esdtmetadata.NativeMetadataWireBounds{
		{NameBytes: math.MaxUint64},
		{URIEntries: 1, URIBytes: math.MaxUint64},
		{URIEntries: math.MaxUint64},
		{NameBytes: math.MaxUint64 - 11, Nonce: 1},
	} {
		result, representable := esdtmetadata.MeasureNativeMetadataWireBounds(b)
		require.False(t, representable)
		require.Equal(t, esdtmetadata.NativeMetadataWireSize{}, result)
	}
	result, representable := esdtmetadata.MeasureNativeMetadataWireBounds(esdtmetadata.NativeMetadataWireBounds{NameBytes: math.MaxUint64 - 11})
	require.True(t, representable)
	require.Equal(t, uint64(math.MaxUint64), result.Total)
}
