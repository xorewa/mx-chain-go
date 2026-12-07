package esdtmetadata_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryNativeCreatorMaterial(t *testing.T) {
	// Literal detached metadata bytes, not a real account or public key.
	raw := []byte{1, 2, 3, 4}
	bech, err := pubkeyConverter.NewBech32PubkeyConverter(4, "erd")
	require.NoError(t, err)
	hex, err := pubkeyConverter.NewHexPubkeyConverter(4)
	require.NoError(t, err)
	wire, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.MetaData{Creator: raw})
	require.NoError(t, err)
	require.Equal(t, []byte{0x1a, 4, 1, 2, 3, 4}, wire)
	for _, tc := range []struct {
		name      string
		converter core.PubkeyConverter
		value     []byte
		want      esdtmetadata.CreatorWireMaterial
	}{
		{"bech32 exact", bech, raw, esdtmetadata.CreatorWireMaterial{ConfiguredWidth: 4, NativeValueBytes: 4, NativeFieldBytes: 6, DisplayBytes: 17, MatchesConfiguredWidth: true, Encoded: true, RoundTrip: true}},
		{"hex exact", hex, raw, esdtmetadata.CreatorWireMaterial{ConfiguredWidth: 4, NativeValueBytes: 4, NativeFieldBytes: 6, DisplayBytes: 8, MatchesConfiguredWidth: true, Encoded: true, RoundTrip: true}},
		{"bech32 other width", bech, raw[:2], esdtmetadata.CreatorWireMaterial{ConfiguredWidth: 4, NativeValueBytes: 2, NativeFieldBytes: 4}},
		{"hex other width", hex, raw[:2], esdtmetadata.CreatorWireMaterial{ConfiguredWidth: 4, NativeValueBytes: 2, NativeFieldBytes: 4, DisplayBytes: 4, Encoded: true}},
		{"empty native field", hex, nil, esdtmetadata.CreatorWireMaterial{ConfiguredWidth: 4, Encoded: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, available := esdtmetadata.MeasureNativeCreator(tc.converter, tc.value)
			require.True(t, available)
			require.Equal(t, tc.want, got)
		})
	}
	// Conversion must not overwrite the raw native record.
	require.Equal(t, []byte{1, 2, 3, 4}, raw)
	got, available := esdtmetadata.MeasureNativeCreator(nil, raw)
	require.False(t, available)
	require.Equal(t, esdtmetadata.CreatorWireMaterial{}, got)
}
