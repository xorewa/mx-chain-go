package systemSmartContracts

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryBootstrapPublicLabels(t *testing.T) {
	// These are detached native DTO codec vectors, not programme names,
	// selected configuration, tokens or a native registration operation.
	maximum := uint32(10)
	input := M8BootstrapPublicLabelsInput{
		TokenName: M8BootstrapLabelInput{Labels: []esdtmetadata.NativeLabelEntry{
			{ID: "B", Value: []byte("LongerName")},
			{ID: "A", Value: []byte("Alpha")},
		}, SelectedID: "A"},
		TickerName: M8BootstrapLabelInput{Labels: []esdtmetadata.NativeLabelEntry{
			{ID: "A", Value: []byte("ABC")},
			{ID: "B", Value: []byte("XYZ01")},
		}, SelectedID: "B"},
		EffectiveMaxTokenNameLength: &maximum,
	}
	got := MeasureM8BootstrapPublicLabels(input)
	require.Equal(t, M8BootstrapLabelMaterial{
		Compiled: true, SelectionFound: true, NativeGrammarMatches: true,
		EnumIDs: []string{"A", "B"}, SelectedID: "A", SelectedValue: []byte("Alpha"),
		MaximumValueBytes: 10, MaximumNativeFieldBytes: 12,
	}, got.TokenName)
	require.Equal(t, M8BootstrapLabelMaterial{
		Compiled: true, SelectionFound: true, NativeGrammarMatches: true,
		EnumIDs: []string{"A", "B"}, SelectedID: "B", SelectedValue: []byte("XYZ01"),
		MaximumValueBytes: 5, MaximumNativeFieldBytes: 7,
	}, got.TickerName)
	require.Equal(t, uint32(10), *got.EffectiveMaxTokenNameLength)
	require.True(t, *got.NameEffectiveMaximumMatches)

	// Actual generated native definition fields are distinct from per-nonce
	// metadata. Verify both exact byte fields and their wire contribution.
	definition := &ESDTDataV2{TokenName: []byte("LongerName"), TickerName: got.TickerName.SelectedValue}
	base := (&ESDTDataV2{}).Size()
	require.Equal(t, got.TokenName.MaximumNativeFieldBytes+got.TickerName.MaximumNativeFieldBytes, uint64(definition.Size()-base))
	encoded, err := (&marshal.GogoProtoMarshalizer{}).Marshal(definition)
	require.NoError(t, err)
	var decoded ESDTDataV2
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&decoded, encoded))
	require.Equal(t, []byte("LongerName"), decoded.TokenName)
	require.Equal(t, []byte("XYZ01"), decoded.TickerName)

	maximum = 9
	require.Equal(t, uint32(10), *got.EffectiveMaxTokenNameLength)
	tooLong := MeasureM8BootstrapPublicLabels(input)
	require.False(t, *tooLong.NameEffectiveMaximumMatches)
	require.True(t, tooLong.TokenName.NativeGrammarMatches)
	input.EffectiveMaxTokenNameLength = nil
	unknown := MeasureM8BootstrapPublicLabels(input)
	require.Nil(t, unknown.EffectiveMaxTokenNameLength)
	require.Nil(t, unknown.NameEffectiveMaximumMatches)

	input.TokenName.Labels[0].Value = []byte("two words")
	input.TickerName.Labels[0].Value = []byte("lower")
	input.TickerName.SelectedID = "unselected"
	shape := MeasureM8BootstrapPublicLabels(input)
	require.False(t, shape.TokenName.NativeGrammarMatches)
	require.False(t, shape.TickerName.NativeGrammarMatches)
	require.False(t, shape.TickerName.SelectionFound)
	input.TokenName.Labels = nil
	input.EffectiveMaxTokenNameLength = &maximum
	absent := MeasureM8BootstrapPublicLabels(input)
	require.False(t, absent.TokenName.Compiled)
	require.False(t, *absent.NameEffectiveMaximumMatches)
}
