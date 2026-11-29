package esdtSupply

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached reporting representation only; values are not actual token
// supply, ledger updates, accounting inputs or processing instructions.
func TestQualSP218Z2OrdinarySupplyReportCompleteRoundTrip(t *testing.T) {
	input := &SupplyESDT{Supply: big.NewInt(75), Burned: big.NewInt(25), Minted: big.NewInt(100), RecomputedSupply: true}
	want := []byte{0x0a, 2, 0, 75, 0x12, 2, 0, 25, 0x1a, 2, 0, 100, 0x20, 1}
	for _, deterministic := range []bool{false, true} {
		got, err := input.XXX_Marshal(make([]byte, len(want)), deterministic)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	var decoded SupplyESDT
	require.NoError(t, decoded.XXX_Unmarshal(want))
	require.True(t, decoded.Equal(input))
	require.Equal(t, big.NewInt(75), decoded.GetSupply())
	require.Equal(t, big.NewInt(25), decoded.GetBurned())
	require.Equal(t, big.NewInt(100), decoded.GetMinted())
	require.True(t, decoded.GetRecomputedSupply())
	decoded.XXX_DiscardUnknown()
	require.True(t, decoded.Equal(input))

	var merged SupplyESDT
	merged.XXX_Merge(&SupplyESDT{RecomputedSupply: true})
	emptyAmounts := []byte{0x0a, 1, 0, 0x12, 1, 0, 0x1a, 1, 0, 0x20, 1}
	got, err := merged.Marshal()
	require.NoError(t, err)
	require.Equal(t, emptyAmounts, got)
	merged.Reset()
	got, err = merged.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x0a, 1, 0, 0x12, 1, 0, 0x1a, 1, 0}, got)
}

func TestQualSP218Z2OrdinarySupplyReportForwardWire(t *testing.T) {
	base := []byte{0x0a, 2, 0, 75, 0x12, 2, 0, 25, 0x1a, 2, 0, 100}
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"integer", []byte{0xa0, 6, 0x96, 1}},
		{"fixed64", []byte{0xa9, 6, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"text", []byte{0xb2, 6, 2, 'o', 'k'}},
		{"fixed32", []byte{0xbd, 6, 1, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var value SupplyESDT
			require.NoError(t, value.Unmarshal(append(append([]byte{}, base...), tc.wire...)))
			require.Equal(t, big.NewInt(75), value.GetSupply())
			raw, err := value.Marshal()
			require.NoError(t, err)
			require.Equal(t, base, raw)
		})
	}
}
