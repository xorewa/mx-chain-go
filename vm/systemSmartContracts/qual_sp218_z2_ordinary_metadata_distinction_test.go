package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Ordinary DTO equality must distinguish independently varied public display
// fields. Both values are detached records; no authority or operation exists.
func TestQualSP218Z2OrdinaryMetadataDistinction(t *testing.T) {
	base := func() ESDTDataV1 {
		return ESDTDataV1{TokenName: []byte("Iris"), TickerName: []byte("IRS"), TokenType: []byte("FungibleESDT"),
			MintedValue: big.NewInt(300), BurntValue: big.NewInt(17), NumDecimals: 6}
	}
	asV2 := func(v ESDTDataV1) *ESDTDataV2 {
		return &ESDTDataV2{TokenName: v.TokenName, TickerName: v.TickerName, TokenType: v.TokenType,
			MintedValue: v.MintedValue, BurntValue: v.BurntValue, NumDecimals: v.NumDecimals}
	}
	for _, tc := range []struct {
		name string
		edit func(*ESDTDataV1)
	}{
		{"name", func(v *ESDTDataV1) { v.TokenName = []byte("Orchid") }},
		{"ticker", func(v *ESDTDataV1) { v.TickerName = []byte("ORC") }},
		{"type", func(v *ESDTDataV1) { v.TokenType = []byte("NonFungibleESDT") }},
		{"minted view", func(v *ESDTDataV1) { v.MintedValue = big.NewInt(301) }},
		{"burnt view", func(v *ESDTDataV1) { v.BurntValue = big.NewInt(18) }},
		{"decimals", func(v *ESDTDataV1) { v.NumDecimals = 7 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, second := base(), base()
			tc.edit(&second)
			require.False(t, first.Equal(&second))
			require.False(t, asV2(first).Equal(asV2(second)))
		})
	}
	var absentV1 *ESDTDataV1
	var absentV2 *ESDTDataV2
	present := base()
	require.True(t, absentV1.Equal(nil))
	require.True(t, absentV2.Equal(nil))
	require.True(t, absentV1.Equal((*ESDTDataV1)(nil)))
	require.True(t, absentV2.Equal((*ESDTDataV2)(nil)))
	require.False(t, present.Equal(absentV1))
	require.False(t, asV2(present).Equal(absentV2))
	require.False(t, absentV1.Equal(&present))
	require.False(t, absentV2.Equal(asV2(present)))
}
