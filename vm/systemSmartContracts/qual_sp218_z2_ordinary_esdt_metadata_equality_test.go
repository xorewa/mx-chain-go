package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Compare independent ordinary presentation DTO instances. Only public label
// and numeric report data are supplied; no authority or execution is exercised.
func TestQualSP218Z2OrdinaryESDTMetadataEquality(t *testing.T) {
	newV1 := func() *ESDTDataV1 {
		return &ESDTDataV1{TokenName: []byte("Orchid"), TickerName: []byte("ORC"),
			TokenType: []byte("FungibleESDT"), MintedValue: big.NewInt(513), BurntValue: big.NewInt(19), NumDecimals: 6}
	}
	newV2 := func() *ESDTDataV2 {
		return &ESDTDataV2{TokenName: []byte("Orchid"), TickerName: []byte("ORC"),
			TokenType: []byte("FungibleESDT"), MintedValue: big.NewInt(513), BurntValue: big.NewInt(19), NumDecimals: 6}
	}
	v1a, v1b := newV1(), newV1()
	require.True(t, v1a.Equal(v1b))
	require.True(t, v1a.Equal(*v1b))
	v2a, v2b := newV2(), newV2()
	require.True(t, v2a.Equal(v2b))
	require.True(t, v2a.Equal(*v2b))
}
