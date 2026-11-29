package esdtSupply

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The supply report default values are independent in-memory DTO fields.
func TestQualSP218Z2OrdinarySupplyReportDefaults(t *testing.T) {
	t.Parallel()

	first := newSupplyESDTZero()
	second := newSupplyESDTZero()
	zero := big.NewInt(0)
	require.Equal(t, &SupplyESDT{Supply: zero, Minted: zero, Burned: zero}, first)
	require.Equal(t, first, second)
	first.Supply.SetInt64(42)
	require.Equal(t, big.NewInt(42), first.Supply)
	require.Equal(t, zero, first.Minted)
	require.Equal(t, zero, first.Burned)
	require.Equal(t, &SupplyESDT{Supply: zero, Minted: zero, Burned: zero}, second)
}
