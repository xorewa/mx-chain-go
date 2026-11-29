package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Compare detached scalar representations only. No configuration is installed
// or consulted by a contract, and no owner/role data is supplied.
func TestQualSP218Z2OrdinaryConfigDTOScalarEquality(t *testing.T) {
	makeDTO := func() *ESDTConfig {
		return &ESDTConfig{
			BaseIssuingCost:    big.NewInt(75),
			MinTokenNameLength: 3,
			MaxTokenNameLength: 20,
		}
	}

	for _, tc := range []struct {
		name   string
		change func(*ESDTConfig)
	}{
		{"cost display", func(v *ESDTConfig) { v.BaseIssuingCost = big.NewInt(76) }},
		{"minimum display", func(v *ESDTConfig) { v.MinTokenNameLength = 4 }},
		{"maximum display", func(v *ESDTConfig) { v.MaxTokenNameLength = 21 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, second := makeDTO(), makeDTO()
			require.True(t, first.Equal(second))
			tc.change(second)
			require.False(t, first.Equal(second))
			require.False(t, second.Equal(first))
		})
	}

	var absent *ESDTConfig
	require.True(t, absent.Equal(nil))
	require.True(t, absent.Equal((*ESDTConfig)(nil)))
	require.False(t, makeDTO().Equal(absent))
	require.False(t, absent.Equal(makeDTO()))
}
