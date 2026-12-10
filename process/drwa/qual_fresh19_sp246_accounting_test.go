package drwa

import (
	"math"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// A detached arithmetic oracle using synthetic gas units, not a selected
// tariff or an execution/settlement supplier. Both native arithmetic readers
// must preserve the exact partition at ordinary and large integer values.
func TestQualFresh19SP246DestinationAccountingConservation(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		provided, maximum, used uint64
	}{
		{"zero work", 12, 7, 0},
		{"partial work", 12, 7, 4},
		{"exact work", 12, 7, 7},
		{"large reserve", math.MaxUint64, 7, 4},
		{"large work", math.MaxUint64, math.MaxUint64 - 1, math.MaxUint64 - 1},
		{"zero budget", 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remaining, err := CarrierDestinationGas(tc.provided, tc.maximum, tc.used)
			require.NoError(t, err)
			expected := new(big.Int).Sub(new(big.Int).SetUint64(tc.provided), new(big.Int).SetUint64(tc.used))
			require.Equal(t, expected.Uint64(), remaining)
			require.Equal(t, new(big.Int).SetUint64(tc.provided),
				new(big.Int).Add(new(big.Int).SetUint64(remaining), new(big.Int).SetUint64(tc.used)))
			require.GreaterOrEqual(t, remaining, tc.provided-tc.maximum)
			// A detached price with only a destination partition gives the
			// same arithmetic independently of the retained effect reader.
			if tc.maximum > 0 {
				fromPrice, err := valueDestinationGas(CarrierPrice{Destination: tc.maximum}, tc.provided, tc.used)
				require.NoError(t, err)
				require.Equal(t, remaining, fromPrice)
			}
		})
	}
}
