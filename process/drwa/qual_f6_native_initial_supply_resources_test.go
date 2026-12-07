package drwa

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// Accounting-only fixture units: not a schedule, selected tariff, authority,
// supply certificate, or admitting native transaction.
func TestQualF6NativeInitialSupplyResourcePartition(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		available, gate, remaining uint64
		funded                     bool
	}{
		{"unselected", 80, 0, 0, false},
		{"insufficient", 20, 21, 0, false},
		{"exact gate only", 21, 21, 0, true},
		{"native intrinsic remainder", 80, 21, 59, true},
		{"full uint64 partition", math.MaxUint64, 1, math.MaxUint64 - 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := nativeInitialSupplyResources{gateGas: tc.gate}
			remaining, err := r.remainingGas(tc.available)
			if !tc.funded {
				require.ErrorIs(t, err, ErrCarrierUnderfunded)
				require.Zero(t, remaining)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.remaining, remaining)
			require.Equal(t, tc.available, remaining+tc.gate)
		})
	}
}
