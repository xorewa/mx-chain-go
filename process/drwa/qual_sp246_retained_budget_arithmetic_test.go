package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A detached accounting oracle; the numbers represent synthetic budget
// partitions, not selected prices, funding receipts or admitted carriers.
func TestQualSP246RetainedBudgetConservation(t *testing.T) {
	price := CarrierPrice{Destination: 17, Refund: 11, Completion: 5}
	for _, extra := range []uint64{0, 7} {
		provided := uint64(33) + extra
		for used := uint64(0); used <= 17; used++ {
			remaining, err := valueDestinationGas(price, provided, used)
			require.NoError(t, err)
			require.Equal(t, uint64(33)+extra-used, remaining)
			require.Equal(t, provided, used+remaining)
			require.GreaterOrEqual(t, remaining, uint64(16)+extra)
		}
	}
	require.Equal(t, CarrierPrice{Destination: 17, Refund: 11, Completion: 5}, price)
}
