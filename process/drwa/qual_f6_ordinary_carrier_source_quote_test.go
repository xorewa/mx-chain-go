package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Ordinary isolated price-source arithmetic using the existing Example fixture.
// This does not install a DRWA schedule, create an effect, or assess funding.
func TestQualF6OrdinaryCarrierSourceQuote(t *testing.T) {
	provider := &GasScheduleCarrierPricing{}
	provider.GasScheduleChange(map[string]map[string]uint64{
		CarrierCostSection: {"ExampleSource": 1, "ExampleDestination": 2, "ExampleSuccess": 3, "ExampleRefund": 4, "ExampleCompletion": 5},
	})
	funding := &CarrierFunding{args: ArgsCarrierFunding{Prices: provider}}
	// 2 + max(3,4) + 5 = 11 per leg; 1 + 2 * 11 = 23.
	quote, err := funding.quoteActiveCarrier("Example", 2, 29)
	require.NoError(t, err)
	require.Equal(t, activeCarrierQuote{price: CarrierPrice{Source: 1, Destination: 2, Success: 3, Refund: 4, Completion: 5},
		legGas: 11, total: 23, remaining: 6}, quote)
	cost, err := funding.Quote("Example", 2)
	require.NoError(t, err)
	require.Equal(t, quote.total, cost)

	// The same existing native price subscriber changes the synchronous
	// source observation. Prior operation-local data is not mutated.
	provider.GasScheduleChange(map[string]map[string]uint64{
		CarrierCostSection: {"ExampleSource": 11, "ExampleDestination": 12, "ExampleSuccess": 13, "ExampleRefund": 14, "ExampleCompletion": 15},
	})
	updated, err := funding.quoteActiveCarrier("Example", 2, 100)
	require.NoError(t, err)
	// 12 + max(13,14) + 15 = 41; 11 + 2 * 41 = 93.
	require.Equal(t, activeCarrierQuote{price: CarrierPrice{Source: 11, Destination: 12, Success: 13, Refund: 14, Completion: 15},
		legGas: 41, total: 93, remaining: 7}, updated)
	require.Equal(t, uint64(23), quote.total)
	cost, err = funding.Quote("Example", 2)
	require.NoError(t, err)
	require.Equal(t, updated.total, cost)
}

// The read-only ordinary quote API rejects unsupported arguments and does not
// produce a partial quote when the caller's arithmetic budget is too small.
// Example is the same isolated descriptor as the positive unit above; no
// operation, record or selected DRWA carrier is constructed.
func TestQualF6OrdinaryCarrierQuoteArgumentChecks(t *testing.T) {
	provider := &GasScheduleCarrierPricing{}
	provider.GasScheduleChange(map[string]map[string]uint64{
		CarrierCostSection: {"ExampleSource": 1, "ExampleDestination": 2, "ExampleSuccess": 3, "ExampleRefund": 4, "ExampleCompletion": 5},
	})
	funding := &CarrierFunding{args: ArgsCarrierFunding{Prices: provider}}
	for _, test := range []struct {
		class     string
		legs      uint32
		available uint64
		want      error
	}{
		{"Example", 0, 29, ErrCarrierFunding},
		{"AbsentExample", 2, 29, ErrCarrierFunding},
		{"Example", 2, 22, ErrCarrierUnderfunded},
	} {
		quote, err := funding.quoteActiveCarrier(test.class, test.legs, test.available)
		require.ErrorIs(t, err, test.want)
		require.Equal(t, activeCarrierQuote{}, quote)
	}
	quote, err := funding.quoteActiveCarrier("Example", 2, 23)
	require.NoError(t, err)
	require.Equal(t, uint64(23), quote.total)
	require.Zero(t, quote.remaining)
}
