package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP279OrdinaryPriceDescriptorOwnsItsSnapshot(t *testing.T) {
	pricing := &GasScheduleCarrierPricing{}
	// Fictional descriptor values exercise only in-memory data ownership.
	// They are not a carrier tariff or a native operation fixture.
	descriptor := map[string]uint64{
		"ExampleSource": 11, "ExampleDestination": 12,
		"ExampleSuccess": 13, "ExampleRefund": 14, "ExampleCompletion": 15,
	}
	publication := map[string]map[string]uint64{CarrierCostSection: descriptor}
	pricing.GasScheduleChange(publication)

	first, err := pricing.CarrierPrice("Example")
	require.NoError(t, err)
	require.Equal(t, CarrierPrice{Source: 11, Destination: 12, Success: 13, Refund: 14, Completion: 15}, first)

	// A caller can reuse its own ordinary map for the next publication.
	for name := range descriptor {
		descriptor[name] += 10
	}
	unchanged, err := pricing.CarrierPrice("Example")
	require.NoError(t, err)
	require.Equal(t, first, unchanged)

	pricing.GasScheduleChange(publication)
	second, err := pricing.CarrierPrice("Example")
	require.NoError(t, err)
	require.Equal(t, CarrierPrice{Source: 21, Destination: 22, Success: 23, Refund: 24, Completion: 25}, second)
	require.Equal(t, CarrierPrice{Source: 11, Destination: 12, Success: 13, Refund: 14, Completion: 15}, first)
}
