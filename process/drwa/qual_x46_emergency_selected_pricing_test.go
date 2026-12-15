package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type x46SelectedPriceSource struct {
	prices map[string]CarrierPrice
	calls  []string
}

func (p *x46SelectedPriceSource) IsInterfaceNil() bool { return p == nil }
func (p *x46SelectedPriceSource) CarrierPrice(class string) (CarrierPrice, error) {
	p.calls = append(p.calls, class)
	price, ok := p.prices[class]
	if !ok {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return price, nil
}

func TestX46SelectedEmergencyPricingDelegatesAndFailsClosed(t *testing.T) {
	selected := CarrierPrice{Source: 40_784_800, Destination: 114_500_000, Completion: 23_000_000}
	ordinary := CarrierPrice{Source: 1, Destination: 2, Completion: 3}
	base := &x46SelectedPriceSource{prices: map[string]CarrierPrice{"RegistryDelta": ordinary}}
	emergency := &x46SelectedPriceSource{prices: map[string]CarrierPrice{emergencyHeadCarrierClass: selected}}
	_, err := NewSelectedEmergencyCarrierPricing(nil, emergency, selected)
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, err = NewSelectedEmergencyCarrierPricing(base, nil, selected)
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, err = NewSelectedEmergencyCarrierPricing(base, emergency, CarrierPrice{})
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, err = NewSelectedEmergencyCarrierPricing(base, emergency, CarrierPrice{Source: 1, Destination: 1, Completion: 1})
	require.ErrorIs(t, err, ErrCarrierFunding)
	pricing, err := NewSelectedEmergencyCarrierPricing(base, emergency, selected)
	require.NoError(t, err)
	require.False(t, pricing.IsInterfaceNil())
	got, err := pricing.CarrierPrice("RegistryDelta")
	require.NoError(t, err)
	require.Equal(t, ordinary, got)
	require.Equal(t, []string{"RegistryDelta"}, base.calls)
	got, err = pricing.CarrierPrice(emergencyHeadCarrierClass)
	require.NoError(t, err)
	require.Equal(t, selected, got)
	emergency.prices[emergencyHeadCarrierClass] = CarrierPrice{Source: selected.Source + 1,
		Destination: selected.Destination, Completion: selected.Completion}
	_, err = pricing.CarrierPrice(emergencyHeadCarrierClass)
	require.ErrorIs(t, err, ErrCarrierFunding)
	delete(emergency.prices, emergencyHeadCarrierClass)
	_, err = pricing.CarrierPrice(emergencyHeadCarrierClass)
	require.ErrorIs(t, err, ErrCarrierFunding)
	var absent *SelectedEmergencyCarrierPricing
	_, err = absent.CarrierPrice(emergencyHeadCarrierClass)
	require.ErrorIs(t, err, ErrCarrierFunding)
}
