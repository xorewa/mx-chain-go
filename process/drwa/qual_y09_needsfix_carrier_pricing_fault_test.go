package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y09EmergencyPriceFault struct {
	price CarrierPrice
	err   error
	calls int
}

func (p *y09EmergencyPriceFault) CarrierPrice(string) (CarrierPrice, error) {
	p.calls++
	if p.err != nil {
		return CarrierPrice{}, p.err
	}
	return p.price, nil
}

func (p *y09EmergencyPriceFault) IsInterfaceNil() bool { return p == nil }

func TestY09NeedsfixSelectedEmergencyPriceFaultKeepsClass(t *testing.T) {
	selected := CarrierPrice{Source: 7, Destination: 11, Completion: 13}
	ordinary := CarrierPrice{Source: 2, Destination: 3, Completion: 5}
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("selected emergency price", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := &x46SelectedPriceSource{prices: map[string]CarrierPrice{"RegistryDelta": ordinary}}
			source := &y09EmergencyPriceFault{price: selected}
			cause := errors.New("selected price source unavailable")
			t.Run("constructor", func(t *testing.T) {
				source.err = tc.wrap(cause)
				pricing, err := NewSelectedEmergencyCarrierPricing(base, source, selected)
				require.Nil(t, pricing)
				require.ErrorIs(t, err, ErrCarrierFunding)
				require.ErrorIs(t, err, cause)
				require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
				require.Equal(t, 1, source.calls)
			})

			source.err = nil
			pricing, err := NewSelectedEmergencyCarrierPricing(base, source, selected)
			require.NoError(t, err)
			before := source.calls
			got, err := pricing.CarrierPrice("RegistryDelta")
			require.NoError(t, err)
			require.Equal(t, ordinary, got)
			require.Equal(t, []string{"RegistryDelta"}, base.calls)
			require.Equal(t, before, source.calls, "ordinary class does not consult selected emergency source")

			t.Run("selected read", func(t *testing.T) {
				source.err = tc.wrap(cause)
				got, err := pricing.CarrierPrice(emergencyHeadCarrierClass)
				require.Equal(t, CarrierPrice{}, got)
				require.ErrorIs(t, err, ErrCarrierFunding)
				require.ErrorIs(t, err, cause)
				require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
				require.Equal(t, before+1, source.calls)
			})
		})
	}
}
