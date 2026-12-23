package drwa

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixCarrierReserveRetainsAdditionOverflow(t *testing.T) {
	price := CarrierPrice{Destination: 1}
	leg, total, remaining, err := carrierReserve(math.MaxUint64, math.MaxUint64, 1, price)
	require.Zero(t, leg)
	require.Zero(t, total)
	require.Zero(t, remaining)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.ErrorIs(t, err, core.ErrAdditionOverflow)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

	leg, total, remaining, err = carrierReserve(5, 1, 1, price)
	require.NoError(t, err)
	require.Equal(t, uint64(1), leg)
	require.Equal(t, uint64(2), total)
	require.Equal(t, uint64(3), remaining)

	_, _, _, err = carrierReserve(math.MaxUint64, 0, 1, CarrierPrice{Destination: math.MaxUint64, Success: 1})
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.ErrorIs(t, err, core.ErrAdditionOverflow)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

	_, _, _, err = carrierReserve(1, 1, 1, price)
	require.Same(t, ErrCarrierUnderfunded, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

func TestY09NeedsfixActivationCapacityRetainsAdditionOverflow(t *testing.T) {
	prices := &x46SelectedPriceSource{prices: map[string]CarrierPrice{
		ActivationStateCarrierClass: {Source: math.MaxUint64, Destination: 1},
	}}
	origin := &ActivationStateOrigin{
		phase:   &BootstrapReadinessOrigin{args: ArgsBootstrapReadinessOrigin{Shards: 1}},
		funding: &CarrierFunding{args: ArgsCarrierFunding{Prices: prices}},
	}
	err := origin.admitsInitialCapacity(math.MaxUint64, 1, math.MaxUint64)
	require.ErrorIs(t, err, ErrActivationReplicationGasLimit)
	require.ErrorIs(t, err, core.ErrAdditionOverflow)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, []string{ActivationStateCarrierClass}, prices.calls)

	prices.prices[ActivationStateCarrierClass] = CarrierPrice{Source: 1, Destination: 1}
	err = origin.admitsInitialCapacity(10, 1, 10)
	require.NoError(t, err)

	prices.prices[ActivationStateCarrierClass] = CarrierPrice{Source: 1, Destination: math.MaxUint64}
	err = origin.admitsInitialCapacity(math.MaxUint64, 1, math.MaxUint64)
	require.ErrorIs(t, err, ErrActivationReplicationGasLimit)
	require.ErrorIs(t, err, core.ErrAdditionOverflow)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

func TestY09NeedsfixCarrierRedriveRetainsCounterOverflow(t *testing.T) {
	w := sp232New(t)
	id, _ := w.open(w.limited())
	f := w.funding
	account, key, binding, raw, err := f.load(AdminEffectCarrierClass, id)
	require.NoError(t, err)
	state, err := f.decode(AdminEffectCarrierClass, binding, raw)
	require.NoError(t, err)
	state.Redrives = math.MaxUint64
	require.NoError(t, f.save(account, key, binding, state))
	_, required, _, err := carrierReserve(math.MaxUint64, state.Price.Source, 1,
		carrierLegPrice(AdminEffectCarrierClass, state.Price))
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.meta.store)
	reservation, err := f.Redrive(AdminEffectCarrierClass, id, 0, required)
	require.Nil(t, reservation)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.ErrorIs(t, err, core.ErrAdditionOverflow)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	after, afterJournal := qualSP224State(t, w.meta.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)

	state.Redrives = 0
	require.NoError(t, f.save(account, key, binding, state))
	reservation, err = f.Redrive(AdminEffectCarrierClass, id, 0, required)
	require.NoError(t, err)
	require.NotNil(t, reservation)
	require.Equal(t, uint64(1), w.fundingState(id).Redrives)
}
