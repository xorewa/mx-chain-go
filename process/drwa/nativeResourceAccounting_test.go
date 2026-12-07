package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestObserveNativeResourceAccountingOrdinarySourceOwnership(t *testing.T) {
	notifier := testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{
		common.BuiltInCost: {core.BuiltInFunctionESDTTransfer: 200000},
	})
	p, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	// Distinct test-only counter values verify passthrough, not a charge,
	// resource bound, tariff or an actual executed workload.
	gas := &mock.GasHandlerMock{
		TotalGasProvidedCalled:            func() uint64 { return 17 },
		TotalGasProvidedAsScheduledCalled: func() uint64 { return 19 },
		TotalGasRefundedCalled:            func() uint64 { return 2 },
		TotalGasPenalizedCalled:           func() uint64 { return 3 },
	}
	ownerFee, ownerDev := big.NewInt(101), big.NewInt(7)
	fees := &mock.FeeAccumulatorStub{
		GetAccumulatedFeesCalled: func() *big.Int { return ownerFee },
		GetDeveloperFeesCalled:   func() *big.Int { return ownerDev },
	}
	a, err := p.ObserveNativeResourceAccounting(gas, fees)
	require.NoError(t, err)
	require.Equal(t, uint64(17), a.Provided)
	require.Equal(t, uint64(19), a.ProvidedAsScheduled)
	require.Equal(t, uint64(2), a.Refunded)
	require.Equal(t, uint64(3), a.Penalized)
	require.Equal(t, ownerFee, a.AccumulatedFees)
	require.Equal(t, ownerDev, a.DeveloperFees)
	a.AccumulatedFees.SetInt64(0)
	a.DeveloperFees.SetInt64(0)
	require.Equal(t, big.NewInt(101), ownerFee)
	require.Equal(t, big.NewInt(7), ownerDev)

	// A subsequent native schedule publication changes observation identity,
	// without changing the observed gas/fee owner values.
	notifier.GasSchedule = map[string]map[string]uint64{common.BuiltInCost: {core.BuiltInFunctionESDTTransfer: 200001}}
	p.GasScheduleChange(notifier.GasSchedule)
	b, err := p.ObserveNativeResourceAccounting(gas, fees)
	require.NoError(t, err)
	require.NotEqual(t, a.ScheduleSHA256, b.ScheduleSHA256)
	require.Equal(t, a.Provided, b.Provided)
	require.Equal(t, ownerFee, b.AccumulatedFees)
}

func TestObserveNativeResourceAccountingOrdinaryMissingSource(t *testing.T) {
	notifier := testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{
		common.BuiltInCost: {core.BuiltInFunctionESDTTransfer: 200000},
	})
	p, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	_, err = NewGasScheduleCarrierPricing(nil)
	require.Error(t, err)
	gas, fees := &mock.GasHandlerMock{}, &mock.FeeAccumulatorStub{}
	var absentPricing *GasScheduleCarrierPricing
	var absentGas *mock.GasHandlerMock
	var absentFees *mock.FeeAccumulatorStub
	_, err = absentPricing.ObserveNativeResourceAccounting(gas, fees)
	require.ErrorIs(t, err, ErrNativeResourceObservation)
	_, err = (&GasScheduleCarrierPricing{}).ObserveNativeResourceAccounting(gas, fees)
	require.ErrorIs(t, err, ErrNativeResourceObservation)
	_, err = p.ObserveNativeResourceAccounting(absentGas, fees)
	require.ErrorIs(t, err, ErrNativeResourceObservation)
	_, err = p.ObserveNativeResourceAccounting(gas, absentFees)
	require.ErrorIs(t, err, ErrNativeResourceObservation)
	_, err = p.ObserveNativeResourceAccounting(gas, &mock.FeeAccumulatorStub{GetAccumulatedFeesCalled: func() *big.Int { return nil }})
	require.ErrorIs(t, err, ErrNativeResourceObservation)
	_, err = p.ObserveNativeResourceAccounting(gas, &mock.FeeAccumulatorStub{GetDeveloperFeesCalled: func() *big.Int { return nil }})
	require.ErrorIs(t, err, ErrNativeResourceObservation)
	notifier.GasSchedule = nil
	_, err = p.ObserveNativeResourceAccounting(gas, fees)
	require.ErrorIs(t, err, ErrNativeResourceObservation)
}
