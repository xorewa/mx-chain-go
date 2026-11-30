package factory

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	"github.com/stretchr/testify/require"
)

// A valid existing schedule is propagated to registered local observers.
// No system contract is executed.
func TestQualSP218Z4Broad4OrdinaryGasScheduleObservers(t *testing.T) {
	factory, err := NewSystemSCFactory(createMockNewSystemScFactoryArgs())
	require.NoError(t, err)
	schedule, err := common.LoadGasScheduleConfig("../../cmd/node/config/gasSchedules/gasScheduleV3.toml")
	require.NoError(t, err)
	observed := map[string]vm.GasCost{}
	for _, key := range []string{"observer one", "observer two"} {
		require.NoError(t, factory.systemSCsContainer.Add([]byte(key), &mock.SystemSCStub{
			SetNewGasCostCalled: func(cost vm.GasCost) { observed[key] = cost },
		}))
	}
	factory.GasScheduleChange(schedule)
	require.Len(t, observed, 2)
	for _, cost := range observed {
		require.Equal(t, factory.gasCost, cost)
		require.Equal(t, schedule[common.BaseOperationCost]["StorePerByte"], cost.BaseOperationCost.StorePerByte)
		require.Positive(t, cost.BaseOperationCost.StorePerByte)
	}
}
