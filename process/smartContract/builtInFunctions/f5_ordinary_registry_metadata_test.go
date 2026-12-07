package builtInFunctions

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The normal upstream registry remains stable across independently configured
// local factories. Observe metadata and registrations only, never a token call.
func TestF5OrdinaryBuiltInFactoryRegistryReadback(t *testing.T) {
	makeFactory := func(value uint64) vmcommon.BuiltInFunctionFactory {
		args := createMockArguments()
		gasMap := make(map[string]map[string]uint64)
		fillGasMapInternal(gasMap, value)
		schedule := testscommon.NewGasScheduleNotifierMock(gasMap)
		var subscribers []core.GasScheduleSubscribeHandler
		schedule.RegisterNotifyHandlerCalled = func(handler core.GasScheduleSubscribeHandler) {
			subscribers = append(subscribers, handler)
			handler.GasScheduleChange(gasMap)
		}
		args.GasSchedule = schedule
		f, err := CreateBuiltInFunctionsFactory(args)
		require.NoError(t, err)
		require.NotNil(t, f)
		require.Len(t, subscribers, 1)
		require.Same(t, f, subscribers[0])
		require.Equal(t, value, schedule.LatestGasSchedule()[common.BuiltInCost]["ESDTTransfer"])
		require.False(t, f.BuiltInFunctionContainer().IsInterfaceNil())
		require.False(t, f.NFTStorageHandler().IsInterfaceNil())
		require.False(t, f.ESDTGlobalSettingsHandler().IsInterfaceNil())
		return f
	}

	first, second := makeFactory(1), makeFactory(7)
	left, right := first.BuiltInFunctionContainer(), second.BuiltInFunctionContainer()
	require.Len(t, left.Keys(), 42)
	require.Equal(t, left.Keys(), right.Keys())

	// These existing names are ordinary standard token VM registry entries;
	// retrieving metadata does not invoke or check execution of an entry.
	for _, name := range []string{
		core.BuiltInFunctionESDTTransfer,
		core.BuiltInFunctionESDTNFTTransfer,
		core.BuiltInFunctionMultiESDTNFTTransfer,
		core.BuiltInFunctionESDTNFTCreate,
	} {
		a, err := left.Get(name)
		require.NoError(t, err)
		b, err := right.Get(name)
		require.NoError(t, err)
		require.False(t, a.IsInterfaceNil())
		require.False(t, b.IsInterfaceNil())
		require.IsType(t, a, b)
		observed, err := left.Get(name)
		require.NoError(t, err)
		require.Same(t, a, observed)
	}
}
