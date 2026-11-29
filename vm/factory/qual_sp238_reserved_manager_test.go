package factory

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38, owner decision 53: collision freedom of the reserved manager
// identity against the system-contract registry the baseline's own factory
// builds, for a running node and for genesis. No contract is registered at
// the address, and the registry is exactly upstream's.
func TestQualSP238ReservedManagerIsFreeInTheSystemContractRegistry(t *testing.T) {
	upstream := map[string]string{string(vm.StakingSCAddress): "staking", string(vm.ValidatorSCAddress): "validator",
		string(vm.ESDTSCAddress): "ESDT", string(vm.GovernanceSCAddress): "governance",
		string(vm.DelegationManagerSCAddress): "delegation manager", string(vm.FirstDelegationSCAddress): "delegation"}
	for name, create := range map[string]func(*systemSCFactory) (vm.SystemSCContainer, error){
		"running node": func(f *systemSCFactory) (vm.SystemSCContainer, error) { return f.Create() },
		"genesis":      func(f *systemSCFactory) (vm.SystemSCContainer, error) { return f.CreateForGenesis() },
	} {
		scFactory, err := NewSystemSCFactory(createMockNewSystemScFactoryArgs())
		require.NoError(t, err, name)
		container, err := create(scFactory)
		require.NoError(t, err, name)
		require.NotZero(t, container.Len(), name)
		for _, key := range container.Keys() {
			require.NotEqual(t, vm.DRWAManagerAddress, key, name)
			require.Contains(t, upstream, string(key), "%s: a system contract the collision check does not know", name)
		}
		_, err = container.Get(vm.DRWAManagerAddress)
		require.Error(t, err, name)
	}
}
