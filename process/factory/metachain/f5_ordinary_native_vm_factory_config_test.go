package metachain

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmfactory "github.com/multiversx/mx-chain-go/vm/factory"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exercise the actual ordinary runtime component factory and its native
// configuration view without starting a node or executing genesis or writes.
func TestF5OrdinaryMetachainVMFactoryConfigurationReadback(t *testing.T) {
	args := createVmContainerMockArgument(makeGasSchedule())
	args.Economics = &economicsmocks.EconomicsHandlerMock{GenesisTotalSupplyCalled: func() *big.Int { return big.NewInt(100000000) }}
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTFlag)
	args.SystemSCConfig.StakingSystemSCConfig.MinUnstakeTokensValue = "1"
	args.SystemSCConfig.GovernanceSystemSCConfig.OwnerAddress = "3132333435363738393031323334353637383930313233343536373839303234"
	args.SystemSCConfig.GovernanceSystemSCConfig.MaxVotingDelayPeriodInEpochs = 30
	args.SystemSCConfig.DelegationManagerSystemSCConfig = config.DelegationManagerSystemSCConfig{
		MinCreationDeposit: "100", MinStakeAmount: "100",
		ConfigChangeAddress: "3132333435363738393031323334353637383930313233343536373839303234",
	}
	args.SystemSCConfig.DelegationSystemSCConfig = config.DelegationSystemSCConfig{MinServiceFee: 0, MaxServiceFee: 100}
	args.SystemSCConfig.ESDTSystemSCConfig.BaseIssuingCost = "1379"
	args.SystemSCConfig.ESDTSystemSCConfig.OwnerAddress = "ordinary-configuration-display"

	storageReads, closes := 0, 0
	hook := &testscommon.BlockChainHookStub{
		GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
			require.Equal(t, vm.ESDTSCAddress, address)
			require.NotEmpty(t, key)
			storageReads++
			return nil, 0, nil
		},
		CloseCalled: func() error { closes++; return nil },
	}
	args.BlockChainHook = hook

	f, err := NewVMContainerFactory(args)
	require.NoError(t, err)
	require.False(t, f.IsInterfaceNil())
	require.Same(t, hook, f.BlockChainHookImpl())
	machines, err := f.Create()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, machines.Close()) })
	require.Equal(t, 1, machines.Len())
	system, err := machines.Get(factory.SystemVirtualMachine)
	require.NoError(t, err)
	require.NotNil(t, system)

	require.NotNil(t, f.SystemSmartContractContainerFactory())
	native := f.SystemSmartContractContainer()
	require.NotNil(t, native)
	want := [][]byte{vm.StakingSCAddress, vm.ValidatorSCAddress, vm.ESDTSCAddress, vm.GovernanceSCAddress, vm.DelegationManagerSCAddress, vm.FirstDelegationSCAddress}
	require.ElementsMatch(t, want, native.Keys())
	require.Equal(t, len(want), native.Len())
	readOnly, err := vmfactory.NewReadOnlySCContainer(native)
	require.NoError(t, err)
	require.ElementsMatch(t, want, readOnly.Keys())
	contract, err := native.Get(vm.ESDTSCAddress)
	require.NoError(t, err)
	observed, err := readOnly.Get(vm.ESDTSCAddress)
	require.NoError(t, err)
	require.Same(t, contract, observed)

	input := &vmcommon.ContractCallInput{
		VMInput:       vmcommon.VMInput{CallerAddr: make([]byte, 32), CallValue: big.NewInt(0), GasProvided: 100000},
		RecipientAddr: vm.ESDTSCAddress, Function: "getContractConfig",
	}
	out, err := system.RunSmartContractCall(input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Equal(t, [][]byte{[]byte(args.SystemSCConfig.ESDTSystemSCConfig.OwnerAddress), big.NewInt(1379).Bytes(), {10}, {20}}, out.ReturnData)
	cost := args.GasSchedule.LatestGasSchedule()[common.MetaChainSystemSCsCost]["ESDTOperations"]
	require.Equal(t, input.GasProvided-cost, out.GasRemaining)
	require.Empty(t, out.Logs)
	for _, account := range out.OutputAccounts {
		require.Empty(t, account.StorageUpdates)
	}
	require.Equal(t, 1, storageReads)
	require.NoError(t, f.Close())
	require.Equal(t, 1, closes)
}
