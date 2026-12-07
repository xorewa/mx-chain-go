package factory

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	processfactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmprocess "github.com/multiversx/mx-chain-go/vm/process"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The ordinary native ESDT configuration is initialized by the actual
// standard genesis system VM and read back through both genuine factory
// containers. This is a detached component test, not a chain genesis,
// deployment, protected operation or fee/tariff qualification.
func TestF5OrdinarySystemVMFactoryGenesisConfigurationReadback(t *testing.T) {
	type nativeFixture struct {
		factory   *systemSCFactory
		container vm.SystemSCContainer
		system    vmcommon.VMExecutionHandler
		schedule  map[string]map[string]uint64
		stored    map[string][]byte
	}
	code := bytes.Clone(vm.ESDTSCAddress)
	fee := big.NewInt(1379)
	marshaller := &marshal.GogoProtoMarshalizer{}
	makeFixture := func(genesis bool) nativeFixture {
		args := createMockNewSystemScFactoryArgs()
		args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTFlag)
		args.Marshalizer = marshaller
		args.SystemSCConfig.ESDTSystemSCConfig.BaseIssuingCost = fee.String()
		args.SystemSCConfig.ESDTSystemSCConfig.OwnerAddress = "ordinary-config-owner"
		stored := make(map[string][]byte)
		host, err := systemSmartContracts.NewVMContext(systemSmartContracts.VMContextArgs{
			BlockChainHook: &mock.BlockChainHookStub{
				GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
					if !bytes.Equal(address, vm.ESDTSCAddress) {
						return nil, 0, nil
					}
					return bytes.Clone(stored[string(key)]), 0, nil
				},
			},
			CryptoHook: hooks.NewVMCryptoHook(), InputParser: parsers.NewCallArgsParser(),
			ValidatorAccountsDB: &stateMock.AccountsStub{}, UserAccountsDB: &stateMock.AccountsStub{},
			ChanceComputer: &mock.RaterMock{}, EnableEpochsHandler: args.EnableEpochsHandler,
		})
		require.NoError(t, err)
		args.SystemEI = host
		f, err := NewSystemSCFactory(args)
		require.NoError(t, err)
		require.False(t, f.IsInterfaceNil())
		var container vm.SystemSCContainer
		if genesis {
			container, err = f.CreateForGenesis()
		} else {
			container, err = f.Create()
		}
		require.NoError(t, err)
		require.False(t, container.IsInterfaceNil())
		want := [][]byte{vm.StakingSCAddress, vm.ValidatorSCAddress, vm.ESDTSCAddress, vm.GovernanceSCAddress}
		if !genesis {
			want = append(want, vm.DelegationManagerSCAddress, vm.FirstDelegationSCAddress)
		}
		require.Equal(t, len(want), container.Len())
		require.ElementsMatch(t, want, container.Keys())
		readOnly, err := NewReadOnlySCContainer(container)
		require.NoError(t, err)
		require.False(t, readOnly.IsInterfaceNil())
		require.Equal(t, container.Len(), readOnly.Len())
		require.ElementsMatch(t, want, readOnly.Keys())
		contract, err := container.Get(vm.ESDTSCAddress)
		require.NoError(t, err)
		require.NotNil(t, contract)
		observedContract, err := readOnly.Get(vm.ESDTSCAddress)
		require.NoError(t, err)
		require.Same(t, contract, observedContract)
		require.True(t, observedContract.CanUseContract())
		system, err := vmprocess.NewSystemVM(vmprocess.ArgsNewSystemVM{
			SystemEI: host, SystemContracts: readOnly, VmType: processfactory.SystemVirtualMachine, GasSchedule: args.GasSchedule,
		})
		require.NoError(t, err)
		return nativeFixture{f, container, system, args.GasSchedule.LatestGasSchedule(), stored}
	}

	genesis := makeFixture(true)
	live := makeFixture(false)
	initial, err := genesis.system.RunSmartContractCreate(&vmcommon.ContractCreateInput{
		VMInput:      vmcommon.VMInput{CallerAddr: bytes.Clone(vm.ESDTSCAddress), CallValue: big.NewInt(0)},
		ContractCode: bytes.Clone(code),
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, initial.ReturnCode)
	require.Len(t, initial.OutputAccounts, 1)
	account := initial.OutputAccounts[string(vm.ESDTSCAddress)]
	require.NotNil(t, account)
	require.Equal(t, code, account.Code)
	require.Len(t, account.StorageUpdates, 1)
	require.Empty(t, initial.Logs)

	// Store only the native ordinary ESDT initialization's exact configuration
	// output in the detached fixtures. No authority or protected state is
	// populated, and no VM output or source operand is replaced.
	for key, update := range account.StorageUpdates {
		require.Equal(t, []byte(key), update.Offset)
		require.NotEmpty(t, update.Data)
		cfg := &systemSmartContracts.ESDTConfig{}
		require.NoError(t, marshaller.Unmarshal(cfg, update.Data))
		require.Equal(t, []byte("ordinary-config-owner"), cfg.OwnerAddress)
		require.Equal(t, fee, cfg.BaseIssuingCost)
		require.Equal(t, uint32(10), cfg.MinTokenNameLength)
		require.Equal(t, uint32(20), cfg.MaxTokenNameLength)
		genesis.stored[key] = bytes.Clone(update.Data)
		live.stored[key] = bytes.Clone(update.Data)
	}

	read := func(f nativeFixture) *vmcommon.VMOutput {
		input := &vmcommon.ContractCallInput{
			VMInput:       vmcommon.VMInput{CallerAddr: bytes.Repeat([]byte{1}, 32), CallValue: big.NewInt(0), GasProvided: 100000},
			RecipientAddr: bytes.Clone(vm.ESDTSCAddress), Function: "getContractConfig",
		}
		out, err := f.system.RunSmartContractCall(input)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.Equal(t, [][]byte{[]byte("ordinary-config-owner"), fee.Bytes(), {10}, {20}}, out.ReturnData)
		require.Equal(t, input.GasProvided-f.factory.gasCost.MetaChainSystemSCsCost.ESDTOperations, out.GasRemaining)
		require.Empty(t, out.Logs)
		for _, a := range out.OutputAccounts {
			require.Empty(t, a.StorageUpdates)
		}
		require.Len(t, f.stored, 1)
		for key, update := range account.StorageUpdates {
			require.Equal(t, update.Data, f.stored[key])
		}
		return out
	}
	first := read(genesis)
	require.Equal(t, first, read(live))
	for _, f := range []nativeFixture{genesis, live} {
		schedule := make(map[string]map[string]uint64, len(f.schedule))
		for section, values := range f.schedule {
			schedule[section] = make(map[string]uint64, len(values))
			for name, value := range values {
				schedule[section][name] = value
			}
		}
		oldCost := f.factory.gasCost.MetaChainSystemSCsCost.ESDTOperations
		schedule[common.MetaChainSystemSCsCost]["ESDTOperations"] = oldCost + 17
		f.factory.GasScheduleChange(schedule)
		require.Equal(t, oldCost+17, f.factory.gasCost.MetaChainSystemSCsCost.ESDTOperations)
		out := read(f)
		require.Equal(t, first.ReturnData, out.ReturnData)
		require.Equal(t, first.GasRemaining-17, out.GasRemaining)
	}
	require.Equal(t, read(genesis), read(live))
	require.ElementsMatch(t, [][]byte{vm.StakingSCAddress, vm.ValidatorSCAddress, vm.ESDTSCAddress, vm.GovernanceSCAddress}, genesis.container.Keys())
	require.Len(t, live.container.Keys(), 6)
	require.NoError(t, genesis.system.Close())
	require.NoError(t, live.system.Close())
	// Keep the source-native address identity, not a synthetic mapped target.
	require.Equal(t, core.ESDTSCAddress, code)
}
