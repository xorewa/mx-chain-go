package systemSmartContracts

import (
	"bytes"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmprocess "github.com/multiversx/mx-chain-go/vm/process"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exercise the native system VM's ordinary public issuer and its real host
// readbacks. The fixture persists only the ordinary result's own bytes for a
// subsequent read-only view, not a protected state or simulated admission.
// Pending host balance observations are not processor settlement or tariff.
func TestF5OrdinaryNativeESDTHostReadback(t *testing.T) {
	issuer := bytes.Repeat([]byte{0x31}, 32)
	absent := bytes.Repeat([]byte{0x32}, 32)
	issuerAccount, err := accounts.NewUserAccount(issuer, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
	require.NoError(t, err)
	require.NoError(t, issuerAccount.AddToBalance(big.NewInt(5000)))
	esdtAccount, err := accounts.NewUserAccount(core.ESDTSCAddress, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
	require.NoError(t, err)
	require.NoError(t, esdtAccount.AddToBalance(big.NewInt(200)))

	stored := make(map[string][]byte)
	args := createMockArgumentsForESDT()
	flags := args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	flags.AddActiveFlags(common.DynamicESDTFlag)
	hostArgs := createDefaultEeiArgs()
	hostArgs.EnableEpochsHandler = flags
	hostArgs.BlockChainHook = &mock.BlockChainHookStub{
		GetUserAccountCalled: func(address []byte) (vmcommon.UserAccountHandler, error) {
			switch {
			case bytes.Equal(address, issuer):
				return issuerAccount, nil
			case bytes.Equal(address, core.ESDTSCAddress):
				return esdtAccount, nil
			default:
				return nil, nil
			}
		},
		GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
			if bytes.Equal(address, core.ESDTSCAddress) {
				return bytes.Clone(stored[string(key)]), 0, nil
			}
			return nil, 0, nil
		},
	}
	host, err := NewVMContext(hostArgs)
	require.NoError(t, err)
	args.Eei = host
	contract, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	container := &mock.SystemSCContainerStub{
		GetCalled: func(key []byte) (vm.SystemSmartContract, error) {
			if bytes.Equal(key, core.ESDTSCAddress) {
				return contract, nil
			}
			return nil, vm.ErrUnknownSystemSmartContract
		},
	}
	require.NoError(t, host.SetSystemSCContainer(container))
	schedule := testscommon.NewGasScheduleNotifierMock(map[string]map[string]uint64{
		common.BaseOpsAPICost: {common.AsyncCallStepField: 10, common.AsyncCallbackGasLockField: 10},
	})
	system, err := vmprocess.NewSystemVM(vmprocess.ArgsNewSystemVM{
		SystemEI: host, SystemContracts: container, VmType: factory.SystemVirtualMachine, GasSchedule: schedule,
	})
	require.NoError(t, err)
	require.Equal(t, big.NewInt(5000), host.GetBalance(issuer))
	require.Equal(t, big.NewInt(200), host.GetBalance(core.ESDTSCAddress))
	require.Equal(t, big.NewInt(0), host.GetBalance(absent))
	require.Equal(t, big.NewInt(0), host.GetTotalSentToUser(absent))
	require.Empty(t, host.GetLogs())

	issue := &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{
			CallerAddr: bytes.Clone(issuer), CallValue: big.NewInt(1000), GasProvided: 100000,
			Arguments: [][]byte{[]byte("OrdinaryHost"), []byte("ORDHOST"), {100}, {2}},
		},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "issue",
	}
	out, err := system.RunSmartContractCall(issue)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.NotEmpty(t, out.Logs)
	require.Equal(t, out.Logs, host.GetLogs())
	require.Equal(t, big.NewInt(1200), host.GetBalance(core.ESDTSCAddress))
	require.Equal(t, big.NewInt(5000), host.GetBalance(issuer))
	require.Equal(t, big.NewInt(1000), host.GetTotalSentToUser(core.ESDTSCAddress))
	require.Equal(t, big.NewInt(0), host.GetTotalSentToUser(issuer))
	require.Equal(t, big.NewInt(0), host.GetTotalSentToUser(absent))
	require.Equal(t, host.GetTotalSentToUser(core.ESDTSCAddress), out.OutputAccounts[string(core.ESDTSCAddress)].BalanceDelta)
	require.Equal(t, args.GasCost.MetaChainSystemSCsCost.ESDTIssue, issue.GasProvided-host.GasLeft())

	var token []byte
	for _, log := range host.GetLogs() {
		if string(log.Identifier) == "issue" {
			require.Nil(t, token)
			require.NotEmpty(t, log.Topics)
			token = bytes.Clone(log.Topics[0])
		}
	}
	require.True(t, strings.HasPrefix(string(token), "ORDHOST-"))
	recordUpdate := out.OutputAccounts[string(core.ESDTSCAddress)].StorageUpdates[string(token)]
	require.NotNil(t, recordUpdate)
	recordBytes := bytes.Clone(recordUpdate.Data)
	require.NotEmpty(t, recordBytes)
	require.Equal(t, recordBytes, host.GetStorageFromAddress(core.ESDTSCAddress, token))
	record := &ESDTDataV2{}
	require.NoError(t, args.Marshalizer.Unmarshal(record, recordBytes))
	require.Equal(t, issuer, record.OwnerAddress)
	require.Equal(t, []byte(core.FungibleESDT), record.TokenType)
	require.Equal(t, big.NewInt(100), record.MintedValue)
	require.Equal(t, uint32(2), record.NumDecimals)

	// Simulate only the test's ordinary record persistence at the existing
	// output/readback boundary, retaining native produced bytes unchanged.
	stored[string(token)] = bytes.Clone(recordBytes)
	query := &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{
			CallerAddr: bytes.Clone(issuer), CallValue: big.NewInt(0), GasProvided: 100000,
			Arguments: [][]byte{bytes.Clone(token)},
		},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "getTokenProperties",
	}
	view, err := system.RunSmartContractCall(query)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, view.ReturnCode)
	require.GreaterOrEqual(t, len(view.ReturnData), 5)
	require.Equal(t, []byte("OrdinaryHost"), view.ReturnData[0])
	require.Equal(t, record.TokenType, view.ReturnData[1])
	require.Equal(t, record.OwnerAddress, view.ReturnData[2])
	require.Equal(t, []byte("100"), view.ReturnData[3])
	require.Empty(t, host.GetLogs())
	require.Equal(t, recordBytes, host.GetStorageFromAddress(core.ESDTSCAddress, token))
	require.Empty(t, host.GetStorageFromAddress(core.ESDTSCAddress, []byte("ORDMISSING-abcdef")))
	require.Equal(t, map[string][]byte{string(token): recordBytes}, stored)
	for _, account := range view.OutputAccounts {
		require.Empty(t, account.StorageUpdates)
	}
	require.Equal(t, big.NewInt(0), host.GetTotalSentToUser(core.ESDTSCAddress))
	// No settlement was applied to the fixture's original native accounts.
	require.Equal(t, big.NewInt(5000), issuerAccount.GetBalance())
	require.Equal(t, big.NewInt(200), esdtAccount.GetBalance())
}
