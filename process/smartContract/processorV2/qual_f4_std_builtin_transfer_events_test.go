package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The node processor forwards the actual ordinary token transfer input and
// persists its VM event and transaction identity without changing the event.
func TestQualF4StdOrdinaryV2BuiltInTransferEvent(t *testing.T) {
	for _, destinationType := range []process.TransactionType{process.MoveBalance, process.SCInvoking} {
		t.Run(destinationType.String(), func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = smartContract.NewArgumentParser()
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BuiltInFunctionsFlag, common.SCDeployFlag)
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.CurrentShard = 0
			shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[len(address)-1]) }
			args.ShardCoordinator = shards
			sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
			sender[31] = 0
			receiver[31] = 1
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasPrice: 1, GasLimit: 5000,
				Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
			holder := createAccount(sender)
			require.NoError(t, holder.AddToBalance(big.NewInt(20000)))
			args.AccountsDB = &stateMock.AccountsStub{LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, sender, address)
				return holder, nil
			}}
			args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(_ data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
				return process.BuiltInFunctionCall, destinationType, false
			}}
			event := &vmcommon.LogEntry{Identifier: []byte(core.BuiltInFunctionESDTTransfer), Address: sender, Topics: [][]byte{[]byte("SAMPLE-abcdef"), nil, {7}, receiver}}
			var txHash []byte
			args.BlockChainHook = &testscommon.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
				require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
				require.Equal(t, [][]byte{[]byte("SAMPLE-abcdef"), {7}}, input.Arguments)
				require.Equal(t, sender, input.CallerAddr)
				require.Equal(t, receiver, input.RecipientAddr)
				txHash = append([]byte(nil), input.CurrentTxHash...)
				return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 0, Logs: []*vmcommon.LogEntry{event}}, nil
			}}
			var saved bool
			args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(hash []byte, received data.TransactionHandler, logs []*vmcommon.LogEntry) error {
				require.Equal(t, txHash, hash)
				require.Same(t, tx, received)
				require.Contains(t, logs, event)
				saved = true
				return nil
			}}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			code, err := sc.ExecuteBuiltInFunction(tx, holder, nil)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			require.True(t, saved)
			require.Equal(t, uint64(1), holder.GetNonce())
			require.Equal(t, big.NewInt(15000), holder.GetBalance())
		})
	}
}

// A local smart contract receives exactly the ordinary token payment and
// application arguments, and both stages' events survive in the node log.
func TestQualF4StdOrdinaryV2BuiltInLocalCallEvents(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = smartContract.NewArgumentParser()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BuiltInFunctionsFlag, common.SCDeployFlag)
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.CurrentShard = 0
	shards.ComputeIdCalled = func(_ []byte) uint32 { return 0 }
	args.ShardCoordinator = shards
	sender := bytes.Repeat([]byte{1}, 32)
	contract := make([]byte, 32)
	contract[8], contract[9], contract[31] = 5, 0, 1
	require.True(t, core.IsSmartContractAddress(contract))
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: contract, Value: big.NewInt(0), GasPrice: 1, GasLimit: 5000,
		Data: []byte("ESDTTransfer@53414d504c452d616263646566@07@616363657074@696e766f696365")}
	holder, dest := createAccount(sender), createAccount(contract)
	require.NoError(t, holder.AddToBalance(big.NewInt(20000)))
	args.AccountsDB = &stateMock.AccountsStub{LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
		if bytes.Equal(address, sender) {
			return holder, nil
		}
		require.Equal(t, contract, address)
		return dest, nil
	}}
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(_ data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.SCInvoking, false
	}}
	transferEvent := &vmcommon.LogEntry{Identifier: []byte(core.BuiltInFunctionESDTTransfer), Address: sender, Topics: [][]byte{[]byte("SAMPLE-abcdef"), nil, {7}, contract}}
	applicationEvent := &vmcommon.LogEntry{Identifier: []byte("accepted"), Address: contract, Topics: [][]byte{[]byte("invoice"), {7}}}
	args.BlockChainHook = &testscommon.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, Logs: []*vmcommon.LogEntry{transferEvent},
			OutputAccounts: map[string]*vmcommon.OutputAccount{string(contract): {Address: contract, BalanceDelta: big.NewInt(0), OutputTransfers: []vmcommon.OutputTransfer{{Value: big.NewInt(0), GasLimit: 1000, Data: []byte("accept@696e766f696365")}}}}}, nil
	}}
	called := false
	args.VmContainer = &mock.VMContainerMock{GetCalled: func(_ []byte) (vmcommon.VMExecutionHandler, error) {
		return &mock.VMExecutionHandlerStub{RunSmartContractCallCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			called = true
			require.Equal(t, contract, input.RecipientAddr)
			require.Equal(t, sender, input.CallerAddr)
			require.Equal(t, "accept", input.Function)
			require.Equal(t, [][]byte{[]byte("invoice")}, input.Arguments)
			require.Equal(t, uint64(1000), input.GasProvided)
			require.Len(t, input.ESDTTransfers, 1)
			require.Equal(t, []byte("SAMPLE-abcdef"), input.ESDTTransfers[0].ESDTTokenName)
			require.Equal(t, big.NewInt(7), input.ESDTTransfers[0].ESDTValue)
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 0, Logs: []*vmcommon.LogEntry{applicationEvent}}, nil
		}}, nil
	}}
	var saved bool
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, received data.TransactionHandler, logs []*vmcommon.LogEntry) error {
		require.Same(t, tx, received)
		require.Contains(t, logs, transferEvent)
		require.Contains(t, logs, applicationEvent)
		saved = true
		return nil
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	code, err := sc.ExecuteBuiltInFunction(tx, holder, dest)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.True(t, called)
	require.True(t, saved)
	require.Equal(t, uint64(1), holder.GetNonce())
	require.Equal(t, big.NewInt(15000), holder.GetBalance())
}
