package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestX10V2ReadinessRefusalHasNoUserOutcome(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = smartContract.NewArgumentParser()
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
		},
	}
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return 0
	}
	args.ShardCoordinator = shards
	receiver := bytes.Repeat([]byte{2}, 32)
	store := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	account, err := store.LoadAccount(receiver)
	require.NoError(t, err)
	require.NoError(t, store.SaveAccount(account))
	root, err := store.Commit()
	require.NoError(t, err)
	args.AccountsDB = store
	cause := errors.Join(vm.ErrDRWAExecution, drwa.ErrFinalityImport)
	calls := 0
	args.BlockChainHook = &testscommon.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		require.Equal(t, drwa.RegistryDeltaFunctionName, input.Function)
		calls++
		return nil, cause
	}}
	args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) {
		t.Error("a node-local refusal charged a transaction fee")
	}}
	args.ScrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
		t.Error("a node-local refusal published an SCR")
		return nil
	}}
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error {
		t.Error("a node-local refusal published a transaction log")
		return nil
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	scr := &smartContractResult.SmartContractResult{SndAddr: core.ESDTSCAddress, RcvAddr: receiver,
		Value: big.NewInt(0), GasPrice: 1, GasLimit: 10000, CallType: vmData.AsynchronousCall,
		Data: []byte(drwa.RegistryDeltaFunctionName + "@544f4b454e2d616263646566@0000000000000000@0000000000000028@00")}
	code, err := sc.ProcessSmartContractResult(scr)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Equal(t, 1, calls)
	// The native block owner discards the attempt, including native preparation.
	require.NoError(t, store.RevertToSnapshot(0))
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}
