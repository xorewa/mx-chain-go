package smartContract

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A failed ordinary key/value operation preserves existing persisted roots;
// the legacy empty-root normalization applies only to the qualifying local call.
func TestQualF3StdOrdinaryStorageRootRecovery(t *testing.T) {
	sender := bytes.Repeat([]byte{1}, 32)
	receiver := bytes.Repeat([]byte{2}, 32)
	existing := bytes.Repeat([]byte{3}, 32)
	const save = "SaveKeyValue@6162@76616c7565@78"
	for _, tc := range []struct {
		name    string
		enabled bool
		shard   uint32
		to      []byte
		root    []byte
		data    string
		gas     uint64
		want    []byte
	}{
		{"feature disabled", false, 0, sender, nil, save, 67, nil},
		{"metachain", true, core.MetachainShardId, sender, nil, save, 67, nil},
		{"existing root", true, 0, sender, existing, save, 67, existing},
		{"other recipient", true, 0, receiver, nil, save, 67, nil},
		{"ordinary token transfer", true, 0, sender, nil, "ESDTTransfer@53414d504c452d616263646566@07", 67, nil},
		{"short key value call", true, 0, sender, nil, "SaveKeyValue@6162@76616c7565", 67, nil},
		{"insufficient storage gas", true, 0, sender, nil, save, 66, nil},
		{"exact storage gas", true, 0, sender, nil, save, 67, make([]byte, 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = NewArgumentParser()
			flags := []core.EnableEpochFlag{common.SCDeployFlag}
			if tc.enabled {
				flags = append(flags, common.BackwardCompSaveKeyValueFlag)
			}
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(flags...)
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.CurrentShard = tc.shard
			args.ShardCoordinator = shards
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			sc.persistPerByte = 3
			sc.storePerByte = 7
			sc.builtInGasCosts = map[string]uint64{core.BuiltInFunctionSaveKeyValue: 11}
			account := createAccount(sender)
			account.SetRootHash(tc.root)
			require.NoError(t, account.AddToBalance(big.NewInt(100)))
			result := &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: tc.to, GasLimit: tc.gas, Data: []byte(tc.data)}
			sc.setEmptyRoothashOnErrorIfSaveKeyValue(result, account)
			require.Equal(t, tc.want, account.GetRootHash())
			require.Equal(t, big.NewInt(100), account.GetBalance())
			require.Zero(t, account.GetNonce())
		})
	}
}

// An ordinary token call cannot publish an output event if the sender state
// cannot be reloaded by the processor after the native built-in returns.
func TestQualF3StdOrdinaryTokenResultReloadUnavailable(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = NewArgumentParser()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BuiltInFunctionsFlag, common.SCDeployFlag)
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.CurrentShard = 0
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[len(address)-1]) }
	args.ShardCoordinator = shards
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sender[31] = 0
	receiver[31] = 1
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasPrice: 1, GasLimit: 5000, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
	holder := createAccount(sender)
	require.NoError(t, holder.AddToBalance(big.NewInt(20000)))
	failure := errors.New("ordinary account storage unavailable")
	reloads := 0
	args.AccountsDB = &stateMock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
		require.Equal(t, sender, addr)
		reloads++
		return nil, failure
	}}
	calls := 0
	args.BlockChainHook = &testscommon.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		calls++
		require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
		require.Equal(t, [][]byte{[]byte("SAMPLE-abcdef"), {7}}, input.Arguments)
		event := &vmcommon.LogEntry{Identifier: []byte(core.BuiltInFunctionESDTTransfer), Address: sender, Topics: [][]byte{[]byte("SAMPLE-abcdef"), nil, {7}, receiver}}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, Logs: []*vmcommon.LogEntry{event}}, nil
	}}
	logs := 0
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error {
		logs++
		return nil
	}}
	sc, err := NewSmartContractProcessor(args)
	require.NoError(t, err)
	_, err = sc.ExecuteBuiltInFunction(tx, holder, nil)
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, calls)
	require.Equal(t, 1, reloads)
	require.Zero(t, logs)
}

// An ordinary native ESDT refusal is recorded as a failed transaction with
// the original reason. It never publishes a successful transfer event.
func TestQualF3StdOrdinaryTokenRefusalRecord(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = NewArgumentParser()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BuiltInFunctionsFlag, common.SCDeployFlag)
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.CurrentShard = 0
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[len(address)-1]) }
	args.ShardCoordinator = shards
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sender[31] = 0
	receiver[31] = 1
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), GasPrice: 1, GasLimit: 5000, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
	holder := createAccount(sender)
	require.NoError(t, holder.AddToBalance(big.NewInt(20000)))
	reverts := 0
	args.AccountsDB = &stateMock.AccountsStub{
		LoadAccountCalled:      func(addr []byte) (vmcommon.AccountHandler, error) { require.Equal(t, sender, addr); return holder, nil },
		RevertToSnapshotCalled: func(int) error { reverts++; return nil },
	}
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.MoveBalance, false
	}}
	reason := "insufficient ordinary token balance"
	args.BlockChainHook = &testscommon.BlockChainHookStub{ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
		require.Equal(t, [][]byte{[]byte("SAMPLE-abcdef"), {7}}, input.Arguments)
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: reason}, nil
	}}
	rejected := 0
	args.BadTxForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		require.Equal(t, []data.TransactionHandler{tx}, txs)
		rejected++
		return nil
	}}
	logs := 0
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, record data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		require.Same(t, tx, record)
		require.NotEmpty(t, entries)
		for _, entry := range entries {
			require.NotEqual(t, []byte(core.BuiltInFunctionESDTTransfer), entry.Identifier)
		}
		logs++
		return nil
	}}
	sc, err := NewSmartContractProcessor(args)
	require.NoError(t, err)
	code, err := sc.ExecuteBuiltInFunction(tx, holder, nil)
	require.ErrorIs(t, err, process.ErrFailedTransaction)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, 1, reverts)
	require.Equal(t, 1, rejected)
	require.Equal(t, 1, logs)
}

// If the original call has no local account, cannot be parsed, or cannot pay
// even the transaction-data charge, the ordinary empty-root recovery is a no-op.
func TestQualF3StdOrdinaryStorageRootUnavailableInputs(t *testing.T) {
	sender := bytes.Repeat([]byte{1}, 32)
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = NewArgumentParser()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.BackwardCompSaveKeyValueFlag, common.SCDeployFlag)
	args.EconomicsFee.(*economicsmocks.EconomicsHandlerMock).ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 { return 100 }
	sc, err := NewSmartContractProcessor(args)
	require.NoError(t, err)
	account := createAccount(sender)
	require.NoError(t, account.AddToBalance(big.NewInt(123)))
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: sender, GasLimit: 50, Value: big.NewInt(0), Data: []byte("SaveKeyValue@6162@76616c7565@78")}
	require.NotPanics(t, func() { sc.setEmptyRoothashOnErrorIfSaveKeyValue(tx, nil) })
	sc.setEmptyRoothashOnErrorIfSaveKeyValue(tx, account)
	require.Nil(t, account.GetRootHash())
	sc.argsParser = &testscommon.ArgumentParserMock{ParseCallDataCalled: func(string) (string, [][]byte, error) { return "", nil, errors.New("call data unavailable") }}
	sc.setEmptyRoothashOnErrorIfSaveKeyValue(tx, account)
	require.Nil(t, account.GetRootHash())
	require.Equal(t, big.NewInt(123), account.GetBalance())
	require.Zero(t, account.GetNonce())
}
