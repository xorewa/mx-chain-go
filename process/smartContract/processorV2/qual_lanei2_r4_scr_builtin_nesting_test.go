package processorV2

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// laneI2Admission is a TEST ONLY admission whose answer stands for a DRWA
// built-in admission result.
type laneI2Admission struct {
	err   error
	calls int
}

func (a *laneI2Admission) AdmitBuiltIn(vmcommon.BuiltinFunction, *vmcommon.ContractCallInput) error {
	a.calls++
	return a.err
}
func (a *laneI2Admission) IsInterfaceNil() bool { return a == nil }

// REVIEW_RECHECK R-4 / ERROR_CLASS_RULES r3 §3 (L-1), through the real
// processor and the real blockchain hook: a smart contract result carrying a
// built-in call is the nested case. ProcessSmartContractResult (the outer
// entry) dispatches to ExecuteBuiltInFunction (an inner entry), whose
// built-in admission fails inside the hook. The latch is cleared only at
// depth 0, so the inner entry neither clears nor reads it: a node-local or
// pending admission error survives the inner entry and fails the outer one
// (ExecutionFailed with the error, the block fails). A deterministic
// refusal is the result's ordinary failure, never the latch. Afterwards the
// latch is clear: the next ordinary result executes.
func TestQualLaneI2R4ScrCarryingABuiltInThroughTheRealProcessor(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("TEST ONLY key"), errors.New("TEST ONLY missing node"), "trie")
	for name, tc := range map[string]struct {
		err   error
		latch bool
	}{
		"node-local admission":    {fmt.Errorf("%w: TEST ONLY node-local", vm.ErrDRWAExecution), true},
		"pending admission":       {vm.DRWAWorkPending(errors.New("TEST ONLY lagging")), true},
		"validator set":           {vm.ErrDRWAValidatorSetUnavailable, true},
		"deterministic refusal":   {errors.New("TEST ONLY regulated token operation refused"), false},
		"bare upstream trie miss": {missing, false},
	} {
		t.Run(name, func(t *testing.T) {
			sc, admission, scr := laneI2R4World(t)
			admission.err = tc.err
			code, err := sc.ProcessSmartContractResult(scr())
			require.Equal(t, 1, admission.calls, "the built-in admission ran inside the nested entry")
			if tc.latch {
				require.Equal(t, vmcommon.ExecutionFailed, code)
				require.ErrorIs(t, err, tc.err)
				require.NotEqual(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "block-failing")
			} else {
				require.False(t, errors.Is(err, vm.ErrDRWAExecution), "never the block-failing class: %v", err)
				require.NotEqual(t, vmcommon.ExecutionFailed, code)
			}
			// The latch is clear after the outer entry: the next result,
			// admitted, gets its own (upstream) outcome, never the latched
			// failure.
			admission.err = nil
			code, err = sc.ProcessSmartContractResult(scr())
			require.Equal(t, 2, admission.calls)
			require.False(t, errors.Is(err, vm.ErrDRWAExecution), "the latch was cleared: %v", err)
			require.NotEqual(t, vmcommon.ExecutionFailed, code)
		})
	}
}

func laneI2R4World(t *testing.T) (*scProcessor, *laneI2Admission, func() *smartContractResult.SmartContractResult) {
	t.Helper()
	const transferGas = 200
	db := qualPartialsR01Accounts(t)
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	sender, receiver := make([]byte, 32), make([]byte, 32)
	sender[31], receiver[31] = 1, 2
	token := []byte("SAMPLE-abcdef")
	tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	for _, addr := range [][]byte{sender, receiver} {
		account, err := db.LoadAccount(addr)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		require.NoError(t, user.AddToBalance(big.NewInt(5000)))
		value, err := codec.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(1000)})
		require.NoError(t, err)
		require.NoError(t, user.SaveKeyValue(tokenKey, value))
		require.NoError(t, db.SaveAccount(user))
	}
	_, err := db.Commit()
	require.NoError(t, err)

	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag, common.BuiltInFunctionsFlag)
	coordinator := mock.NewOneShardCoordinatorMock()
	settings, err := builtInFunctions.NewESDTGlobalSettingsFunc(db, codec, true, core.BuiltInFunctionESDTPause, func() bool { return true })
	require.NoError(t, err)
	roles, err := builtInFunctions.NewESDTRolesFunc(codec, true)
	require.NoError(t, err)
	transfer, err := builtInFunctions.NewESDTTransferFunc(transferGas, codec, settings, coordinator, roles, flags)
	require.NoError(t, err)
	storage, err := builtInFunctions.NewESDTDataStorage(builtInFunctions.ArgsNewESDTDataStorage{
		Accounts: db, Marshalizer: codec, GlobalSettingsHandler: settings, EnableEpochsHandler: flags, ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, container.Add(core.BuiltInFunctionESDTTransfer, transfer))
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	pool := dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	admission := &laneI2Admission{}
	hook, err := hooks.NewBlockChainHookImpl(hooks.ArgBlockChainHook{
		Accounts: db, PubkeyConv: converter, StorageService: &storageMock.ChainStorerStub{},
		BlockChain: &testscommon.ChainHandlerStub{}, ShardCoordinator: coordinator, Marshalizer: codec,
		Uint64Converter: &mock.Uint64ByteSliceConverterMock{}, BuiltInFunctions: container,
		NFTStorageHandler: storage, GlobalSettingsHandler: settings,
		DataPool: pool, CompiledSCPool: pool.SmartContracts(), EpochNotifier: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandler: flags, NilCompiledSCStore: true,
		GasSchedule: testscommon.NewGasScheduleNotifierMock(make(map[string]map[string]uint64)),
		Counter:     &testscommon.BlockChainHookCounterStub{}, MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger: &testscommon.EpochStartTriggerStub{}, RoundHandler: &testscommon.RoundHandlerMock{},
		DRWABuiltInAdmission: admission, DRWABuiltInEnforcedAt: func(uint32, uint64) bool { return true },
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hook.Close()) })
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 1, Round: 10}))
	payable, err := builtInFunctions.NewPayableCheckFunc(hook, flags)
	require.NoError(t, err)
	require.NoError(t, transfer.SetPayableChecker(payable))

	args := createMockSmartContractProcessorArguments()
	args.AccountsDB, args.Marshalizer, args.Hasher = db, codec, hasher
	args.BlockChainHook, args.BuiltInFunctions, args.ShardCoordinator = hook, container, coordinator
	args.EnableEpochsHandler, args.ArgsParser = flags, smartContract.NewArgumentParser()
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.MoveBalance, false
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	nonce := uint64(0)
	scr := func() *smartContractResult.SmartContractResult {
		nonce++
		return &smartContractResult.SmartContractResult{Nonce: nonce, SndAddr: sender, RcvAddr: receiver,
			Value: big.NewInt(0), GasLimit: 10000, GasPrice: 0, CallType: 0,
			OriginalTxHash: []byte("TEST ONLY original"), PrevTxHash: []byte("TEST ONLY previous"),
			OriginalSender: sender, Data: []byte(core.BuiltInFunctionESDTTransfer + "@53414d504c452d616263646566@07")}
	}
	return sc, admission, scr
}
