package processorV2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	coordinator2 "github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// Measurement (Lane T, a lead of Lane H to be verified): when a shard's
// smart-contract processor receives a metachain carrier result, which
// arguments does the destination built-in receive?
//
// The destination's processor builds the built-in's input in
// createVMCallInput (vmInputV2.go L75-130). For an asynchronous call it first
// removes the last argument as the locked gas (getAsyncCallGasLockFromTxData,
// L141-157) and then the last two remaining arguments as the call's async
// arguments (separateAsyncArguments, L159-180). The metachain's processor
// writes an asynchronous output transfer as its call data, the transfer's
// async data appended (contexts.AppendTransferAsyncDataToCallData,
// processV2.go L2591-2595) and, cross-shard, the locked gas as one more last
// argument (processV2.go L2598-2602).
//
// The producer is the metachain processor (processSCOutputAccounts) over the
// native output of a real registration (qualSP222RegistrationOutputs); the
// consumer is the shard's processor (ProcessSmartContractResult) into the
// real registry delta built-in, reached through the blockchain hook. The hook
// records the input the built-in receives and forwards it unchanged.

// lanetBuiltInInput is what the destination built-in received.
type lanetBuiltInInput struct {
	function     string
	callType     vmData.CallType
	arguments    [][]byte
	asyncCallID  []byte
	asyncCaller  []byte
	gasLocked    uint64
	gasProvided  uint64
	builtInError error
}

type lanetCarrierWorld struct {
	meta      *scProcessor
	shard     *scProcessor
	recorded  []*lanetBuiltInInput
	created   []data.TransactionHandler
	registry  *drwa.ShardRegistry
	system    []byte
	shardID   uint32
	shardCoor sharding.Coordinator
}

func lanetCarrierWorldNew(t *testing.T) *lanetCarrierWorld {
	t.Helper()
	const shard = uint32(1)
	system := bytes.Clone(core.SystemAccountAddress)
	system[len(system)-1] = uint8(shard)
	parser := smartContract.NewArgumentParser()
	txTypes := func(coordinator sharding.Coordinator, builtIns vmcommon.BuiltInFunctionContainer) process.TxTypeHandler {
		handler, err := coordinator2.NewTxTypeHandler(coordinator2.ArgNewTxTypeHandler{
			PubkeyConverter: createMockPubkeyConverter(), ShardCoordinator: coordinator, BuiltInFunctions: builtIns,
			ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: &testscommon.ESDTTransferParserStub{},
			EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		})
		require.NoError(t, err)
		if coordinator.SelfId() == core.MetachainShardId {
			return handler
		}
		// As newShardBlockProcessor builds a DRWA execution shard (owner
		// entry 331 option C): the native carrier delivery keeps its
		// built-in call type through the native-carrier classifier.
		wrapped, wrapErr := drwa.NewNativeCarrierTxTypes(handler, builtIns)
		require.NoError(t, wrapErr)
		return wrapped
	}
	metaCoordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	metaArguments := createMockSmartContractProcessorArguments()
	metaArguments.ShardCoordinator = metaCoordinator
	metaArguments.ArgsParser = parser
	metaArguments.TxTypeHandler = txTypes(metaCoordinator, builtInFunctions.NewBuiltInFunctionContainer())
	meta, err := NewSmartContractProcessorV2(metaArguments)
	require.NoError(t, err)

	w := &lanetCarrierWorld{meta: meta, system: system, shardID: shard}
	shardCoordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	w.shardCoor = shardCoordinator
	store := integrationtests.CreateInMemoryShardAccountsDB()
	registry, err := drwa.NewShardRegistry(store, shard)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	w.registry = registry
	apply := registry.DeltaFunction()
	arguments := createMockSmartContractProcessorArguments()
	arguments.AccountsDB = store
	arguments.ShardCoordinator = shardCoordinator
	arguments.ArgsParser = parser
	builtIns := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, builtIns.Add(drwa.RegistryDeltaFunctionName, apply))
	arguments.BuiltInFunctions = builtIns
	arguments.TxTypeHandler = txTypes(shardCoordinator, builtIns)
	arguments.BlockChainHook = &testscommon.BlockChainHookStub{
		ProcessBuiltInFunctionCalled: func(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			r := &lanetBuiltInInput{function: input.Function, callType: input.CallType, gasLocked: input.GasLocked, gasProvided: input.GasProvided}
			for _, a := range input.Arguments {
				r.arguments = append(r.arguments, bytes.Clone(a))
			}
			if input.AsyncArguments != nil {
				r.asyncCallID, r.asyncCaller = bytes.Clone(input.AsyncArguments.CallID), bytes.Clone(input.AsyncArguments.CallerCallID)
			}
			output, applyErr := apply.ProcessBuiltinFunction(nil, nil, input)
			r.builtInError = applyErr
			w.recorded = append(w.recorded, r)
			return output, applyErr
		},
	}
	arguments.ScrForwarder = &mock.IntermediateTransactionHandlerMock{
		AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
			w.created = append(w.created, txs...)
			return nil
		},
	}
	w.shard, err = NewSmartContractProcessorV2(arguments)
	require.NoError(t, err)
	return w
}

// produce returns the registry delta result the metachain processor creates
// for this world's shard from the native output of one registration.
func (w *lanetCarrierWorld) produce(t *testing.T, token string) *smartContractResult.SmartContractResult {
	t.Helper()
	registering := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{9}, 32), RcvAddr: bytes.Clone(core.ESDTSCAddress),
		Value: big.NewInt(0), GasLimit: 10 * qualSP222AckGas, GasPrice: 1, Data: []byte("registration")}
	outputs := qualSP222RegistrationOutputs(t, token)
	require.Len(t, outputs, 1)
	_, results, err := w.meta.processSCOutputAccounts(&vmcommon.VMInput{CallType: vmData.DirectCall}, outputs[0], registering, []byte("registration"))
	require.NoError(t, err)
	sort.Slice(results, func(a, b int) bool { return bytes.Compare(results[a].GetRcvAddr(), results[b].GetRcvAddr()) < 0 })
	scr := results[w.shardID].(*smartContractResult.SmartContractResult)
	require.Equal(t, w.system, scr.RcvAddr)
	return scr
}

// deliver runs the result through the shard's processor and returns what the
// built-in received (nil when it was not reached) and the processor's error.
func (w *lanetCarrierWorld) deliver(t *testing.T, scr *smartContractResult.SmartContractResult) (*lanetBuiltInInput, vmcommon.ReturnCode, error) {
	t.Helper()
	w.recorded, w.created = nil, nil
	code, err := w.shard.ProcessSmartContractResult(scr)
	if len(w.recorded) == 0 {
		return nil, code, err
	}
	require.Len(t, w.recorded, 1)
	return w.recorded[0], code, err
}

func (w *lanetCarrierWorld) applied(t *testing.T, token string) bool {
	t.Helper()
	regulated, err := w.registry.ClassifyToken([]byte(token))
	require.NoError(t, err)
	return regulated
}

// callbackToMetachain returns the one callback the shard created for the
// metachain, or nil.
func (w *lanetCarrierWorld) callbackToMetachain() *smartContractResult.SmartContractResult {
	for _, tx := range w.created {
		if w.shardCoor.ComputeId(tx.GetRcvAddr()) == core.MetachainShardId {
			return tx.(*smartContractResult.SmartContractResult)
		}
	}
	return nil
}

func lanetHexArgs(data []byte) []string {
	return strings.Split(string(data), "@")
}

// The metachain processor's registry delta result carries the call's three
// arguments (the token, the ordinal and, as the last call argument, the
// retained destination work; DEFECTS 80), then the two async arguments, then
// the empty locked gas; the shard's processor removes the last three before
// the built-in runs, so the built-in receives exactly the token, the ordinal
// and the limit, and the member is applied.
func TestQualLanetCarrierRegistryDeltaArgumentsAtTheDestination(t *testing.T) {
	const token = "TOKEN-abcdef"
	w := lanetCarrierWorldNew(t)
	scr := w.produce(t, token)

	// The producer's result, byte for byte.
	ordinal := binary.BigEndian.AppendUint64(nil, 0)
	member := append([]byte(token), ordinal...)
	delivery := append(bytes.Clone(member), uint8(w.shardID))
	// The delta's last call argument: its retained destination work, none in
	// this unfunded world (DEFECTS 80).
	limit := make([]byte, 8)
	require.Equal(t, vmData.AsynchronousCall, scr.CallType)
	require.Equal(t, core.ESDTSCAddress, scr.SndAddr)
	require.Equal(t, qualSP222AckGas, scr.GasLimit)
	require.Equal(t, []string{
		drwa.RegistryDeltaFunctionName,
		hex.EncodeToString([]byte(token)),
		hex.EncodeToString(ordinal),
		hex.EncodeToString(limit),
		hex.EncodeToString(delivery),
		hex.EncodeToString(member),
		"",
	}, lanetHexArgs(scr.Data), "function, token, ordinal, the retained destination work (DEFECTS 80), the two async arguments, the empty locked gas")
	t.Logf("LANETCARG producer data=%q calltype=%v gas=%d", scr.Data, scr.CallType, scr.GasLimit)

	got, code, err := w.deliver(t, scr)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.NotNil(t, got, "the built-in is reached")
	require.Equal(t, drwa.RegistryDeltaFunctionName, got.function)
	require.Equal(t, vmData.AsynchronousCall, got.callType)
	require.Equal(t, [][]byte{[]byte(token), ordinal, limit}, got.arguments, "the built-in receives exactly the token, the ordinal and the limit")
	require.Equal(t, delivery, got.asyncCallID, "async CallID is the delivery")
	require.Equal(t, member, got.asyncCaller, "async CallerCallID is the member")
	require.Zero(t, got.gasLocked)
	require.NoError(t, got.builtInError)
	require.True(t, w.applied(t, token), "the member is applied")
	callback := w.callbackToMetachain()
	require.NotNil(t, callback, "the shard's processor creates the acknowledgment callback")
	require.Equal(t, vmData.AsynchronousCallBack, callback.CallType)
	t.Logf("LANETCARG consumer function=%s args=%x asyncCallID=%x asyncCaller=%x gasLocked=%d", got.function, got.arguments, got.asyncCallID, got.asyncCaller, got.gasLocked)
}

// The form of Lane H's lead, built from the producer's own result with its
// two async arguments removed and the empty locked gas kept: the shard's
// processor then takes the ordinal and the limit (the last call argument
// since DEFECTS 80) as the async arguments, the built-in receives the token
// alone and refuses it as a call without its arguments, and nothing is
// applied.
func TestQualLanetCarrierRegistryDeltaWithoutAsyncArguments(t *testing.T) {
	const token = "TOKEN-abcdef"
	w := lanetCarrierWorldNew(t)
	produced := w.produce(t, token)
	parts := lanetHexArgs(produced.Data)
	require.Len(t, parts, 7, "function, token, ordinal, limit (DEFECTS 80), the two async arguments, the empty locked gas")

	t.Run("call data and the empty locked gas, no async arguments", func(t *testing.T) {
		scr := *produced
		scr.Data = []byte(strings.Join([]string{parts[0], parts[1], parts[2], parts[3], ""}, "@"))
		got, code, err := w.deliver(t, &scr)
		t.Logf("LANETCARG lead-form data=%q code=%v err=%v", scr.Data, code, err)
		require.NotNil(t, got, "the built-in is reached")
		// With the limit as the last call argument (DEFECTS 80), the ordinal and
		// the limit are taken as the async arguments and the built-in receives
		// the token alone (before: the token and the ordinal taken, no argument).
		require.Equal(t, [][]byte{[]byte(token)}, got.arguments, "the ordinal and the limit are taken as the async arguments")
		ordinal := binary.BigEndian.AppendUint64(nil, 0)
		require.Equal(t, ordinal, got.asyncCallID)
		require.Equal(t, make([]byte, 8), got.asyncCaller)
		require.ErrorIs(t, got.builtInError, drwa.ErrInvalidRegistryDelta, "the built-in refuses a call without its arguments")
		require.False(t, w.applied(t, token), "nothing is applied")
		callback := w.callbackToMetachain()
		require.NotNil(t, callback, "the processor returns an error callback")
		require.Equal(t, vmData.AsynchronousCallBack, callback.CallType)
		require.True(t, bytes.HasPrefix(callback.Data, []byte("@04@")), "the callback carries the user-error code")
		t.Logf("LANETCARG lead-form callback=%q", callback.Data)
	})

	t.Run("call data only, no async arguments and no locked gas", func(t *testing.T) {
		scr := *produced
		scr.Data = []byte(strings.Join([]string{parts[0], parts[1], parts[2], parts[3]}, "@"))
		got, code, err := w.deliver(t, &scr)
		t.Logf("LANETCARG bare-form data=%q code=%v err=%v reached=%v", scr.Data, code, err, got != nil)
		require.False(t, w.applied(t, token), "nothing is applied")
		if got != nil {
			t.Logf("LANETCARG bare-form args=%x asyncCallID=%x asyncCaller=%x gasLocked=%d builtInErr=%v", got.arguments, got.asyncCallID, got.asyncCaller, got.gasLocked, got.builtInError)
		}
	})
}
