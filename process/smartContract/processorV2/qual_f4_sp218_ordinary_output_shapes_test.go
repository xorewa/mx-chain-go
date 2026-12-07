package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"
)

func ordinaryShapeContract(t *testing.T, tag, shard byte) []byte {
	t.Helper()
	addr := make([]byte, 32)
	addr[8], addr[10], addr[31] = 5, tag, shard
	require.True(t, core.IsSmartContractAddress(addr))
	return addr
}

// A normal direct call that has no output transfers does not create a result.
// Check both existing ordinary native config modes without invoking a node.
func TestQualF4SP218OrdinaryDirectOutputWithoutTransfers(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name := "legacy"
		if enabled {
			name = "current"
		}
		t.Run(name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = smartContract.NewArgumentParser()
			if enabled {
				args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixCorrectSmallIntAndGasLimitsFlag)
			}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			sender := bytes.Repeat([]byte{0x42}, 32)
			contract := ordinaryShapeContract(t, 1, 0)
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: contract, Value: big.NewInt(0)}
			out := &vmcommon.OutputAccount{Address: contract}
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20, OutputAccounts: map[string]*vmcommon.OutputAccount{string(contract): out}}
			created, results := sc.createSmartContractResults(&vmcommon.VMInput{CallType: vmData.DirectCall}, output, out, tx, []byte("ordinary-result"))
			require.False(t, created)
			require.Empty(t, results)
		})
	}
}

// Ordinary asynchronous output data is formed by the selected upstream VM
// helper and consumed by the native SCR producer. The local and cross-shard
// output metadata is observed only; no execution or delivery is performed.
func TestQualF4SP218OrdinaryAsyncOutputMetadata(t *testing.T) {
	for _, tc := range []struct {
		name       string
		shard      byte
		gasLimit   uint64
		wantLocked bool
	}{
		{"local", 0, 100, false},
		{"cross-shard", 1, 130, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = smartContract.NewArgumentParser()
			args.Marshalizer, args.Hasher = &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
			args.ShardCoordinator = shards
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			sender := bytes.Repeat([]byte{0x42}, 32)
			sender[31] = 0
			executing, recipient := ordinaryShapeContract(t, 1, 0), ordinaryShapeContract(t, 2, tc.shard)
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: executing, Value: big.NewInt(0), GasPrice: 2}
			hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
			require.NoError(t, err)
			out := &vmcommon.OutputAccount{Address: recipient, Nonce: 6, OutputTransfers: []vmcommon.OutputTransfer{{
				Index: 2, SenderAddress: executing, Value: big.NewInt(0), GasLimit: 100, GasLocked: 30,
				Data: []byte("accept@696e766f696365"), CallType: vmData.AsynchronousCall,
			}}}
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20, OutputAccounts: map[string]*vmcommon.OutputAccount{string(recipient): out}}
			async := &vmcommon.AsyncArguments{CallID: []byte("ordinary-next-call"), CallerCallID: []byte("ordinary-parent")}
			require.NoError(t, contexts.AddAsyncArgumentsToOutputTransfers(nil, recipient, async, vmData.AsynchronousCall, output))
			created, results := sc.createSmartContractResults(&vmcommon.VMInput{CallType: vmData.DirectCall}, output, out, tx, hash)
			require.False(t, created)
			require.Len(t, results, 1)
			require.Equal(t, uint32(2), results[0].index)
			result, ok := results[0].result.(*smartContractResult.SmartContractResult)
			require.True(t, ok)
			require.Equal(t, recipient, result.RcvAddr)
			require.Equal(t, executing, result.SndAddr)
			require.Equal(t, sender, result.OriginalSender)
			require.Equal(t, hash, result.OriginalTxHash)
			require.Equal(t, hash, result.PrevTxHash)
			require.Equal(t, uint64(6), result.Nonce)
			require.Equal(t, big.NewInt(0), result.Value)
			require.Equal(t, vmData.AsynchronousCall, result.CallType)
			require.Equal(t, tc.gasLimit, result.GasLimit)
			require.Equal(t, uint64(2), result.GasPrice)
			function, callArgs, err := sc.argsParser.ParseCallData(string(result.Data))
			require.NoError(t, err)
			require.Equal(t, "accept", function)
			expected := [][]byte{[]byte("invoice"), async.CallID, async.CallerCallID}
			if tc.wantLocked {
				expected = append(expected, []byte{30})
			}
			require.Equal(t, expected, callArgs)
		})
	}
}

// A local ordinary return to the original caller retains a direct output
// result, rather than receiving the separate cross-shard callback shape.
func TestQualF4SP218OrdinaryLocalReturnOutput(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = smartContract.NewArgumentParser()
	args.Marshalizer, args.Hasher = &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
	args.ShardCoordinator = shards
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	caller, callee := ordinaryShapeContract(t, 1, 0), ordinaryShapeContract(t, 2, 0)
	origin := args.Hasher.Compute("ordinary-origin")
	incoming := &smartContractResult.SmartContractResult{SndAddr: caller, RcvAddr: callee, Value: big.NewInt(0),
		OriginalSender: caller, OriginalTxHash: origin, GasPrice: 2, CallType: vmData.AsynchronousCall}
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, incoming)
	require.NoError(t, err)
	out := &vmcommon.OutputAccount{Address: caller, Nonce: 2, OutputTransfers: []vmcommon.OutputTransfer{{
		Index: 1, SenderAddress: callee, Value: big.NewInt(3), GasLimit: 10, CallType: vmData.DirectCall,
	}}}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20, OutputAccounts: map[string]*vmcommon.OutputAccount{string(caller): out}}
	created, results := sc.createSmartContractResults(&vmcommon.VMInput{CallType: vmData.AsynchronousCall}, output, out, incoming, hash)
	require.False(t, created)
	require.Len(t, results, 1)
	result := results[0].result.(*smartContractResult.SmartContractResult)
	require.Equal(t, caller, result.RcvAddr)
	require.Equal(t, callee, result.SndAddr)
	require.Equal(t, origin, result.OriginalTxHash)
	require.Equal(t, hash, result.PrevTxHash)
	require.Equal(t, big.NewInt(3), result.Value)
	require.Equal(t, uint64(10), result.GasLimit)
	require.Equal(t, vmData.DirectCall, result.CallType)
	require.Empty(t, result.Data)
}
