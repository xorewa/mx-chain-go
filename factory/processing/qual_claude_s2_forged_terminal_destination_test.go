package processing_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"reflect"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// Sweep S2 (18 Dec), route 5, the DESTINATION half of the forged
// terminal-name result. The node is the execution shard 1 that the
// factory's own block processor creator builds on a DRWA deployment (the
// SP2-68 harness of qual_sp268_protected_original_routes_test.go), with the
// production owner wiring of drwaDirectHolderOwner.go L66-90. Nothing is
// replaced: no registry stand-in, no owner stub.
//
// Two user-made shapes arrive with a reserved terminal name
// (DRWASettlementReceipt, DRWARefundEnvelope):
//   - contract: what an ordinary contract on shard 0 emits for an ordinary
//     user transaction (integrationTests/vm
//     TestQualClaudeS2ContractEmitsReservedTerminalNameCrossShard): sender the
//     contract, receiver a contract address here, AsynchronousCall, value 0;
//   - relayed: what relayed v1/v2 emit (TestQualClaudeS2RelayedUserToUserResultWithFreeData):
//     user -> user, DirectCall, value 0, the relayer set - exactly the shape
//     of an authentic terminal, so no shape rule can tell them apart.
//
// On bfecaa63 both fail the block: CheckIncomingValueSCR selects on the name
// alone (directHolderNativeOwner.go L383-385), ProcessSmartContractResult
// returns vm.ErrDRWAExecution, the SCR preprocessor returns it for the block
// (smartContractResults.go L381-384) and V3 retries the nonce for ever.
// Expected (the fix): a terminal name is selected only for a result whose
// original this shard's owner recorded as a source (its source receipt in
// the committed shard state, sourceReceipt.go L73-78); every other result
// takes its ordinary path - the same code as its ordinary twin, no error,
// the block executes. A result whose original has a receipt keeps today's
// selection (the authentic control).

// claudeS2Private reads one unexported field (promoted fields included) of
// the value behind v. TEST ONLY: the field is read, never written.
func claudeS2Private(v reflect.Value, name string) reflect.Value {
	for v.Kind() == reflect.Ptr || v.Kind() == reflect.Interface {
		v = v.Elem()
	}
	field := v.FieldByName(name)
	if !field.IsValid() {
		panic("no field " + name)
	}
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
}

var (
	claudeS2SourceContract = append(make([]byte, 8), append([]byte{0x05, 0x00}, bytes.Repeat([]byte{0xa0}, 22)...)...)
	claudeS2TargetContract = append(make([]byte, 8), append([]byte{0x05, 0x00}, bytes.Repeat([]byte{0xb1}, 22)...)...)
	claudeS2SourceUser     = bytes.Repeat([]byte{0x11}, 32)
	claudeS2TargetUser     = bytes.Repeat([]byte{0x22}, 32)
	claudeS2Relayer        = bytes.Repeat([]byte{0x33}, 32)
)

type claudeS2Node struct {
	execute func(scr *smartContractResult.SmartContractResult) error
	direct  func(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error)
	// receipt writes a source receipt item for original into the committed
	// shard state (TEST ONLY state preparation: the key a source original's
	// owner writes, sourceReceipt.go L73-78, L197-233; content not decoded by
	// the selection).
	receipt func(original []byte)
}

func claudeS2DestinationNode(t *testing.T) *claudeS2Node {
	t.Helper()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.CurrentShard = 1
	args := components.GetProcessComponentsFactoryArgs(shards)
	t.Cleanup(func() { _ = args.State.Close() })
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	created, err := pcf.Create()
	require.NoError(t, err)
	t.Cleanup(func() { _ = created.Close() })
	user := processComp.SP268OriginalWorld(t, pcf, true, false)
	var txs process.TransactionProcessor
	scheduled := &testscommon.ScheduledTxsExecutionStub{SetTransactionProcessorCalled: func(created process.TransactionProcessor) { txs = created }}
	bp, _, err := pcf.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{}, &mock.EpochStartTriggerStub{},
		&mock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{}, &mock.BlockTrackerStub{},
		&mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, scheduled, &testscommon.ProcessedMiniBlocksTrackerStub{},
		&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{}, &testscommon.MissingTrieNodesNotifierStub{},
		&testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = bp.Close() })
	require.NotNil(t, txs)
	shards.ComputeIdCalled = func(address []byte) uint32 {
		switch {
		case bytes.Equal(address, core.ESDTSCAddress):
			return core.MetachainShardId
		case bytes.Equal(address, claudeS2SourceContract), bytes.Equal(address, claudeS2SourceUser), bytes.Equal(address, claudeS2Relayer):
			return 0
		}
		return 1
	}
	scrs, ok := claudeS2Private(reflect.ValueOf(txs), "scProcessor").Interface().(interface {
		ProcessSmartContractResult(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error)
	})
	require.True(t, ok, "the transaction processor's SC processor (the proxy the creator built)")
	coordinator := claudeS2Private(reflect.ValueOf(bp), "txCoordinator").Interface().(process.TransactionCoordinator)
	begin := func() { processComp.SP268OriginalBegin(t, pcf, 12, 440) }
	pool := args.Data.Datapool().UnsignedTransactions()
	marshaller, hasher := args.CoreData.InternalMarshalizer(), args.CoreData.Hasher()

	// execute: the result in the native pool and one incoming SCR miniblock
	// from shard 0, through the coordinator step V3 execution runs.
	execute := func(scr *smartContractResult.SmartContractResult) error {
		hash, hashErr := core.CalculateHash(marshaller, hasher, scr)
		require.NoError(t, hashErr)
		pool.AddData(hash, scr, scr.Size(), process.ShardCacherIdentifier(0, 1))
		body := &block.Body{MiniBlocks: []*block.MiniBlock{{TxHashes: [][]byte{hash}, SenderShardID: 0, ReceiverShardID: 1,
			Type: block.SmartContractResultBlock}}}
		_, commitErr := user.Commit()
		require.NoError(t, commitErr)
		begin()
		header := &block.HeaderV3{ShardID: 1, Epoch: 12, Round: 440, Nonce: 3}
		coordinator.CreateBlockStarted()
		coordinator.RequestBlockTransactions(body)
		require.NoError(t, coordinator.IsDataPreparedForProcessing(func() time.Duration { return time.Second }))
		return coordinator.ProcessBlockTransaction(header, body, func() time.Duration { return time.Second })
	}
	direct := func(scr *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
		_, commitErr := user.Commit()
		require.NoError(t, commitErr)
		begin()
		return scrs.ProcessSmartContractResult(scr)
	}
	receipt := func(original []byte) {
		loaded, loadErr := user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		account := loaded.(state.UserAccountHandler)
		require.NoError(t, account.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+"DRWA@sourceReceipt@"), original...), []byte{1}))
		require.NoError(t, user.SaveAccount(account))
		_, commitErr := user.Commit()
		require.NoError(t, commitErr)
	}
	return &claudeS2Node{execute: execute, direct: direct, receipt: receipt}
}

func claudeS2Result(shape, function string) *smartContractResult.SmartContractResult {
	original := blake2b.NewBlake2b().Compute("claude-s2 original " + shape + " " + function)
	switch shape {
	case "contract":
		return &smartContractResult.SmartContractResult{Nonce: 0, Value: big.NewInt(0), RcvAddr: claudeS2TargetContract,
			SndAddr: claudeS2SourceContract, PrevTxHash: original, OriginalTxHash: original, GasLimit: 1_000_000,
			GasPrice: 1_000_000_000, CallType: vmData.AsynchronousCall, OriginalSender: claudeS2SourceUser,
			// The shape the source half emits: name@00@<async call identifier>@<caller identifier>@<locked gas>.
			Data: []byte(function + "@00@" + hex.EncodeToString(original) + "@" + hex.EncodeToString(original) + "@01c03a")}
	default: // relayed (and the authentic control, which has the same bytes)
		return &smartContractResult.SmartContractResult{Nonce: 7, Value: big.NewInt(0), RcvAddr: claudeS2TargetUser,
			SndAddr: claudeS2SourceUser, RelayerAddr: claudeS2Relayer, RelayedValue: big.NewInt(0), PrevTxHash: original,
			OriginalTxHash: original, GasLimit: 1_000_000, GasPrice: 1_000_000_000, CallType: vmData.DirectCall,
			Data: []byte(function + "@00")}
	}
}

func TestQualClaudeS2ForgedTerminalNameOnFactoryShard(t *testing.T) {
	for _, shape := range []string{"contract", "relayed"} {
		var twinCode vmcommon.ReturnCode
		t.Run(shape+"_ordinary_twin", func(t *testing.T) {
			node := claudeS2DestinationNode(t)
			code, err := node.direct(claudeS2Result(shape, "ordinaryEndpoint"))
			t.Logf("%s ProcessSmartContractResult(ordinaryEndpoint): code=%v err=%v", shape, code, err)
			require.NoError(t, err)
			twinCode = code
			require.NoError(t, claudeS2DestinationNode(t).execute(claudeS2Result(shape, "ordinaryEndpoint")), "the ordinary twin executes")
		})
		for _, name := range []string{"DRWASettlementReceipt", "DRWARefundEnvelope"} {
			t.Run(shape+"_"+name+"_ordinary_outcome", func(t *testing.T) {
				node := claudeS2DestinationNode(t)
				code, err := node.direct(claudeS2Result(shape, name))
				t.Logf("%s ProcessSmartContractResult(%s): code=%v err=%v drwa=%v", shape, name, code, err, errors.Is(err, vm.ErrDRWAExecution))
				require.NoError(t, err, "a user-made result with a reserved name takes its ordinary path")
				require.Equal(t, twinCode, code, "the ordinary twin's outcome")
			})
			t.Run(shape+"_"+name+"_block_executes", func(t *testing.T) {
				err := claudeS2DestinationNode(t).execute(claudeS2Result(shape, name))
				t.Logf("%s ProcessBlockTransaction(%s): err=%v", shape, name, err)
				require.NoError(t, err, "the block executes")
			})
		}
	}
	// Round 56 reconcile class 1 (lane I): a terminal name is selected only
	// when the receipt decodes as a direct-FT source receipt with its
	// terminal slot reserved. This fixture's internal marshaller is JSON
	// (testscommon/components TestMarshalizer), and the receipt codec is
	// exact-wire protobuf (sourceReceipt.go encodeSourceReceipt, frameBatch),
	// so no receipt this fixture can write decodes: the old one-byte control
	// receipt, like any other bytes here, is the same on every node and
	// takes the ordinary path. The authentic selected control runs on the
	// real owner with the protobuf codec in process/drwa
	// (TestQualLaneITerminalNameSelectsOnlyAReservedTerminalSlot,
	// TestQualClaudeCovNativeOwnerIncomingValueSCR).
	for _, name := range []string{"DRWASettlementReceipt", "DRWARefundEnvelope"} {
		t.Run("undecodable_receipt_"+name+"_takes_the_ordinary_path", func(t *testing.T) {
			node := claudeS2DestinationNode(t)
			scr := claudeS2Result("relayed", name)
			node.receipt(scr.OriginalTxHash)
			code, err := node.direct(scr)
			t.Logf("authentic-shaped %s with an undecodable source receipt: code=%v err=%v drwa=%v", name, code, err, errors.Is(err, vm.ErrDRWAExecution))
			require.NoError(t, err, "a deterministic cause never stops the node")
			require.NotEqual(t, vmcommon.ExecutionFailed, code)
		})
	}
	t.Run("authentic_control_receipt_of_another_original_is_not_enough", func(t *testing.T) {
		node := claudeS2DestinationNode(t)
		node.receipt(blake2b.NewBlake2b().Compute("another original"))
		code, err := node.direct(claudeS2Result("relayed", "DRWASettlementReceipt"))
		require.NoError(t, err)
		require.NotEqual(t, vmcommon.ExecutionFailed, code)
	})
}
