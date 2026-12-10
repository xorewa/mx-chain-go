package preprocess

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/common"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// O-3: qualify the ordinary scheduler's public result channel, including
// persistence and a fresh owner reading it. The transaction processor and
// coordinator here are labelled ordinary test suppliers, not DRWA authority
// or canonical receiving evidence. Run the same test on the pinned upstream.
func TestQualR38SP223OrdinaryScheduledOutcomeLifecycle(t *testing.T) {
	for _, failed := range []bool{false, true} {
		name := "all_completed"
		if failed {
			name = "one_failed"
		}
		t.Run(name, func(t *testing.T) {
			m := &marshal.GogoProtoMarshalizer{}
			store := genericMocks.NewStorerMock()
			tx := func(n uint64) *transaction.Transaction {
				return &transaction.Transaction{Nonce: n, Value: big.NewInt(0), SndAddr: []byte("ordinary source"),
					RcvAddr: []byte("ordinary destination"), GasLimit: 1000000,
					Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")}
			}
			first, second := tx(1), tx(2)
			scr := &smartContractResult.SmartContractResult{Nonce: 1, Value: big.NewInt(0),
				SndAddr: first.SndAddr, RcvAddr: first.RcvAddr, Data: []byte("ordinary result")}
			prior := tx(0)
			after := map[block.Type]map[string]data.TransactionHandler{
				block.InvalidBlock: {"before": prior},
			}
			reads, calls := 0, 0
			coord := &testscommon.TransactionCoordinatorMock{GetAllIntermediateTxsCalled: func() map[block.Type]map[string]data.TransactionHandler {
				reads++
				if reads == 1 {
					return map[block.Type]map[string]data.TransactionHandler{block.InvalidBlock: {"before": prior}}
				}
				return after
			}}
			processor := &testscommon.TxProcessorMock{ProcessTransactionCalled: func(input *transaction.Transaction) (vmcommon.ReturnCode, error) {
				calls++
				if calls == 1 {
					require.Equal(t, first, input)
					after[block.SmartContractResultBlock] = map[string]data.TransactionHandler{"result": scr}
				} else {
					require.Equal(t, 2, calls)
					require.Equal(t, second, input)
					if failed {
						after[block.InvalidBlock]["second"] = second
						return vmcommon.UserError, process.ErrFailedTransaction
					}
				}
				return vmcommon.Ok, nil
			}}
			shards := &mock.ShardCoordinatorStub{SameShardCalled: func(_, _ []byte) bool { return false }}
			var order []string
			scheduler, err := NewScheduledTxsExecution(processor, coord, store, m, blake2b.NewBlake2b(), shards,
				&common.TxExecutionOrderHandlerStub{AddCalled: func(hash []byte) { order = append(order, string(hash)) }})
			require.NoError(t, err)
			require.True(t, scheduler.AddScheduledTx([]byte("first"), first))
			require.True(t, scheduler.AddScheduledTx([]byte("second"), second))
			scheduler.AddScheduledMiniBlocks(block.MiniBlockSlice{
				{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("first"), []byte("second")}},
			})
			require.NoError(t, scheduler.ExecuteAll(func() time.Duration { return time.Second }))
			require.Equal(t, 2, calls)
			require.Equal(t, 2, reads)
			require.Equal(t, []string{"first", "second"}, order)
			want := map[block.Type][]data.TransactionHandler{block.SmartContractResultBlock: {scr}}
			hashes := [][]byte{[]byte("first"), []byte("second")}
			if failed {
				want[block.InvalidBlock] = []data.TransactionHandler{second}
				hashes = hashes[:1]
			}
			miniblocks := block.MiniBlockSlice{{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: hashes}}
			require.Equal(t, want, scheduler.GetScheduledIntermediateTxs())
			require.Equal(t, miniblocks, scheduler.GetScheduledMiniBlocks())
			root, header := []byte("ordinary scheduled root"), []byte("ordinary header")
			scheduler.SetScheduledRootHash(root)
			scheduler.SaveStateIfNeeded(header)
			wire, err := store.Get(header)
			require.NoError(t, err)
			require.NotEmpty(t, wire)
			t.Logf("SP223_SCHEDULED_WIRE %s %x", name, wire)
			// Reconstruct the scheduler using the persisted regular result;
			// neither execution callback may be needed for reading it.
			fresh, err := NewScheduledTxsExecution(&testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
				t.Fatal("readback executed a transaction")
				return vmcommon.Ok, nil
			}}, &testscommon.TransactionCoordinatorMock{GetAllIntermediateTxsCalled: func() map[block.Type]map[string]data.TransactionHandler {
				t.Fatal("readback requested execution results")
				return nil
			}}, store, m, blake2b.NewBlake2b(), shards, &common.TxExecutionOrderHandlerStub{})
			require.NoError(t, err)
			require.NoError(t, fresh.RollBackToBlock(header))
			require.Equal(t, root, fresh.GetScheduledRootHash())
			require.Equal(t, want, fresh.GetScheduledIntermediateTxs())
			require.Equal(t, miniblocks, fresh.GetScheduledMiniBlocks())
			require.Equal(t, process.GetZeroGasAndFees(), fresh.GetScheduledGasAndFees())
		})
	}
	t.Run("same_shard_filter_and_order", qualR38SP223SameShardFilterAndOrder)
}

func qualR38SP223SameShardFilterAndOrder(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	store := genericMocks.NewStorerMock()
	shards, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	address := func(last byte) []byte {
		a := bytes.Repeat([]byte{0x42}, 32)
		a[len(a)-1] = last
		return a
	}
	source, local, remote := address(0), address(2), address(1)
	require.EqualValues(t, 0, shards.ComputeId(source))
	require.EqualValues(t, 0, shards.ComputeId(local))
	require.EqualValues(t, 1, shards.ComputeId(remote))
	require.True(t, shards.SameShard(source, local))
	require.False(t, shards.SameShard(source, remote))

	first := &transaction.Transaction{Nonce: 1, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote}
	second := &transaction.Transaction{Nonce: 2, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote}
	// Deliberately publish the lexically later hash first, then the earlier
	// hash. Map iteration is unspecified; the persisted order must not be.
	z := &smartContractResult.SmartContractResult{Nonce: 11, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote, Data: []byte("later hash")}
	a := &smartContractResult.SmartContractResult{Nonce: 12, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote, Data: []byte("earlier hash")}
	intra := &smartContractResult.SmartContractResult{Nonce: 13, Value: big.NewInt(0), SndAddr: source, RcvAddr: local}
	localReceipt := &receipt.Receipt{Value: big.NewInt(1), SndAddr: source, Data: []byte("ordinary receipt")}
	// Native receipts have only SndAddr: GetRcvAddr returns the same
	// address. There is no native cross-shard receipt to manufacture.
	require.Equal(t, localReceipt.GetSndAddr(), localReceipt.GetRcvAddr())
	require.True(t, shards.SameShard(localReceipt.GetSndAddr(), localReceipt.GetRcvAddr()))

	after := map[block.Type]map[string]data.TransactionHandler{
		block.SmartContractResultBlock: {},
		block.ReceiptBlock:             {},
	}
	reads, calls := 0, 0
	coord := &testscommon.TransactionCoordinatorMock{GetAllIntermediateTxsCalled: func() map[block.Type]map[string]data.TransactionHandler {
		reads++
		if reads == 1 {
			return nil
		}
		return after
	}}
	processor := &testscommon.TxProcessorMock{ProcessTransactionCalled: func(input *transaction.Transaction) (vmcommon.ReturnCode, error) {
		calls++
		if calls == 1 {
			require.Equal(t, first, input)
			after[block.SmartContractResultBlock]["z-cross"] = z
			after[block.SmartContractResultBlock]["same-shard"] = intra
			after[block.ReceiptBlock]["receipt"] = localReceipt
		} else {
			require.Equal(t, 2, calls)
			require.Equal(t, second, input)
			after[block.SmartContractResultBlock]["a-cross"] = a
		}
		return vmcommon.Ok, nil
	}}
	scheduler, err := NewScheduledTxsExecution(processor, coord, store, m, blake2b.NewBlake2b(), shards, &common.TxExecutionOrderHandlerStub{})
	require.NoError(t, err)
	require.True(t, scheduler.AddScheduledTx([]byte("first"), first))
	require.True(t, scheduler.AddScheduledTx([]byte("second"), second))
	miniblocks := block.MiniBlockSlice{{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1,
		TxHashes: [][]byte{[]byte("first"), []byte("second")}}}
	scheduler.AddScheduledMiniBlocks(miniblocks)
	require.NoError(t, scheduler.ExecuteAll(func() time.Duration { return time.Second }))
	require.Equal(t, 2, calls)
	require.Equal(t, 2, reads)

	got := scheduler.GetScheduledIntermediateTxs()
	require.NotContains(t, got, block.ReceiptBlock, "same-shard receipt must not enter scheduled intermediate results")
	require.NotContains(t, got[block.SmartContractResultBlock], intra, "same-shard SCR must not enter scheduled intermediate results")
	want := map[block.Type][]data.TransactionHandler{block.SmartContractResultBlock: {a, z}}
	require.Equal(t, want, got, "cross-shard SCRs must be retained in ascending hash order")
	require.Equal(t, miniblocks, scheduler.GetScheduledMiniBlocks())

	root, header := []byte("ordinary filtered root"), []byte("ordinary filtered header")
	scheduler.SetScheduledRootHash(root)
	scheduler.SaveStateIfNeeded(header)
	wire, err := store.Get(header)
	require.NoError(t, err)
	fees := process.GetZeroGasAndFees()
	// Encode the independent expected ordered fields using the native
	// protobuf type, not the scheduler's selection/serialization helper.
	wantWire, err := m.Marshal(&scheduled.ScheduledSCRs{RootHash: root,
		Scrs: []*smartContractResult.SmartContractResult{a, z}, GasAndFees: &fees, ScheduledMiniBlocks: miniblocks})
	require.NoError(t, err)
	require.Equal(t, wantWire, wire, "persisted protobuf bytes must reflect the ascending cross-shard result order")
	t.Logf("SP223_SCHEDULED_WIRE same_shard_filter_and_order %x", wire)

	fresh, err := NewScheduledTxsExecution(&testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
		t.Fatal("readback executed a transaction")
		return vmcommon.Ok, nil
	}}, &testscommon.TransactionCoordinatorMock{GetAllIntermediateTxsCalled: func() map[block.Type]map[string]data.TransactionHandler {
		t.Fatal("readback requested execution results")
		return nil
	}}, store, m, blake2b.NewBlake2b(), shards, &common.TxExecutionOrderHandlerStub{})
	require.NoError(t, err)
	require.NoError(t, fresh.RollBackToBlock(header))
	require.Equal(t, root, fresh.GetScheduledRootHash())
	require.Equal(t, want, fresh.GetScheduledIntermediateTxs(), "persisted results must retain both SCRs in ascending hash order")
	require.Equal(t, miniblocks, fresh.GetScheduledMiniBlocks())
	require.Equal(t, fees, fresh.GetScheduledGasAndFees())
}
