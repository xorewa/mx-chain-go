package coordinator

import (
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
)

func TestStandardTokenCoordinatorRemoveExecutedTransactions(t *testing.T) {
	root := holders.NewDefaultRootHashesHolder([]byte("committed state root"))
	storageErr := errors.New("cannot recreate committed state")
	for _, fail := range []bool{false, true} {
		name := "executed"
		if fail {
			name = "state unavailable"
		}
		t.Run(name, func(t *testing.T) {
			ordinary := map[string]bool{"executed": true, "pending": true}
			results := map[string]bool{"settled": true, "unsettled": true}
			var roots [][]byte
			var txCaches, scrCaches []string
			cleanup := 0
			accounts := initAccountsMock()
			accounts.RecreateTrieIfNeededCalled = func(got common.RootHashHolder) error {
				roots = append(roots, got.GetRootHash())
				if fail {
					return storageErr
				}
				return nil
			}
			newPool := func(items map[string]bool, caches *[]string) *testscommon.ShardedDataStub {
				return &testscommon.ShardedDataStub{RemoveSetOfDataFromPoolCalled: func(keys [][]byte, cacheID string) {
					*caches = append(*caches, cacheID)
					for _, key := range keys {
						delete(items, string(key))
					}
				}}
			}
			txPool := newPool(ordinary, &txCaches)
			txPool.CleanupSelfShardTxCacheCalled = func(_ interface{}, _ uint64, _ int, _ time.Duration) { cleanup++ }
			scrPool := newPool(results, &scrCaches)
			pools := initDataPool([]byte("executed"))
			pools.TransactionsCalled = func() dataRetriever.ShardedDataCacherNotifier { return txPool }
			pools.UnsignedTransactionsCalled = func() dataRetriever.ShardedDataCacherNotifier { return scrPool }
			coord := mock.NewMultiShardsCoordinatorMock(3)
			pre := createPreProcessorContainerWithDataPoolAndShardCoordinator(pools, FeeHandlerMock(), accounts, coord)
			args := createDefaultTxCoordinatorArgsFromComponents(pools, accounts, pre, coord)
			tc, err := NewTransactionCoordinator(args)
			require.NoError(t, err)
			body := &block.Body{MiniBlocks: []*block.MiniBlock{
				{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("executed")}},
				{Type: block.SmartContractResultBlock, SenderShardID: 1, ReceiverShardID: 0, TxHashes: [][]byte{[]byte("settled")}},
			}}
			require.NoError(t, tc.RemoveTxsFromPool(nil, root))
			err = tc.RemoveTxsFromPool(body, root)
			require.Equal(t, [][]byte{root.GetRootHash()}, roots)
			require.Equal(t, map[string]bool{"unsettled": true}, results)
			require.Equal(t, []string{process.ShardCacherIdentifier(1, 0)}, scrCaches)
			if fail {
				require.ErrorIs(t, err, storageErr)
				require.Equal(t, map[string]bool{"executed": true, "pending": true}, ordinary)
				require.Empty(t, txCaches)
				require.Zero(t, cleanup)
			} else {
				require.NoError(t, err)
				require.Equal(t, map[string]bool{"pending": true}, ordinary)
				require.Equal(t, []string{process.ShardCacherIdentifier(0, 1)}, txCaches)
				require.Equal(t, 1, cleanup)
			}
		})
	}
}

func TestStandardTokenCoordinatorV3BroadcastResultData(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	tokenTx := &transaction.Transaction{Nonce: 11, Value: big.NewInt(0), GasLimit: 80000, Data: []byte("ESDTTransfer@544f4b2d616263646566@07")}
	scr := &smartContractResult.SmartContractResult{Nonce: 12, Value: big.NewInt(1), Data: []byte("@6f6b")}
	reward := &rewardTx.RewardTx{Round: 7, Epoch: 1, Value: big.NewInt(3)}
	headerHash := []byte("executed header")
	topicSuffix := "_0_1"
	src := map[string]data.TransactionHandler{"token": tokenTx}
	rewards := map[string]data.TransactionHandler{"reward": reward}
	pool := func(items map[string]data.TransactionHandler) *testscommon.ShardedDataStub {
		return &testscommon.ShardedDataStub{SearchFirstDataCalled: func(key []byte) (interface{}, bool) { item, ok := items[string(key)]; return item, ok }}
	}
	tc := &transactionCoordinator{
		shardCoordinator: mock.NewMultiShardsCoordinatorMock(3),
		marshalizer:      m,
		dataPool: &poolMock.PoolsHolderStub{
			TransactionsCalled:       func() dataRetriever.ShardedDataCacherNotifier { return pool(src) },
			RewardTransactionsCalled: func() dataRetriever.ShardedDataCacherNotifier { return pool(rewards) },
			PostProcessTransactionsCalled: func() storage.Cacher {
				return &cache.CacherStub{GetCalled: func(key []byte) (interface{}, bool) {
					require.Equal(t, headerHash, key)
					return map[block.Type]map[string]data.TransactionHandler{block.SmartContractResultBlock: {"result": scr}}, true
				}}
			},
		},
	}
	mb := func(typ block.Type, src, dst uint32, hash string) *block.MiniBlock {
		return &block.MiniBlock{Type: typ, SenderShardID: src, ReceiverShardID: dst, TxHashes: [][]byte{[]byte(hash)}}
	}
	executed := map[string]block.MiniBlockSlice{string(headerHash): {
		mb(block.TxBlock, 0, 1, "token"), mb(block.SmartContractResultBlock, 0, 1, "result"), mb(block.RewardsBlock, 0, 1, "reward"),
		mb(block.TxBlock, 1, 0, "remote"), mb(block.TxBlock, 0, 0, "local"),
	}}
	got := tc.CreateMarshalledDataForHeader(&block.HeaderV3{}, &block.Body{}, executed)
	require.Len(t, got, 3)
	tokenBytes, err := m.Marshal(tokenTx)
	require.NoError(t, err)
	resultBytes, err := m.Marshal(scr)
	require.NoError(t, err)
	rewardBytes, err := m.Marshal(reward)
	require.NoError(t, err)
	require.Equal(t, [][]byte{tokenBytes}, got[factory.TransactionTopic+topicSuffix])
	require.Equal(t, [][]byte{resultBytes}, got[factory.UnsignedTransactionTopic+topicSuffix])
	require.Equal(t, [][]byte{rewardBytes}, got[factory.RewardsTransactionTopic+topicSuffix])
	require.Empty(t, tc.CreateMarshalledDataForHeader(nil, &block.Body{}, executed))
	require.Empty(t, tc.CreateMarshalledDataForHeader(&block.HeaderV3{}, nil, executed))
}

func TestStandardTokenCoordinatorResultBroadcastPartialAvailability(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	first := &smartContractResult.SmartContractResult{Nonce: 1, Value: big.NewInt(5)}
	last := &smartContractResult.SmartContractResult{Nonce: 2, Value: big.NewInt(7)}
	cannotEncode := &smartContractResult.SmartContractResult{Nonce: 3, Value: big.NewInt(9)}
	firstBytes, err := m.Marshal(first)
	require.NoError(t, err)
	lastBytes, err := m.Marshal(last)
	require.NoError(t, err)
	tc := &transactionCoordinator{marshalizer: &marshallerMock.MarshalizerStub{MarshalCalled: func(item interface{}) ([]byte, error) {
		if item == cannotEncode {
			return nil, errors.New("marshal unavailable")
		}
		return m.Marshal(item)
	}}}
	got := map[string][][]byte{}
	tc.appendMarshalledDataForTransactions(
		[][]byte{[]byte("first"), []byte("already processed"), []byte("missing"), []byte("encode failure"), []byte("last")},
		map[string]data.TransactionHandler{"first": first, "already processed": first, "encode failure": cannotEncode, "last": last},
		"result topic", got, func(hash []byte) bool { return string(hash) == "already processed" },
	)
	require.Equal(t, map[string][][]byte{"result topic": {firstBytes, lastBytes}}, got)
}

func TestStandardTokenCoordinatorScheduledGasAndFeeAccounting(t *testing.T) {
	args := createMockTransactionCoordinatorArguments()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ScheduledMiniBlocksFlag)
	args.ShardCoordinator = mock.NewMultiShardsCoordinatorMock(3)
	// A previously executed scheduled miniblock must not be charged again.
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("settled")}}
	body := &block.Body{MiniBlocks: []*block.MiniBlock{mb}}
	h := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("scheduled"), TxCount: 1, Type: block.TxBlock}}, AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0)}
	require.NoError(t, h.MiniBlockHeaders[0].SetProcessingType(int32(block.Processed)))
	args.ScheduledTxsExecutionHandler = &testscommon.ScheduledTxsExecutionStub{}
	tc, err := NewTransactionCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, tc.verifyGasLimit(h, body, nil))
	require.NoError(t, tc.verifyFees(h, body, nil))
	require.NoError(t, h.MiniBlockHeaders[0].SetProcessingType(int32(block.Normal)))
	require.ErrorIs(t, tc.verifyGasLimit(h, body, nil), process.ErrMissingTransaction)
	require.ErrorIs(t, tc.verifyFees(h, body, nil), process.ErrMissingTransaction)
}
